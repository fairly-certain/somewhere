//! Buffered non-PTY standard input for remote bundle `executor.run` calls.
//!
//! When a caller asks for `ExecIo::Stream` without a TTY or pre-populated `stdin`
//! (such as `sw exec --script`, `sw machine cp`, or commands over 2.4 KiB),
//! `/v1/terminal/{operation}` streams stdin chunks and closes stdin on EOF. Because
//! the bundle RPC protocol (`executor.run`) carries stdin as `WireStdin::Inline` or
//! `WireStdin::Streamed` alongside the initial request, [`buffered_stdin_session`]
//! collects stdin up to [`MAX_STREAMED_STDIN_BYTES`] until EOF, then dispatches
//! `executor.run` and streams `run.output` chunks back.

use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::{
    Action, Clock, ExecChunk, ExecControl, ExecIo, ExecSession, ExecStream, Executor, InstanceId,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, RunReply, RunRequest,
    TerminalSize, reason,
};
use sw_kernel_types::{Disposition, EffectFuture};
use tokio::sync::{Notify, oneshot};

use crate::remote::{Class, First, Remote, RunOutput, Shared, bounded, lock};
use crate::wire::{self, Asked, Bytes, PART, WireOp, WireStdin, method};

pub(crate) enum DispatchedRun {
    NotRunning(sw_compute::MachineState),
    Attach(sw_compute::TtyAttach),
    Output(Box<RunOutput>),
}

pub(crate) async fn dispatch_run(
    shared: &Arc<Shared>,
    instance: &InstanceId,
    wire_op: WireOp,
    class: Class,
    mut request: RunRequest,
) -> Result<DispatchedRun, ProviderError> {
    let stdin = request.stdin.take();
    let inline = stdin.as_ref().filter(|s| s.len() <= PART).cloned();
    let mut params = json!({"op": wire_op, "request": request});
    if let Some(inline) = inline {
        params["stdin"] = json!(WireStdin::Inline(Bytes(inline)));
    }
    let mut call = Remote::request(method::RUN, params);
    call.output = true;
    call.stdin = stdin.filter(|s| s.len() > PART);
    let (_, output) = shared.call(instance, class, call).await?;
    let Some(mut output) = output else {
        return Err(wire::protocol_error("a run answered with no output stream"));
    };
    match output.first().await? {
        First::NotRunning(state) => Ok(DispatchedRun::NotRunning(state)),
        First::Attach(attach) => Ok(DispatchedRun::Attach(attach)),
        First::Output => Ok(DispatchedRun::Output(Box::new(output))),
    }
}

/// Maximum bytes buffered from `/v1/terminal/{operation}` stdin before dispatching a
/// non-PTY streaming `executor.run` call to a remote bundle (64 MiB).
const MAX_STREAMED_STDIN_BYTES: usize = 64 << 20;

/// Maximum time a deferred non-PTY streaming run waits without any stdin chunk or EOF before
/// failing fast so an abandoned client never holds a driver bulkhead permit indefinitely.
const STDIN_IDLE_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);

struct StdinBuffer {
    bytes: Vec<u8>,
    tx: Option<oneshot::Sender<Vec<u8>>>,
}

impl Drop for StdinBuffer {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let bytes = std::mem::take(&mut self.bytes);
            let _ = tx.send(bytes);
        }
    }
}

struct BufferedStdinControl {
    buffer: Arc<Mutex<StdinBuffer>>,
    activity: Arc<Notify>,
}

impl ExecControl for BufferedStdinControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            {
                let mut state = lock(&self.buffer);
                if state.tx.is_none() {
                    return Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: "standard input is already closed".into(),
                    });
                }
                if state.bytes.len().saturating_add(bytes.len()) > MAX_STREAMED_STDIN_BYTES {
                    return Err(ProviderError::Refused(Box::new(
                        ProviderRefusal::new(
                            reason::SW_PROVIDER_FAILED,
                            format!(
                                "streamed standard input exceeds the {} MiB limit",
                                MAX_STREAMED_STDIN_BYTES >> 20
                            ),
                        )
                        .action(Action::EXEC),
                    )));
                }
                state.bytes.extend_from_slice(&bytes);
            }
            self.activity.notify_one();
            Ok(())
        })
    }

    fn resize(&self, _size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async { Ok(()) })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let mut state = lock(&self.buffer);
            if let Some(tx) = state.tx.take() {
                let bytes = std::mem::take(&mut state.bytes);
                let _ = tx.send(bytes);
            }
            Ok(())
        })
    }
}

fn stdin_wait_timeout(machine: &str, span: SignedDuration, idle: bool) -> ProviderError {
    let secs = span.as_secs().max(1);
    let message = if idle {
        format!(
            "timed out waiting for streamed stdin on {machine}: no input or EOF arrived within {secs} s"
        )
    } else {
        format!(
            "timed out waiting for streamed stdin on {machine}: overall timeout of {secs} s exceeded"
        )
    };
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_TIMEOUT,
        message,
    }
}

/// Waits for `rx` (buffered stdin EOF), resetting the `idle_timeout` whenever `activity` fires
/// on a `write_stdin` chunk and bounding total wait by `total_timeout`.
async fn await_stdin(
    rx: oneshot::Receiver<Vec<u8>>,
    activity: &Notify,
    clock: &dyn Clock,
    total_timeout: SignedDuration,
    idle_timeout: SignedDuration,
    machine: &str,
) -> Result<Vec<u8>, ProviderError> {
    let total_deadline = clock
        .now()
        .checked_add(total_timeout)
        .unwrap_or(Timestamp::MAX);
    tokio::pin!(rx);
    enum Step {
        Done(Vec<u8>),
        Activity,
    }
    loop {
        let remaining = total_deadline.duration_since(clock.now());
        if !remaining.is_positive() {
            return Err(stdin_wait_timeout(machine, total_timeout, false));
        }
        let step = idle_timeout.min(remaining);
        let outcome = bounded(clock, step, async {
            tokio::select! {
                biased;
                res = &mut rx => Step::Done(res.unwrap_or_default()),
                () = activity.notified() => Step::Activity,
            }
        })
        .await;
        match outcome {
            Some(Step::Done(bytes)) => return Ok(bytes),
            Some(Step::Activity) => continue,
            None => return Err(stdin_wait_timeout(machine, step, step == idle_timeout)),
        }
    }
}

struct PendingRemoteRun {
    rx: oneshot::Receiver<Vec<u8>>,
    activity: Arc<Notify>,
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
}

enum DeferredRunState {
    WaitingStdin(Box<PendingRemoteRun>),
    Running(Box<RunOutput>),
    Done,
}

struct DeferredRunStream {
    state: DeferredRunState,
}

impl DeferredRunStream {
    async fn next_chunk(&mut self) -> Option<Result<ExecChunk, ProviderError>> {
        loop {
            match std::mem::replace(&mut self.state, DeferredRunState::Done) {
                DeferredRunState::Done => return None,
                DeferredRunState::Running(mut output) => {
                    let next = output.next_chunk().await;
                    if next.is_some() {
                        self.state = DeferredRunState::Running(output);
                    }
                    return next;
                }
                DeferredRunState::WaitingStdin(pending) => {
                    let PendingRemoteRun {
                        rx,
                        activity,
                        shared,
                        instance,
                        wire_op,
                        class,
                        mut request,
                    } = *pending;
                    let machine = request.machine.clone();
                    let Some(configured) = shared.configured(&instance) else {
                        return Some(Err(ProviderRefusal::new(
                            reason::SW_PROVIDER_CONFIGURATION,
                            format!("the {instance} instance is not configured in this daemon"),
                        )
                        .action(Action::EXEC)
                        .into()));
                    };
                    let clock = configured.clock.clone();
                    let now = clock.now();
                    let requested = now.checked_add(request.timeout).unwrap_or(Timestamp::MAX);
                    let total_deadline = wire_op
                        .deadline
                        .map_or(requested, |limit| limit.min(requested));
                    let total_timeout = total_deadline.duration_since(now);
                    let stdin_bytes = match await_stdin(
                        rx,
                        &activity,
                        clock.as_ref(),
                        total_timeout,
                        STDIN_IDLE_TIMEOUT,
                        &machine,
                    )
                    .await
                    {
                        Ok(bytes) => bytes,
                        Err(err) => return Some(Err(err)),
                    };
                    if !stdin_bytes.is_empty() {
                        request.stdin = Some(stdin_bytes);
                    }
                    match dispatch_run(&shared, &instance, wire_op, class, request).await {
                        Ok(DispatchedRun::Output(output)) => {
                            self.state = DeferredRunState::Running(output);
                        }
                        Ok(DispatchedRun::Attach(_)) => {
                            return Some(Err(wire::protocol_error(
                                "non-PTY buffered stdin run unexpectedly returned a PTY attach descriptor",
                            )));
                        }
                        Ok(DispatchedRun::NotRunning(state)) => {
                            return Some(Err(ProviderError::Refused(Box::new(
                                ProviderRefusal::new(
                                    reason::SW_PROVIDER_FAILED,
                                    format!(
                                        "{machine} is {state}, not running; start it with machine.start.v1 first"
                                    ),
                                )
                                .action(Action::EXEC)
                                .resource(machine),
                            ))));
                        }
                        Err(err) => return Some(Err(err)),
                    }
                }
            }
        }
    }
}

impl ExecStream for DeferredRunStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(self.next_chunk())
    }
}

/// Builds an interactive [`ExecSession`] whose control buffers non-PTY stdin until EOF
/// and then dispatches the bundle's `executor.run` call.
pub(crate) fn buffered_stdin_session(
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
) -> ExecSession {
    let (tx, rx) = oneshot::channel();
    let activity = Arc::new(Notify::new());
    let control = BufferedStdinControl {
        buffer: Arc::new(Mutex::new(StdinBuffer {
            bytes: Vec::new(),
            tx: Some(tx),
        })),
        activity: Arc::clone(&activity),
    };
    let stream = DeferredRunStream {
        state: DeferredRunState::WaitingStdin(Box::new(PendingRemoteRun {
            rx,
            activity,
            shared,
            instance,
            wire_op,
            class,
            request,
        })),
    };
    ExecSession::interactive(Box::new(stream), Box::new(control))
}

impl Executor for Remote {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            if request.terminal.is_some() && !self.shared.provider.tty_attach {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("the {} provider does not support terminals", self.instance),
                )
                .action(Action::EXEC)
                .constraint("exec: no terminal")
                .into());
            }
            let wire_op = WireOp::from(op);
            let class = Self::write(op, Action::EXEC);
            if request.io == ExecIo::Stream && request.terminal.is_none() && request.stdin.is_none()
            {
                return Ok(RunReply::Ran(buffered_stdin_session(
                    self.shared.clone(),
                    self.instance.clone(),
                    wire_op,
                    class,
                    request,
                )));
            }
            if request.io == ExecIo::Stream && request.terminal.is_some() && request.stdin.is_none()
            {
                return crate::remote_tty::interactive_bundle_session(
                    self.shared.clone(),
                    self.instance.clone(),
                    wire_op,
                    class,
                    request,
                )
                .await;
            }
            match dispatch_run(&self.shared, &self.instance, wire_op, class, request).await? {
                DispatchedRun::NotRunning(state) => Ok(RunReply::NotRunning { state }),
                DispatchedRun::Attach(_) => Err(wire::protocol_error(
                    "non-interactive run unexpectedly returned a PTY attach descriptor",
                )),
                DispatchedRun::Output(output) => Ok(RunReply::Ran(ExecSession::stream(output))),
            }
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            let mut request = request.clone();
            request.stdin = None;
            self.lookup(at, Asked::Run(request)).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::ManualClock;

    #[tokio::test]
    async fn await_stdin_times_out_when_abandoned_without_eof() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (tx, rx) = oneshot::channel();
        let activity = Arc::new(Notify::new());
        let control = BufferedStdinControl {
            buffer: Arc::new(Mutex::new(StdinBuffer {
                bytes: Vec::new(),
                tx: Some(tx),
            })),
            activity: Arc::clone(&activity),
        };

        let mut wait = Box::pin(await_stdin(
            rx,
            &activity,
            clock.as_ref(),
            SignedDuration::from_secs(300),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Advance past STDIN_IDLE_TIMEOUT (30 s) without any write or EOF.
        clock.advance(STDIN_IDLE_TIMEOUT);
        let err = wait.await.expect_err("abandoned stdin wait must time out");
        assert!(
            matches!(&err, ProviderError::Failed { reason, .. } if *reason == reason::SW_PROVIDER_TIMEOUT),
            "expected SW_PROVIDER_TIMEOUT, got {err:?}"
        );
        drop(control);
    }

    #[tokio::test]
    async fn await_stdin_resets_idle_timer_on_chunk_activity_and_enforces_total_timeout() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (tx, rx) = oneshot::channel();
        let activity = Arc::new(Notify::new());
        let control = BufferedStdinControl {
            buffer: Arc::new(Mutex::new(StdinBuffer {
                bytes: Vec::new(),
                tx: Some(tx),
            })),
            activity: Arc::clone(&activity),
        };

        let mut wait = Box::pin(await_stdin(
            rx,
            &activity,
            clock.as_ref(),
            SignedDuration::from_secs(75),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Chunks arriving every 20 s keep the idle timer alive past 30 s total.
        clock.advance(SignedDuration::from_secs(20));
        control.write_stdin(b"part1-".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        clock.advance(SignedDuration::from_secs(20));
        control.write_stdin(b"part2".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        // EOF delivers the full assembled stdin.
        control.close_stdin().await.unwrap();
        let bytes = wait.await.expect("chunked upload should complete");
        assert_eq!(bytes, b"part1-part2");
    }

    #[tokio::test]
    async fn await_stdin_enforces_overall_timeout_even_with_chunk_activity() {
        let clock = Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH));
        let (tx, rx) = oneshot::channel();
        let activity = Arc::new(Notify::new());
        let control = BufferedStdinControl {
            buffer: Arc::new(Mutex::new(StdinBuffer {
                bytes: Vec::new(),
                tx: Some(tx),
            })),
            activity: Arc::clone(&activity),
        };

        let mut wait = Box::pin(await_stdin(
            rx,
            &activity,
            clock.as_ref(),
            SignedDuration::from_secs(45),
            STDIN_IDLE_TIMEOUT,
            "boat/ml-doubt-seq",
        ));
        assert!(crate::remote::tests::waits(&mut wait).await);

        clock.advance(SignedDuration::from_secs(25));
        control.write_stdin(b"chunk".to_vec()).await.unwrap();
        assert!(crate::remote::tests::waits(&mut wait).await);

        // Total elapsed reaches 45 s (overall timeout < 30 s idle window remaining).
        clock.advance(SignedDuration::from_secs(20));
        let err = wait.await.expect_err("overall timeout must fire");
        assert!(
            matches!(&err, ProviderError::Failed { reason, .. } if *reason == reason::SW_PROVIDER_TIMEOUT),
            "expected SW_PROVIDER_TIMEOUT, got {err:?}"
        );
        drop(control);
    }
}
