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

use serde_json::json;
use sw_compute::{
    Action, ExecChunk, ExecControl, ExecIo, ExecSession, ExecStream, Executor, InstanceId,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, RunReply, RunRequest,
    TerminalSize, reason,
};
use sw_kernel_types::{Disposition, EffectFuture};
use tokio::sync::oneshot;

use crate::remote::{Class, First, Remote, RunOutput, Shared, lock};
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

struct BufferedStdinControl(Arc<Mutex<StdinBuffer>>);

impl ExecControl for BufferedStdinControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let mut state = lock(&self.0);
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
            Ok(())
        })
    }

    fn resize(&self, _size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async { Ok(()) })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let mut state = lock(&self.0);
            if let Some(tx) = state.tx.take() {
                let bytes = std::mem::take(&mut state.bytes);
                let _ = tx.send(bytes);
            }
            Ok(())
        })
    }
}

struct PendingRemoteRun {
    rx: oneshot::Receiver<Vec<u8>>,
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
                        shared,
                        instance,
                        wire_op,
                        class,
                        mut request,
                    } = *pending;
                    let stdin_bytes = rx.await.unwrap_or_default();
                    if !stdin_bytes.is_empty() {
                        request.stdin = Some(stdin_bytes);
                    }
                    let machine = request.machine.clone();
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
    let control = BufferedStdinControl(Arc::new(Mutex::new(StdinBuffer {
        bytes: Vec::new(),
        tx: Some(tx),
    })));
    let stream = DeferredRunStream {
        state: DeferredRunState::WaitingStdin(Box::new(PendingRemoteRun {
            rx,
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
