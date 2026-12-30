//! Streaming standard input for remote bundle `executor.run` calls over the single
//! `stream.chunk` primitive.
//!
//! Replaces the old `run.stdin` RPC and the 663-line `StdinRoom`/lease/guard arbitration layer:
//! `executor.run` opens its output listener (`Listen::Call(call_id)`) and its stdin stream
//! (`Listen::Stream("run-{epoch}-{call_id}/stdin")`) immediately, and `StreamStdinControl`
//! streams chunks directly as `stream.chunk` notifications terminated by `eof: true`.

use std::sync::Arc;

use serde_json::json;
use sw_compute::{
    Action, ExecChunk, ExecControl, ExecIo, ExecSession, ExecStream, Executor, InstanceId,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, RunReply, RunRequest,
    TerminalSize, reason,
};
use sw_kernel_types::{Disposition, EffectFuture};
use tokio::sync::{mpsc, oneshot};

use crate::frame::Conn;
use crate::remote::{Class, First, Remote, RunOutput, Shared, StdinLink};
use crate::wire::{self, Asked, Bytes, Method, PART, Part, WireOp};

/// Maximum bytes accepted on one non-PTY stdin stream (64 MiB).
pub(crate) const MAX_STREAMED_STDIN_BYTES: usize = 64 << 20;

/// Bounded command queue depth for serialising stdin writes and EOF close.
const STDIN_QUEUE: usize = 32;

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
    let params = json!({"op": wire_op, "request": request});
    let mut call = Remote::request(Method::ExecutorRun.name(), params);
    call.output = true;
    call.stdin = stdin;
    let (_, output) = shared.call(instance, class, call).await?;
    let Some((mut output, _)) = output else {
        return Err(wire::protocol_error("a run answered with no output stream"));
    };
    match output.first().await? {
        First::NotRunning(state) => Ok(DispatchedRun::NotRunning(state)),
        First::Attach(attach) => Ok(DispatchedRun::Attach(attach)),
        First::Output => Ok(DispatchedRun::Output(Box::new(output))),
    }
}

enum StdinCmd {
    Write {
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), ProviderError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), ProviderError>>,
    },
}

struct StreamStdinControl {
    tx: mpsc::Sender<StdinCmd>,
}

fn already_closed() -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: "standard input is already closed".into(),
    }
}

fn writer_closed() -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: "standard input writer is closed".into(),
    }
}

fn too_large() -> ProviderError {
    ProviderRefusal::new(
        reason::SW_PROVIDER_FAILED,
        format!(
            "streamed standard input exceeds the {} MiB limit",
            MAX_STREAMED_STDIN_BYTES >> 20
        ),
    )
    .action(Action::EXEC)
    .into()
}

impl StreamStdinControl {
    fn new(link: StdinLink) -> Self {
        Self::with_capacity(link.conn, link.token, STDIN_QUEUE)
    }

    fn with_capacity(conn: Conn, token: String, capacity: usize) -> Self {
        let (tx, mut rx) = mpsc::channel::<StdinCmd>(capacity);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): serialised stdin writer task for one executor.run session"
        )]
        tokio::spawn(async move {
            let mut seq = 0u64;
            let mut sent_bytes = 0usize;
            let mut closed = false;
            let mut failed: Option<ProviderError> = None;
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    StdinCmd::Write { bytes, reply } => {
                        if let Some(err) = &failed {
                            let _ = reply.send(Err(err.clone()));
                            continue;
                        }
                        if closed {
                            let _ = reply.send(Err(already_closed()));
                            continue;
                        }
                        let next_total = sent_bytes.saturating_add(bytes.len());
                        if next_total > MAX_STREAMED_STDIN_BYTES {
                            let _ = reply.send(Err(too_large()));
                            continue;
                        }
                        let mut write_err = None;
                        for chunk in bytes.chunks(PART) {
                            let part = Part {
                                call: None,
                                stream: Some(token.clone()),
                                seq,
                                out: None,
                                bytes: Bytes(chunk.to_vec()),
                                eof: false,
                            };
                            match conn
                                .notify_waiting(Method::StreamChunk.name(), json!(part))
                                .await
                            {
                                Ok(()) => {
                                    seq += 1;
                                    sent_bytes = sent_bytes.saturating_add(chunk.len());
                                }
                                Err(e) => {
                                    let err = ProviderError::Failed {
                                        reason: reason::SW_PROVIDER_FAILED,
                                        message: format!("standard input chunk failed: {e}"),
                                    };
                                    failed = Some(err.clone());
                                    write_err = Some(err);
                                    break;
                                }
                            }
                        }
                        let _ = reply.send(match write_err {
                            Some(err) => Err(err),
                            None => Ok(()),
                        });
                    }
                    StdinCmd::Close { reply } => {
                        if closed {
                            let _ = reply.send(Ok(()));
                            continue;
                        }
                        if let Some(err) = &failed {
                            let _ = reply.send(Err(err.clone()));
                            continue;
                        }
                        let eof = Part {
                            call: None,
                            stream: Some(token.clone()),
                            seq,
                            out: None,
                            bytes: Bytes::default(),
                            eof: true,
                        };
                        let res = match conn
                            .notify_waiting(Method::StreamChunk.name(), json!(eof))
                            .await
                        {
                            Ok(()) => {
                                seq += 1;
                                closed = true;
                                Ok(())
                            }
                            Err(e) => {
                                let err = ProviderError::Failed {
                                    reason: reason::SW_PROVIDER_FAILED,
                                    message: format!("standard input EOF failed: {e}"),
                                };
                                failed = Some(err.clone());
                                Err(err)
                            }
                        };
                        let _ = reply.send(res);
                    }
                }
            }
        });
        Self { tx }
    }
}

impl ExecControl for StreamStdinControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(StdinCmd::Write {
                    bytes,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| writer_closed())?;
            reply_rx.await.map_err(|_| writer_closed())?
        })
    }

    fn resize(&self, _size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async { Ok(()) })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            self.tx
                .send(StdinCmd::Close { reply: reply_tx })
                .await
                .map_err(|_| writer_closed())?;
            reply_rx.await.map_err(|_| writer_closed())?
        })
    }
}

struct StreamRunOutput {
    inner: RunOutput,
    machine: String,
    started: bool,
}

impl ExecStream for StreamRunOutput {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(async move {
            if !self.started {
                self.started = true;
                match self.inner.first().await {
                    Ok(First::Output) => {}
                    Ok(First::NotRunning(state)) => {
                        return Some(Err(ProviderError::Refused(Box::new(
                            ProviderRefusal::new(
                                reason::SW_PROVIDER_FAILED,
                                format!(
                                    "{} is {state}, not running; start it with machine.start.v1 first",
                                    self.machine
                                ),
                            )
                            .action(Action::EXEC)
                            .resource(self.machine.clone()),
                        ))));
                    }
                    Ok(First::Attach(_)) => {
                        return Some(Err(wire::protocol_error(
                            "non-PTY streaming run unexpectedly returned a PTY attach descriptor",
                        )));
                    }
                    Err(err) => return Some(Err(err)),
                }
            }
            self.inner.next_chunk().await
        })
    }
}

/// Dispatches `executor.run` immediately with an open `stream.chunk` stdin stream and returns
/// an interactive [`ExecSession`] without buffering stdin in the daemon.
pub(crate) async fn streaming_stdin_session(
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
) -> Result<ExecSession, ProviderError> {
    let machine = request.machine.clone();
    let params = json!({"op": wire_op, "request": request});
    let mut call = Remote::request(Method::ExecutorRun.name(), params);
    call.output = true;
    call.stdin_stream = true;
    let (_, output) = shared.call(&instance, class, call).await?;
    let Some((output, Some(stdin_link))) = output else {
        return Err(wire::protocol_error(
            "a streaming run answered with no output or stdin stream",
        ));
    };
    let control = StreamStdinControl::new(stdin_link);
    let stream = StreamRunOutput {
        inner: output,
        machine,
        started: false,
    };
    Ok(ExecSession::interactive(
        Box::new(stream),
        Box::new(control),
    ))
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
                return Ok(RunReply::Ran(
                    streaming_stdin_session(
                        self.shared.clone(),
                        self.instance.clone(),
                        wire_op,
                        class,
                        request,
                    )
                    .await?,
                ));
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
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn concurrent_stdin_writes_and_close_stay_contiguous_under_backpressure() {
        // Tiny duplex buffer forces `Conn::notify_waiting` backpressure until the reader drains.
        let (host_side, peer_side) = tokio::io::duplex(256);
        let (host_read, host_write) = tokio::io::split(host_side);
        let (conn, _inbox) = Conn::open(BufReader::new(host_read), host_write);
        let (peer_read, _peer_write) = tokio::io::split(peer_side);
        let mut peer_read = BufReader::new(peer_read);

        let control = Arc::new(StreamStdinControl::with_capacity(
            conn,
            "stdin-test".into(),
            2,
        ));

        // Enqueue writes enough to fill both the Conn writer queue and the bounded stdin channel.
        let mut write_tasks = Vec::new();
        for i in 0..80u8 {
            let ctrl = control.clone();
            write_tasks.push(tokio::spawn(async move {
                let payload = vec![b'a' + (i % 26); 64];
                ctrl.write_stdin(payload).await
            }));
        }
        // Cancel one write future under backpressure before it finishes.
        let cancelled = write_tasks.pop().expect("task");
        tokio::task::yield_now().await;
        cancelled.abort();
        let _ = cancelled.await;

        let close_ctrl = control.clone();
        let close_task = tokio::spawn(async move { close_ctrl.close_stdin().await });

        // Read all emitted stream.chunk frames from the peer side.
        let reader = tokio::spawn(async move {
            let mut parts = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                let n = peer_read.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(msg["method"], Method::StreamChunk.name());
                let part: Part = serde_json::from_value(msg["params"].clone()).unwrap();
                let eof = part.eof;
                parts.push(part);
                if eof {
                    break;
                }
            }
            parts
        });

        for t in write_tasks {
            let _ = t.await.expect("write task join");
        }
        close_task.await.expect("close join").expect("close ok");

        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): bounds local duplex stdin drain
        let parts = tokio::time::timeout(std::time::Duration::from_secs(5), reader)
            .await
            .expect("peer read timeout")
            .expect("peer read join");

        assert!(!parts.is_empty());
        for (idx, part) in parts.iter().enumerate() {
            assert_eq!(part.seq, idx as u64, "sequence gap at index {idx}");
            assert_eq!(part.stream.as_deref(), Some("stdin-test"));
            if idx + 1 < parts.len() {
                assert!(!part.eof, "early eof at index {idx}");
            } else {
                assert!(part.eof, "final frame must be eof");
            }
        }
    }
}
