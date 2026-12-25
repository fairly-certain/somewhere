//! Persistent guest PTY session attachment for Bundle Protocol 2 (`executor.run`) providers.
//!
//! When a caller requests an interactive terminal (`request.terminal.is_some()` and `stdin` is
//! not pre-populated):
//! - Sandboxed Unix-socket providers such as `sw-kind-docker` validate container ownership,
//!   create a real kernel PTY exec instance (`AttachStdin: true, AttachStdout: true,
//!   AttachStderr: true, Tty: true`), and return a [`TtyAttach`] descriptor.
//! - [`interactive_bundle_session`] verifies `attach.socket` against the daemon's forbidden-socket
//!   filter and the instance's configured socket allowlist, upgrades `attach.start_path` via
//!   [`UnixHttp::upgrade`] into a live bidirectional PTY stream, wires `write_stdin`,
//!   `close_stdin`, and `resize` (`TIOCSWINSZ`), and reads the real exit status from
//!   `attach.inspect_path` once the guest PTY closes.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use sw_compute::{
    Action, Clock, ExecChunk, ExecControl, ExecSession, ExecStream, HttpRequest, HttpStream,
    InstanceId, ProcessError, ProviderError, ProviderRefusal, RunReply, RunRequest, TerminalSize,
    Transfer, TtyAttach, UnixHttp, reason,
};
use sw_kernel_types::EffectFuture;

use crate::docker_socket::{SocketResolutionError, resolve_allowed_socket};
use crate::remote::{Class, Shared, bounded};
use crate::remote_stdin::{DispatchedRun, dispatch_run};
use crate::wire::{self, WireOp};

const CONNECT_TIMEOUT: SignedDuration = SignedDuration::from_secs(30);
const INSPECT_TIMEOUT: SignedDuration = SignedDuration::from_secs(10);
const SETTLE_STEP: SignedDuration = SignedDuration::from_millis(100);
const SETTLE_TRIES: usize = 50;

#[derive(Deserialize)]
struct ExecInspectStatus {
    #[serde(rename = "Running")]
    running: bool,
    #[serde(rename = "ExitCode")]
    exit_code: Option<i32>,
}

fn map_process_error(err: ProcessError) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: err.to_string(),
    }
}

async fn send_resize(
    http: &dyn UnixHttp,
    socket: &std::path::Path,
    resize_path: &str,
    size: TerminalSize,
) -> Result<(), ProviderError> {
    let sep = if resize_path.contains('?') { '&' } else { '?' };
    let path = format!("{resize_path}{sep}h={}&w={}", size.rows, size.cols);
    let resp = http
        .request(HttpRequest {
            socket: socket.to_path_buf(),
            method: "POST".into(),
            path,
            headers: Vec::new(),
            body: None,
            timeout: INSPECT_TIMEOUT,
            limit: 4096,
            transfer: Transfer::InMemory,
        })
        .await
        .map_err(map_process_error)?;
    if matches!(resp.status, 200 | 201 | 204) {
        Ok(())
    } else {
        Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!(
                "PTY resize refused with HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ),
        })
    }
}

struct AttachedPtyControl {
    stream: Arc<dyn HttpStream>,
    http: Arc<dyn UnixHttp>,
    socket: std::path::PathBuf,
    resize_path: String,
}

impl ExecControl for AttachedPtyControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move { self.stream.write(bytes).await.map_err(map_process_error) })
    }

    fn resize(&self, size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            send_resize(self.http.as_ref(), &self.socket, &self.resize_path, size).await
        })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move { self.stream.close_write().await.map_err(map_process_error) })
    }
}

struct AttachedPtyStream {
    stream: Arc<dyn HttpStream>,
    http: Arc<dyn UnixHttp>,
    clock: Arc<dyn Clock>,
    socket: std::path::PathBuf,
    inspect_path: String,
    deadline: Timestamp,
    finished: bool,
}

impl AttachedPtyStream {
    async fn read_exit_code(&self) -> Result<i32, ProviderError> {
        for attempt in 0..=SETTLE_TRIES {
            let resp = self
                .http
                .request(HttpRequest {
                    socket: self.socket.clone(),
                    method: "GET".into(),
                    path: self.inspect_path.clone(),
                    headers: Vec::new(),
                    body: None,
                    timeout: INSPECT_TIMEOUT,
                    limit: 64 << 10,
                    transfer: Transfer::InMemory,
                })
                .await
                .map_err(map_process_error)?;
            if let Some(code) = inspected_exit(resp.status, &resp.body)? {
                return Ok(code);
            }
            if attempt < SETTLE_TRIES {
                self.clock.sleep(SETTLE_STEP).await;
            }
        }
        Err(wire::protocol_error(
            "guest PTY closed but the process is still running",
        ))
    }

    async fn next_chunk(&mut self) -> Option<Result<ExecChunk, ProviderError>> {
        if self.finished {
            return None;
        }
        match self.stream.read().await {
            Ok(bytes) if !bytes.is_empty() => Some(Ok(ExecChunk::Stdout(bytes))),
            Ok(_) => {
                self.finished = true;
                Some(self.read_exit_code().await.map(ExecChunk::Exit))
            }
            Err(err) => {
                self.finished = true;
                Some(Err(map_process_error(err)))
            }
        }
    }
}

impl ExecStream for AttachedPtyStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(async move {
            if self.finished {
                return None;
            }
            let clock = self.clock.clone();
            let remaining = self.deadline.duration_since(clock.now());
            if remaining.is_positive()
                && let Some(chunk) = bounded(clock.as_ref(), remaining, self.next_chunk()).await
            {
                return chunk;
            }
            self.finished = true;
            Some(Err(terminal_timeout()))
        })
    }
}

/// None means the process is still running and inspection should be retried.
fn inspected_exit(status: u16, body: &[u8]) -> Result<Option<i32>, ProviderError> {
    if status != 200 {
        return Err(wire::protocol_error(format!(
            "PTY inspect returned HTTP {status}"
        )));
    }
    let inspected: ExecInspectStatus = serde_json::from_slice(body)
        .map_err(|e| wire::protocol_error(format!("invalid PTY inspect reply: {e}")))?;
    if inspected.running {
        return Ok(None);
    }
    inspected
        .exit_code
        .map(Some)
        .ok_or_else(|| wire::protocol_error("PTY inspect omitted the exit code"))
}

async fn attach_upgraded_pty(
    shared: &Arc<Shared>,
    instance: &InstanceId,
    attach: TtyAttach,
    deadline: Timestamp,
) -> Result<ExecSession, ProviderError> {
    let Some(configured) = shared.configured(instance) else {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!("the {instance} instance is not configured in this daemon"),
        )
        .action(Action::EXEC)
        .into());
    };
    let socket = resolve_allowed_socket(
        instance,
        &configured.sockets,
        &attach.socket,
        &shared.forbidden,
    )
    .map_err(|err| match err {
        SocketResolutionError::Refused(why) => wire::protocol_error(why),
        SocketResolutionError::Unavailable { message, .. } => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message,
        },
    })?;
    let Some(http) = configured.http.clone() else {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("the {instance} instance has no client for Unix sockets"),
        });
    };
    let upgraded = http
        .upgrade(HttpRequest {
            socket: socket.clone(),
            method: "POST".into(),
            path: attach.start_path,
            headers: vec![
                ("Connection".into(), "Upgrade".into()),
                ("Upgrade".into(), "tcp".into()),
            ],
            body: Some(br#"{"Detach":false,"Tty":true}"#.to_vec()),
            timeout: CONNECT_TIMEOUT,
            limit: 4096,
            transfer: Transfer::InMemory,
        })
        .await
        .map_err(map_process_error)?;

    let control = AttachedPtyControl {
        stream: upgraded.stream.clone(),
        http: http.clone(),
        socket: socket.clone(),
        resize_path: attach.resize_path,
    };
    let stream = AttachedPtyStream {
        stream: upgraded.stream,
        http,
        clock: configured.clock.clone(),
        socket,
        inspect_path: attach.inspect_path,
        deadline,
        finished: false,
    };
    Ok(ExecSession::interactive(
        Box::new(stream),
        Box::new(control),
    ))
}

/// Dispatches an interactive PTY `executor.run` call and attaches its bidirectional stream.
pub(crate) async fn interactive_bundle_session(
    shared: Arc<Shared>,
    instance: InstanceId,
    wire_op: WireOp,
    class: Class,
    request: RunRequest,
) -> Result<RunReply, ProviderError> {
    let configured = shared
        .configured(&instance)
        .ok_or_else(|| wire::protocol_error("terminal instance is no longer configured"))?;
    let clock = configured.clock.clone();
    let now = clock.now();
    let requested = now.checked_add(request.timeout).unwrap_or(Timestamp::MAX);
    let deadline = wire_op
        .deadline
        .map_or(requested, |limit| limit.min(requested));
    let budget = deadline.duration_since(now);
    if !budget.is_positive() {
        return Err(terminal_timeout());
    }
    let start = async {
        match dispatch_run(&shared, &instance, wire_op, class, request, None).await? {
            DispatchedRun::NotRunning(state) => Ok(RunReply::NotRunning { state }),
            DispatchedRun::Attach(attach) => {
                let session = attach_upgraded_pty(&shared, &instance, attach, deadline).await?;
                Ok(RunReply::Ran(session))
            }
            DispatchedRun::Output(_) => Err(wire::protocol_error(
                "provider advertised a terminal attachment but returned command output",
            )),
        }
    };
    bounded(clock.as_ref(), budget, start)
        .await
        .ok_or_else(terminal_timeout)?
}

fn terminal_timeout() -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_TIMEOUT,
        message: "interactive command reached its deadline".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::inspected_exit;

    #[test]
    fn a_terminal_requires_evidence_of_the_process_exit() {
        assert_eq!(
            inspected_exit(200, br#"{"Running":true,"ExitCode":0}"#).unwrap(),
            None
        );
        assert_eq!(
            inspected_exit(200, br#"{"Running":false,"ExitCode":7}"#).unwrap(),
            Some(7)
        );
        for (status, body) in [
            (404, "{}"),
            (200, "invalid"),
            (200, r#"{"Running":false}"#),
            (200, r#"{"ExitCode":0}"#),
        ] {
            assert!(inspected_exit(status, body.as_bytes()).is_err());
        }
    }
}
