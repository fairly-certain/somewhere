//! Watcher for an invocation parked on an ask: answers the process once its Operation settles
//! without a reply (cancelled or expired), and exits promptly when resumed or when the process
//! closes.

use std::path::{Path, PathBuf};
use std::sync::{PoisonError, Weak};

use serde_json::json;
use sw_bundle::frame as protocol;
use sw_kernel::OperationId;

/// The broker's socket in a process's private directory, for a bundle with destinations.
pub const BROKER_SOCKET: &str = "broker.sock";

/// The longest Unix socket path every supported system accepts: macOS allows 103 bytes,
/// Linux 107.
pub const MAX_SOCKET_PATH: usize = 103;

/// A start's private directory under `work`: named by the start alone, the 26 characters of
/// its ULID, so that the broker socket in it fits a Unix socket path under a long state
/// directory.
pub(crate) fn private_dir(work: &Path, start: OperationId) -> PathBuf {
    let name = start.to_string();
    work.join(name.strip_prefix("op_").unwrap_or(&name))
}

/// Armed RAII guard that deletes an extension's private working directory if dropped before
/// ownership transfers to a live [`Process`].
pub(crate) struct DirGuard {
    dir: PathBuf,
    armed: bool,
}

impl DirGuard {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// The broker's socket in `dir`, or why a Unix socket cannot be bound there.
pub(crate) fn broker_socket(dir: &Path) -> Result<PathBuf, String> {
    let socket = dir.join(BROKER_SOCKET);
    let length = socket.as_os_str().len();
    if length > MAX_SOCKET_PATH {
        return Err(format!(
            "its socket path is {length} bytes and Unix sockets allow at most {MAX_SOCKET_PATH}; shorten the state directory: {}",
            socket.display()
        ));
    }
    Ok(socket)
}

use crate::host::{self, Process};
use crate::host_callbacks_cursor::Asked;
use crate::modules::Modules;

/// An invocation parked on its ask: its call still in flight, its slot held.
pub(crate) struct Parked {
    pub(crate) call: std::pin::Pin<
        Box<dyn Future<Output = Result<serde_json::Value, sw_bundle::frame::CallError>> + Send>,
    >,
    pub(crate) asks: tokio::sync::mpsc::UnboundedReceiver<Asked>,
    pub(crate) ask: i64,
    pub(crate) deadline: tokio::time::Instant,
    pub(crate) deadline_at: jiff::Timestamp,
    pub(crate) slot: std::sync::Arc<sw_bundle::limit::Slot>,
    pub(crate) call_token: String,
    pub(crate) _resumed: tokio::sync::oneshot::Sender<()>,
}

impl std::fmt::Debug for Parked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Parked(ask={})", self.ask)
    }
}

/// Answers a parked ask once its Operation ends without an answer, cancelled or expired,
/// with how it ended, and releases the call once the process answers or the grace passes.
pub(crate) async fn watch(
    modules: Weak<Modules>,
    process: Weak<Process>,
    conn: protocol::Conn,
    operation: OperationId,
    mut resumed: tokio::sync::oneshot::Receiver<()>,
) {
    let Some(daemon) = modules.upgrade().and_then(|m| m.slot.get().cloned()) else {
        return;
    };
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let still_parked = process.upgrade().is_some_and(|p| {
            p.parked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&operation)
        });
        if !still_parked {
            return;
        }
        if let Ok(Some(read)) = daemon.operation(operation).await
            && read.record.settled()
        {
            let Some(process) = process.upgrade() else {
                return;
            };
            let Some(parked) = process
                .parked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&operation)
            else {
                return;
            };
            let attempt = read
                .record
                .interaction
                .as_ref()
                .map(|i| i.attempt.key())
                .unwrap_or_default();
            let error = read
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| json!({"code": e.code, "reason": e.reason, "message": e.message}));
            let mut answer = json!({"outcome": read.record.state.as_str(), "attempt": attempt});
            if let Some(error) = error {
                answer["error"] = error;
            }
            let _ = process.conn.answer(parked.ask, Ok(answer));
            process
                .asking
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&operation);
            process
                .active_calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&parked.call_token);
            let _ = tokio::time::timeout(host::CANCEL_GRACE, parked.call).await;
            parked.slot.release();
            return;
        }
        if daemon.feed().is_closed() {
            return;
        }
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = &mut resumed => return,
            _ = conn.closed() => return,
        }
    }
}
