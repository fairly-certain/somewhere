//! Watcher for an invocation parked on an ask: answers the process once its Operation settles
//! without a reply (cancelled or expired), and exits promptly when resumed or when the process
//! closes.

use std::sync::{PoisonError, Weak};

use serde_json::json;
use sw_bundle::frame as protocol;
use sw_kernel::OperationId;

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
