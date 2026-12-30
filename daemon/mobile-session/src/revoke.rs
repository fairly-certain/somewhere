//! Cancellation-safe revocation state machine and coalesced cleanup coordination.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::lease_store::{ManagerState, SessionPhase};
use super::{RevokeSummary, policy};

pub(super) const LISTENER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const REVOKE_BACKEND_TIMEOUT: Duration = Duration::from_secs(10);

struct RevokeGuard {
    state: Arc<Mutex<ManagerState>>,
    session_id: String,
    grant: Box<super::MobileSessionGrant>,
    fence: u64,
    reason: String,
    cleanup_tx: watch::Sender<u64>,
    armed: bool,
}

impl Drop for RevokeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let ManagerState {
                store, sessions, ..
            } = &mut *guard;
            if let Some(entry) = sessions.get_mut(&self.session_id)
                && matches!(entry.phase, SessionPhase::Revoking { .. })
            {
                entry.phase = SessionPhase::CleanupPending {
                    reason: self.reason.clone(),
                };
                entry.last_backend_error =
                    Some("revoke cleanup cancelled before completion".into());
                let _ = store.mark_pending_cleanup(&self.grant, self.fence, &self.reason);
            }
        }
        self.cleanup_tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

enum RevokeStep {
    Wait {
        rx: watch::Receiver<u64>,
        seen: u64,
    },
    Done(RevokeSummary),
    Run {
        grant: Box<super::MobileSessionGrant>,
        backend: Arc<dyn super::backend::MobileToolBackend>,
        lease_id: sw_kernel_types::LeaseId,
        holder: sw_kernel_types::OperationId,
        fence: u64,
        already_revoked: bool,
        aborted_in_flight: usize,
        cleanup_tx: watch::Sender<u64>,
        revoke_timeout: Duration,
    },
}

pub(super) async fn revoke_session_inner(
    state: &Arc<Mutex<ManagerState>>,
    session_id: &str,
    reason: &str,
) -> Result<RevokeSummary, String> {
    let clean_reason = policy::sanitize_wire_message(reason);
    let mut waited_meta: Option<(String, u64)> = None;

    loop {
        let step = {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            let ManagerState {
                leases,
                store,
                sessions,
                revoke_timeout,
                ..
            } = &mut *guard;
            let revoke_timeout = *revoke_timeout;
            let Some(entry) = sessions.get_mut(session_id) else {
                if let Some((device_id, fence)) = waited_meta.take() {
                    return Ok(RevokeSummary {
                        session_id: session_id.to_owned(),
                        device_id,
                        fence,
                        already_revoked: true,
                        aborted_in_flight: 0,
                        backend_error: None,
                    });
                }
                return Err(format!("unknown mobile session '{session_id}'"));
            };
            let aborted = entry.in_flight.load(Ordering::SeqCst) as usize;
            match entry.phase.clone() {
                SessionPhase::Released => RevokeStep::Done(RevokeSummary {
                    session_id: entry.session_id.clone(),
                    device_id: entry.grant.device_id.clone(),
                    fence: entry.fence,
                    already_revoked: true,
                    aborted_in_flight: aborted,
                    backend_error: None,
                }),
                SessionPhase::Revoking { .. } => {
                    waited_meta = Some((entry.grant.device_id.clone(), entry.fence));
                    let mut rx = entry.cleanup_rx.clone();
                    let seen = *rx.borrow_and_update();
                    RevokeStep::Wait { rx, seen }
                }
                SessionPhase::CleanupPending { .. } if waited_meta.is_some() => {
                    RevokeStep::Done(RevokeSummary {
                        session_id: entry.session_id.clone(),
                        device_id: entry.grant.device_id.clone(),
                        fence: entry.fence,
                        already_revoked: true,
                        aborted_in_flight: aborted,
                        backend_error: entry.last_backend_error.clone(),
                    })
                }
                SessionPhase::Active | SessionPhase::CleanupPending { .. } => {
                    let already_revoked = !matches!(entry.phase, SessionPhase::Active);
                    if let Some(lease) = leases.find(entry.lease_id)
                        && !lease.fenced
                    {
                        leases
                            .fence(store, entry.lease_id)
                            .map_err(|e| format!("failed fencing device lease: {e}"))?;
                    }
                    entry.phase = SessionPhase::Revoking {
                        reason: clean_reason.clone(),
                    };
                    let _ = entry.cancel_tx.send(true);
                    if let Err(persist_err) =
                        store.mark_pending_cleanup(&entry.grant, entry.fence, &clean_reason)
                    {
                        entry.phase = SessionPhase::CleanupPending {
                            reason: clean_reason.clone(),
                        };
                        entry.last_backend_error = Some(format!(
                            "failed persisting pending cleanup before revoke: {persist_err}"
                        ));
                        return Err(format!(
                            "failed persisting pending cleanup before revoke: {persist_err}"
                        ));
                    }
                    RevokeStep::Run {
                        grant: Box::new(entry.grant.clone()),
                        backend: Arc::clone(&entry.backend),
                        lease_id: entry.lease_id,
                        holder: entry.holder,
                        fence: entry.fence,
                        already_revoked,
                        aborted_in_flight: aborted,
                        cleanup_tx: entry.cleanup_tx.clone(),
                        revoke_timeout,
                    }
                }
            }
        };

        match step {
            RevokeStep::Done(summary) => return Ok(summary),
            RevokeStep::Wait { mut rx, seen } => {
                let _ = rx.wait_for(|&v| v != seen).await;
            }
            RevokeStep::Run {
                grant,
                backend,
                lease_id,
                holder,
                fence,
                already_revoked,
                aborted_in_flight,
                cleanup_tx,
                revoke_timeout,
            } => {
                let mut drop_guard = RevokeGuard {
                    state: Arc::clone(state),
                    session_id: session_id.to_owned(),
                    grant: grant.clone(),
                    fence,
                    reason: clean_reason.clone(),
                    cleanup_tx: cleanup_tx.clone(),
                    armed: true,
                };
                let backend_res = match tokio::time::timeout(
                    revoke_timeout,
                    backend.on_revoke(&grant, &clean_reason),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(format!(
                        "guest revoke timed out after {}ms",
                        revoke_timeout.as_millis()
                    )),
                };
                drop_guard.armed = false;

                let backend_error = match backend_res {
                    Ok(()) => {
                        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                        let ManagerState {
                            leases,
                            store,
                            sessions,
                            ..
                        } = &mut *guard;
                        match store.clear_pending_cleanup(&grant.device_id) {
                            Ok(()) => {
                                if let Some(entry) = sessions.get_mut(session_id) {
                                    entry.phase = SessionPhase::Released;
                                    entry.last_backend_error = None;
                                    if leases.find(lease_id).is_some() {
                                        let _ = leases.release(store, lease_id, holder);
                                    }
                                    sessions.remove(session_id);
                                }
                                None
                            }
                            Err(err) => {
                                let msg = policy::sanitize_wire_message(&format!(
                                    "failed clearing durable pending mobile cleanup: {err}"
                                ));
                                if let Some(entry) = sessions.get_mut(session_id) {
                                    entry.phase = SessionPhase::CleanupPending {
                                        reason: clean_reason.clone(),
                                    };
                                    entry.last_backend_error = Some(msg.clone());
                                }
                                Some(msg)
                            }
                        }
                    }
                    Err(err) => {
                        let mut clean_err = policy::sanitize_wire_message(&err);
                        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                        let ManagerState {
                            store, sessions, ..
                        } = &mut *guard;
                        if let Err(persist_err) =
                            store.mark_pending_cleanup(&grant, fence, &clean_reason)
                        {
                            clean_err = policy::sanitize_wire_message(&format!(
                                "{clean_err}; failed persisting pending cleanup: {persist_err}"
                            ));
                        }
                        if let Some(entry) = sessions.get_mut(session_id) {
                            entry.phase = SessionPhase::CleanupPending {
                                reason: clean_reason.clone(),
                            };
                            entry.last_backend_error = Some(clean_err.clone());
                        }
                        Some(clean_err)
                    }
                };
                cleanup_tx.send_modify(|v| *v = v.wrapping_add(1));

                return Ok(RevokeSummary {
                    session_id: session_id.to_owned(),
                    device_id: grant.device_id,
                    fence,
                    already_revoked,
                    aborted_in_flight,
                    backend_error,
                });
            }
        }
    }
}

pub(super) async fn drain_listener(mut task: JoinSet<()>) {
    let drained = tokio::time::timeout(LISTENER_DRAIN_TIMEOUT, async {
        while task.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        task.abort_all();
        while task.join_next().await.is_some() {}
    }
}
