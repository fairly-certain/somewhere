//! Daemon management API methods on [`MobileSessionManager`] for keeping daemon-owned session
//! handles alive, listing active/pending sessions and durable fence counts, shutting down cleanly,
//! and reconciling devices left in durable `CleanupPending`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use super::backend::MobileToolBackend;
use super::lease_store::{ManagerState, SessionPhase};
use super::revoke::revoke_session_inner;
use super::{MobileSessionGrant, MobileSessionManager, MobileTargetKind, RevokeSummary};

/// Metadata returned when a daemon-managed mobile session opens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedSessionInfo {
    pub session_id: String,
    pub socket_path: String,
    pub lease_id: String,
    pub fence: u64,
    pub boot_id: String,
    pub expires_at: String,
}

/// Snapshot of one active, revoking, or cleanup-pending session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub device_id: String,
    pub serial: String,
    pub boot_id: String,
    #[serde(default)]
    pub target_kind: MobileTargetKind,
    pub lease_id: String,
    pub fence: u64,
    pub phase: String,
    pub socket_path: Option<String>,
    pub expires_at: String,
    pub in_flight: u64,
    pub last_backend_error: Option<String>,
}

/// Snapshot returned by `GET /v1/mobile/sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionsSnapshot {
    pub sessions: Vec<SessionSummary>,
    pub pending_cleanups: BTreeMap<String, String>,
    pub fence_counts: BTreeMap<String, usize>,
    pub total_fences: usize,
}

/// Outcome returned by `POST /v1/mobile/sessions/{id}/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRevokeOutcome {
    pub session_id: String,
    pub revoked: bool,
    pub cleanup_ok: bool,
    pub lease_released: bool,
    pub aborted_in_flight: usize,
    pub error: Option<String>,
}

impl MobileSessionManager {
    /// Opens a session and stores its [`super::ManagedSessionHandle`] inside the manager so it
    /// remains alive until revoked or daemon shutdown.
    pub fn open_managed_session(
        &self,
        socket_dir: &Path,
        grant: MobileSessionGrant,
        backend: Arc<dyn MobileToolBackend>,
    ) -> Result<ManagedSessionInfo, String> {
        let handle = self.open_session(socket_dir, grant, backend)?;
        let info = ManagedSessionInfo {
            session_id: handle.session_id().to_owned(),
            socket_path: handle.socket_path().display().to_string(),
            lease_id: handle.lease_id().to_string(),
            fence: handle.fence(),
            boot_id: handle.boot_id().to_owned(),
            expires_at: handle.expires_at().to_string(),
        };
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .managed_handles
            .insert(info.session_id.clone(), handle);
        Ok(info)
    }

    /// Lists active/pending sessions and durable fence counts.
    pub fn list_sessions(&self) -> SessionsSnapshot {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.reap_cleanup_tasks();
        let (fences, pending_cleanups) = guard.store.durable_snapshot();
        let fence_counts: BTreeMap<String, usize> =
            fences.iter().map(|(k, v)| (k.clone(), v.len())).collect();
        let total_fences = fence_counts.values().sum();
        let sessions = guard
            .sessions
            .values()
            .map(|entry| {
                let phase = match &entry.phase {
                    SessionPhase::Active => "active".into(),
                    SessionPhase::Revoking { .. } => "revoking".into(),
                    SessionPhase::CleanupPending { .. } => "cleanup_pending".into(),
                    SessionPhase::Released => "released".into(),
                };
                let socket_path = guard
                    .managed_handles
                    .get(&entry.session_id)
                    .map(|h| h.socket_path().display().to_string());
                SessionSummary {
                    session_id: entry.session_id.clone(),
                    device_id: entry.grant.device_id.clone(),
                    serial: entry.grant.serial.clone(),
                    boot_id: entry.grant.boot_id.clone(),
                    target_kind: entry.grant.target_kind,
                    lease_id: entry.lease_id.to_string(),
                    fence: entry.fence,
                    phase,
                    socket_path,
                    expires_at: entry.expires_at.to_string(),
                    in_flight: entry.in_flight.load(std::sync::atomic::Ordering::SeqCst),
                    last_backend_error: entry.last_backend_error.clone(),
                }
            })
            .collect();
        SessionsSnapshot {
            sessions,
            pending_cleanups,
            fence_counts,
            total_fences,
        }
    }

    /// Stops accepting, revokes, drains handlers, and removes the socket for a session.
    pub async fn shutdown_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> Result<SessionRevokeOutcome, String> {
        let handle = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.managed_handles.remove(session_id)
        };
        let summary = match handle {
            Some(handle) => handle.shutdown_with_reason(reason).await?,
            None => revoke_session_inner(&self.state, session_id, reason).await?,
        };
        Ok(outcome_from_summary(summary))
    }

    /// Gracefully shuts down all daemon-managed mobile sessions, draining and removing sockets.
    pub async fn shutdown_all(&self) {
        let handles: Vec<_> = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut guard.managed_handles)
                .into_values()
                .collect()
        };
        for handle in handles {
            let sid = handle.session_id().to_owned();
            if let Err(err) = handle.shutdown_with_reason("daemon shutdown").await {
                tracing::warn!(session_id = %sid, error = %err, "mobile session shutdown error");
            }
        }
    }

    /// Reconciles a device left in durable `CleanupPending` (in-memory or from a prior daemon
    /// incarnation). Returns `Ok(true)` if a pending entry was reconciled and cleared.
    pub async fn reconcile_pending_device(
        &self,
        device_id: &str,
        backend: Arc<dyn MobileToolBackend>,
    ) -> Result<bool, String> {
        let existing: Vec<String> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .sessions
                .values()
                .filter(|s| s.grant.device_id == device_id)
                .map(|s| s.session_id.clone())
                .collect()
        };
        if !existing.is_empty() {
            for sid in existing {
                let outcome = self.shutdown_session(&sid, "reconcile").await?;
                if !outcome.cleanup_ok {
                    return Err(outcome
                        .error
                        .unwrap_or_else(|| "reconcile revoke failed".into()));
                }
            }
            return Ok(true);
        }
        let (pending_record, revoke_timeout) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let ManagerState {
                store,
                revoke_timeout,
                ..
            } = &mut *guard;
            let _ = store.lock_and_reload()?;
            (
                store.pending_cleanup_record(device_id).cloned(),
                *revoke_timeout,
            )
        };
        let Some(record) = pending_record else {
            return Ok(false);
        };
        if record.boot_id.is_empty()
            || (record.target_kind == MobileTargetKind::Guest && record.guest.is_empty())
        {
            return Err(format!(
                "pending cleanup record for '{device_id}' is missing original guest or boot_id"
            ));
        }
        let guest = if record.guest.is_empty() {
            "local".to_owned()
        } else {
            record.guest
        };
        let synth = MobileSessionGrant {
            device_id: device_id.to_owned(),
            serial: record.serial,
            name: String::new(),
            platform: String::new(),
            boot_id: record.boot_id,
            guest,
            target_kind: record.target_kind,
            capabilities: Vec::new(),
            allowed_packages: Vec::new(),
            allowed_open_prefixes: Vec::new(),
            ttl: SignedDuration::from_secs(1),
        };
        run_bounded_reconcile(backend, &synth, revoke_timeout).await?;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.store.clear_pending_cleanup(device_id)?;
        Ok(true)
    }
}

async fn run_bounded_reconcile(
    backend: Arc<dyn MobileToolBackend>,
    grant: &MobileSessionGrant,
    timeout: Duration,
) -> Result<(), String> {
    match tokio::time::timeout(timeout, backend.on_revoke(grant, "reconcile")).await {
        Ok(res) => res,
        Err(_) => Err(format!(
            "reconcile revoke timed out after {}ms",
            timeout.as_millis()
        )),
    }
}

pub(super) fn outcome_from_summary(summary: RevokeSummary) -> SessionRevokeOutcome {
    let cleanup_ok = summary.backend_error.is_none();
    SessionRevokeOutcome {
        session_id: summary.session_id,
        revoked: true,
        cleanup_ok,
        lease_released: cleanup_ok,
        aborted_in_flight: summary.aborted_in_flight,
        error: summary.backend_error,
    }
}
