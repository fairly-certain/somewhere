//! Managed mobile session broker backed by `sw_kernel_types::LeaseState` (`ResourceKind::Device`).
//!
//! Opens a peer-UID-verified `0600` Unix domain socket speaking the JSON-lines wire protocol
//! expected by `cradle mcp --sw-session-socket`. Each device holds at most one exclusive
//! `ResourceKind::Device` lease at a time with a strictly monotonic `Fence`. Revocation fences the
//! lease, cancels in-flight tool calls (reporting `AmbiguousDispatch` only when a mutation was
//! actually dispatched), coalesces concurrent revokers, runs `on_revoke`, and releases the fenced
//! lease only upon confirmed cleanup.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod backend;
mod backend_plan;
pub mod holds_fence;
pub mod http;
pub mod hydraulics_bridge;
mod lease_store;
pub mod local_backend;
mod local_displays;
mod manager_api;
pub mod policy;
mod policy_steps;
mod revoke;
mod server;
mod socket;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_contract;
#[cfg(test)]
mod tests_http;
#[cfg(test)]
mod tests_lifecycle;
#[cfg(test)]
mod tests_local;
#[cfg(test)]
mod tests_v5_bridge;
#[cfg(test)]
mod tests_v5_holds;
#[cfg(test)]
mod tests_v5_policy;
#[cfg(test)]
mod tests_v5_revoke;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::Clock;
use sw_kernel_types::{
    LeaseError, LeaseId, LeaseRequest, Mode, OperationId, ResourceKind, ResourceRef,
};
use tokio::sync::watch;
use tokio::task::JoinSet;

pub use backend::{DispatchTracker, GuestMobileBackend, MobileToolBackend, ToolBackendError};
pub use holds_fence::ActiveHold;
pub use hydraulics_bridge::{HydraulicsRunner, ProcessHydraulicsRunner};
pub use lease_store::MemoryLeaseStore;
pub(crate) use lease_store::SessionRuntime;
use lease_store::{ManagerState, SessionEntry, SessionPhase, validate_token};
pub use local_backend::{
    LocalAdbBackend, LocalAdbRunner, ProcessAdbRunner, canonical_local_device_id,
    is_local_emulator_serial, is_valid_boot_id,
};
pub use manager_api::{ManagedSessionInfo, SessionRevokeOutcome, SessionSummary, SessionsSnapshot};
pub use policy::{
    MANAGED_SESSION_MAX_REPLY_BYTES, MANAGED_SESSION_SOCKET_MAX_BYTES, MAX_REQUEST_LINE_BYTES,
    authorize_tool_call, is_mutating_tool_call, sanitize_wire_message,
};
use revoke::{drain_listener, revoke_session_inner};
use socket::{SocketIdentity, bind_session_socket, ensure_private_dir, remove_owned_socket};

/// Network binding DTO produced by [`ManagedSessionHandle::mobile_binding`] so
/// `sw-mobile-session` stays free of `sw-family-network`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileNetworkConfig {
    pub instance: String,
    pub boot_id: String,
}

/// Whether a managed mobile session targets a guest-VM emulator or a local `adb` device.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileTargetKind {
    #[default]
    Guest,
    Local,
}

/// Grant describing the single leased mobile device and its policy allowlists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileSessionGrant {
    pub device_id: String,
    pub serial: String,
    pub name: String,
    pub platform: String,
    pub boot_id: String,
    pub guest: String,
    pub target_kind: MobileTargetKind,
    pub capabilities: Vec<String>,
    pub allowed_packages: Vec<String>,
    pub allowed_open_prefixes: Vec<String>,
    pub ttl: SignedDuration,
}

impl MobileSessionGrant {
    fn validate(&self) -> Result<(), String> {
        validate_token("device_id", &self.device_id, true)?;
        validate_token("serial", &self.serial, true)?;
        if self.target_kind == MobileTargetKind::Local {
            local_backend::validate_local_serial(&self.serial)?;
            let canonical = local_backend::canonical_local_device_id(&self.serial);
            if self.device_id != canonical {
                return Err(format!("local session device_id must equal '{canonical}'"));
            }
        }
        validate_token("boot_id", &self.boot_id, true)?;
        validate_token("name", &self.name, false)?;
        validate_token("platform", &self.platform, false)?;
        validate_token("guest", &self.guest, false)?;
        if self.ttl <= SignedDuration::ZERO {
            return Err("ttl must be strictly positive".into());
        }
        for (field, values) in [
            ("capabilities", &self.capabilities),
            ("allowed_packages", &self.allowed_packages),
            ("allowed_open_prefixes", &self.allowed_open_prefixes),
        ] {
            for entry in values {
                if entry.is_empty() || policy::has_ascii_ctl_byte(entry) {
                    return Err(format!(
                        "{field} entries must be non-empty without ASCII control bytes"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Outcome returned when revoking or shutting down a managed mobile session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeSummary {
    pub session_id: String,
    pub device_id: String,
    pub fence: u64,
    pub already_revoked: bool,
    pub aborted_in_flight: usize,
    pub backend_error: Option<String>,
}

type DaemonHttpConfig = (
    Option<Arc<dyn sw_bundle::network_role::GuestRunner>>,
    PathBuf,
);

/// Manages exclusive `ResourceKind::Device` sessions and their Unix domain socket brokers.
pub struct MobileSessionManager {
    state: Arc<Mutex<ManagerState>>,
    clock: Arc<dyn Clock>,
    daemon_http: Mutex<Option<DaemonHttpConfig>>,
}

impl std::fmt::Debug for MobileSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active = guard
            .sessions
            .values()
            .filter(|s| matches!(s.phase, SessionPhase::Active))
            .count();
        f.debug_struct("MobileSessionManager")
            .field("active_sessions", &active)
            .field("tracked_sessions", &guard.sessions.len())
            .finish_non_exhaustive()
    }
}

impl MobileSessionManager {
    /// Creates an in-memory broker manager using `clock` for lease timestamps and TTL expiry.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ManagerState::default())),
            clock,
            daemon_http: Mutex::new(None),
        }
    }

    /// Creates a broker manager whose monotonic per-device fences persist under `state_dir`.
    pub fn with_state_dir(clock: Arc<dyn Clock>, state_dir: PathBuf) -> Result<Self, String> {
        let store = MemoryLeaseStore::with_state_dir(&state_dir)?;
        Ok(Self {
            state: Arc::new(Mutex::new(ManagerState::new(store))),
            clock,
            daemon_http: Mutex::new(None),
        })
    }

    pub fn set_daemon_http_config(
        &self,
        guest_runner: Option<Arc<dyn sw_bundle::network_role::GuestRunner>>,
        socket_dir: PathBuf,
    ) {
        let mut guard = self
            .daemon_http
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some((guest_runner, socket_dir));
    }

    pub fn daemon_http_config(
        &self,
    ) -> Option<(
        Option<Arc<dyn sw_bundle::network_role::GuestRunner>>,
        PathBuf,
    )> {
        self.daemon_http
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn set_revoke_timeout(&self, timeout: std::time::Duration) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.revoke_timeout = timeout;
    }

    /// Acquires an exclusive `ResourceKind::Device` lease and starts a `0600` Unix socket broker.
    pub fn open_session(
        &self,
        socket_dir: &Path,
        grant: MobileSessionGrant,
        backend: Arc<dyn MobileToolBackend>,
    ) -> Result<ManagedSessionHandle, String> {
        grant.validate()?;
        ensure_private_dir(socket_dir)?;

        let now = self.clock.now();
        let expires_at = now
            .checked_add(grant.ttl)
            .map_err(|e| format!("invalid ttl overflow: {e}"))?;

        let (
            session_id,
            socket_path,
            lease_id,
            holder,
            fence,
            cancel_tx,
            cancel_rx,
            accept_stop_tx,
            accept_stop_rx,
            in_flight,
        ) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.reap_cleanup_tasks();
            let seq = guard.next_seq();
            let session_id = format!("mob-{}-{seq}", std::process::id());
            let socket_name = format!("m-{}-{seq}.sock", std::process::id());
            let socket_path = socket_dir.join(socket_name);
            let path_len = socket_path.as_os_str().len();
            if path_len > MANAGED_SESSION_SOCKET_MAX_BYTES {
                return Err(format!(
                    "socket path is {path_len} bytes; maximum allowed is {MANAGED_SESSION_SOCKET_MAX_BYTES}: {}",
                    socket_path.display()
                ));
            }
            let lease_id = LeaseId::from_parts(now, u128::from(seq));
            let holder = OperationId::from_parts(now, u128::from(seq));
            let req = LeaseRequest {
                resource: ResourceRef {
                    kind: ResourceKind::Device,
                    id: grant.device_id.clone(),
                    generation: 0,
                },
                holder,
                mode: Mode::ExclusiveWrite,
                ttl: grant.ttl,
                under: None,
            };
            let ManagerState { leases, store, .. } = &mut *guard;
            let _file_lock = store.lock_and_reload()?;
            if let Some(pending) = store.pending_cleanup_record(&grant.device_id) {
                return Err(format!(
                    "device '{}' has pending cleanup from prior incarnation ({}); reconcile first",
                    grant.device_id, pending.reason
                ));
            }
            if let Some(active) = store.active_holder(&grant.device_id) {
                return Err(format!(
                    "device '{}' already holds an active exclusive lease (fence {}, boot {})",
                    grant.device_id, active.fence, active.boot_id
                ));
            }
            let held = match leases
                .acquire(store, lease_id, req, now)
                .map_err(|e| format!("failed storing device lease: {e}"))?
            {
                Ok(held) => held,
                Err(LeaseError::Held {
                    holder: current_holder,
                    lease,
                    ..
                }) => {
                    return Err(format!(
                        "device '{}' already holds an active exclusive lease ({lease}, holder {current_holder})",
                        grant.device_id
                    ));
                }
                Err(other) => return Err(format!("failed acquiring device lease: {other}")),
            };
            if let Err(err) = store.mark_active_holder_locked(&grant, held.fence.get()) {
                let _ = leases.fence(store, held.lease);
                let _ = leases.release(store, held.lease, holder);
                return Err(err);
            }
            drop(_file_lock);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let (accept_stop_tx, accept_stop_rx) = watch::channel(false);
            let (cleanup_tx, cleanup_rx) = watch::channel(0u64);
            let in_flight = Arc::new(AtomicU64::new(0));
            guard.sessions.insert(
                session_id.clone(),
                SessionEntry {
                    session_id: session_id.clone(),
                    grant: grant.clone(),
                    lease_id: held.lease,
                    holder,
                    fence: held.fence.get(),
                    expires_at,
                    phase: SessionPhase::Active,
                    backend: Arc::clone(&backend),
                    cancel_tx: cancel_tx.clone(),
                    cleanup_tx,
                    cleanup_rx,
                    in_flight: Arc::clone(&in_flight),
                    last_backend_error: None,
                },
            );
            (
                session_id,
                socket_path,
                held.lease,
                holder,
                held.fence.get(),
                cancel_tx,
                cancel_rx,
                accept_stop_tx,
                accept_stop_rx,
                in_flight,
            )
        };

        let (listener, owner_uid, socket_identity) =
            match bind_session_socket(socket_dir, &socket_path) {
                Ok(triple) => triple,
                Err(err) => {
                    self.rollback_failed_open(&session_id, lease_id, holder);
                    let _ = accept_stop_tx.send(true);
                    let _ = cancel_tx.send(true);
                    return Err(err);
                }
            };

        let runtime = Arc::new(SessionRuntime {
            session_id: session_id.clone(),
            grant: grant.clone(),
            fence,
            expires_at,
            backend,
            cancel_rx,
            accept_stop_rx,
            in_flight,
            state: Arc::clone(&self.state),
            clock: Arc::clone(&self.clock),
        });

        let mut task = JoinSet::new();
        task.spawn(server::run_listener(listener, owner_uid, runtime));

        Ok(ManagedSessionHandle {
            manager_state: Arc::clone(&self.state),
            session_id,
            socket_path,
            socket_identity,
            lease_id,
            fence,
            expires_at,
            grant,
            cancel_tx,
            accept_stop_tx,
            task: Some(task),
            shut_down: false,
        })
    }

    fn rollback_failed_open(&self, session_id: &str, lease_id: LeaseId, holder: OperationId) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ManagerState {
            leases,
            store,
            sessions,
            ..
        } = &mut *guard;
        let _ = leases.fence(store, lease_id);
        let _ = leases.release(store, lease_id, holder);
        if let Some(entry) = sessions.remove(session_id) {
            let _ = store.clear_active_holder(&entry.grant.device_id);
        }
    }

    /// Revokes an active or cleanup-pending session, coalescing concurrent revokers.
    pub async fn revoke_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> Result<RevokeSummary, String> {
        revoke_session_inner(&self.state, session_id, reason).await
    }

    /// Automatically revokes and fences every active session for `device_id` whose `boot_id != new_boot_id`.
    pub async fn notify_boot_change(
        &self,
        device_id: &str,
        new_boot_id: &str,
    ) -> Vec<RevokeSummary> {
        let to_revoke: Vec<String> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .sessions
                .values()
                .filter(|s| {
                    matches!(s.phase, SessionPhase::Active)
                        && s.grant.device_id == device_id
                        && s.grant.boot_id != new_boot_id
                })
                .map(|s| s.session_id.clone())
                .collect()
        };
        let reason = format!("boot_id changed to {new_boot_id}");
        let mut summaries = Vec::with_capacity(to_revoke.len());
        for session_id in to_revoke {
            let managed = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.managed_handles.remove(&session_id)
            };
            let res = match managed {
                Some(handle) => handle.shutdown_with_reason(&reason).await,
                None => self.revoke_session(&session_id, &reason).await,
            };
            if let Ok(summary) = res {
                summaries.push(summary);
            }
        }
        summaries
    }

    /// Waits for any background cleanup tasks triggered by dropped session handles.
    #[cfg(test)]
    pub(crate) async fn drain_cleanup_tasks(&self) {
        loop {
            let mut batch = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                std::mem::take(&mut guard.cleanup_tasks)
            };
            if batch.is_empty() {
                break;
            }
            while batch.join_next().await.is_some() {}
        }
    }
}

/// Active handle owning a managed mobile session's Unix socket listener task and file.
pub struct ManagedSessionHandle {
    manager_state: Arc<Mutex<ManagerState>>,
    session_id: String,
    socket_path: PathBuf,
    socket_identity: SocketIdentity,
    lease_id: LeaseId,
    fence: u64,
    expires_at: jiff::Timestamp,
    grant: MobileSessionGrant,
    cancel_tx: watch::Sender<bool>,
    accept_stop_tx: watch::Sender<bool>,
    task: Option<JoinSet<()>>,
    shut_down: bool,
}

impl std::fmt::Debug for ManagedSessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedSessionHandle")
            .field("session_id", &self.session_id)
            .field("socket_path", &self.socket_path)
            .field("lease_id", &self.lease_id)
            .field("fence", &self.fence)
            .field("device_id", &self.grant.device_id)
            .field("boot_id", &self.grant.boot_id)
            .finish_non_exhaustive()
    }
}

impl ManagedSessionHandle {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    pub fn fence(&self) -> u64 {
        self.fence
    }

    pub fn boot_id(&self) -> &str {
        &self.grant.boot_id
    }

    pub fn expires_at(&self) -> jiff::Timestamp {
        self.expires_at
    }

    /// Returns a [`MobileNetworkConfig`] bound to this session's `boot_id`.
    pub fn mobile_binding(&self, instance: &str) -> MobileNetworkConfig {
        MobileNetworkConfig {
            instance: instance.to_owned(),
            boot_id: self.grant.boot_id.clone(),
        }
    }

    /// Invokes a caller-supplied reverse-binding hook with `(instance, boot_id)`.
    pub fn mobile_binding_with<T>(
        &self,
        instance: &str,
        reverse_hook: impl FnOnce(&str, &str) -> T,
    ) -> T {
        reverse_hook(instance, &self.grant.boot_id)
    }

    /// Revokes this session while keeping the listener up to answer `SessionRevoked`.
    pub async fn revoke(&self, reason: &str) -> Result<RevokeSummary, String> {
        match revoke_session_inner(&self.manager_state, &self.session_id, reason).await {
            Ok(summary) => Ok(summary),
            Err(err) if err.starts_with("unknown mobile session ") => {
                Ok(self.already_released_summary())
            }
            Err(err) => Err(err),
        }
    }

    /// Stops accepting new connections, revokes (waking in-flight handlers), drains listener,
    /// and removes the socket file only if its `(dev, ino)` still matches.
    ///
    /// Cancellation-safe: `self.shut_down` remains `false` until revocation, listener drain, and
    /// socket removal all finish, so cancelling this future mid-await still triggers `Drop`
    /// fallback fencing and cleanup.
    pub async fn shutdown(self) -> Result<RevokeSummary, String> {
        self.shutdown_with_reason("shutdown").await
    }

    pub(crate) async fn shutdown_with_reason(
        mut self,
        reason: &str,
    ) -> Result<RevokeSummary, String> {
        let _ = self.accept_stop_tx.send(true);
        let summary =
            match revoke_session_inner(&self.manager_state, &self.session_id, reason).await {
                Ok(summary) => Ok(summary),
                Err(err) if err.starts_with("unknown mobile session ") => {
                    Ok(self.already_released_summary())
                }
                Err(err) => Err(err),
            };
        if let Some(task) = self.task.take() {
            drain_listener(task).await;
        }
        remove_owned_socket(&self.socket_path, self.socket_identity);
        self.shut_down = true;
        summary
    }

    fn already_released_summary(&self) -> RevokeSummary {
        RevokeSummary {
            session_id: self.session_id.clone(),
            device_id: self.grant.device_id.clone(),
            fence: self.fence,
            already_revoked: true,
            aborted_in_flight: 0,
            backend_error: None,
        }
    }
}

impl Drop for ManagedSessionHandle {
    fn drop(&mut self) {
        if self.shut_down {
            return;
        }
        let _ = self.accept_stop_tx.send(true);
        let _ = self.cancel_tx.send(true);
        let task = self.task.take();
        let socket_path = self.socket_path.clone();
        let socket_identity = self.socket_identity;
        let session_id = self.session_id.clone();
        let state = Arc::clone(&self.manager_state);

        let mut guard = self
            .manager_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.reap_cleanup_tasks();
        if let Some(entry) = guard.sessions.get_mut(&session_id) {
            let lease_id = entry.lease_id;
            let grant = entry.grant.clone();
            let fence = entry.fence;
            if matches!(entry.phase, SessionPhase::Active) {
                entry.phase = SessionPhase::CleanupPending {
                    reason: "handle dropped".into(),
                };
            }
            let ManagerState { leases, store, .. } = &mut *guard;
            if let Some(lease) = leases.find(lease_id)
                && !lease.fenced
            {
                let _ = leases.fence(store, lease_id);
            }
            let _ = store.mark_pending_cleanup(&grant, fence, "handle dropped");
        }
        if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
            guard.cleanup_tasks.spawn_on(
                async move {
                    let _ = revoke_session_inner(&state, &session_id, "handle dropped").await;
                    if let Some(task) = task {
                        drain_listener(task).await;
                    }
                    remove_owned_socket(&socket_path, socket_identity);
                },
                &rt_handle,
            );
        } else {
            drop(task);
            remove_owned_socket(&socket_path, socket_identity);
        }
    }
}
