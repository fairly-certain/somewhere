//! Lease storage (in-memory or durably persisted monotonic fences and pending cleanups guarded
//! by an OS `flock`), session runtime state, and private `(dev, ino)`-checked Unix-socket
//! binding helpers.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_compute::Clock;
use sw_kernel_types::{LeaseId, LeaseState, LeaseStore, OperationId};
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::backend::MobileToolBackend;
use super::revoke::REVOKE_BACKEND_TIMEOUT;
use super::socket::ensure_private_dir;
use super::{ManagedSessionHandle, MobileSessionGrant, MobileTargetKind, policy};

const FENCES_FILE_NAME: &str = "mobile-fences.json";
const FENCES_LOCK_NAME: &str = "mobile-fences.lock";

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DeviceRecord {
    #[serde(default)]
    pub(super) reason: String,
    #[serde(default)]
    pub(super) guest: String,
    #[serde(default)]
    pub(super) boot_id: String,
    #[serde(default)]
    pub(super) serial: String,
    #[serde(default)]
    pub(super) target_kind: MobileTargetKind,
    #[serde(default)]
    pub(super) fence: u64,
}

impl DeviceRecord {
    pub(super) fn from_grant(grant: &MobileSessionGrant, fence: u64, reason: &str) -> Self {
        Self {
            reason: reason.to_owned(),
            guest: grant.guest.clone(),
            boot_id: grant.boot_id.clone(),
            serial: grant.serial.clone(),
            target_kind: grant.target_kind,
            fence,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    fences: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    active_holders: BTreeMap<String, DeviceRecord>,
    #[serde(default)]
    pending_cleanups: BTreeMap<String, DeviceRecord>,
}

/// [`LeaseStore`] tracking lease rows, strictly monotonic fences, active holders, and durable
/// pending cleanups across releases, concurrent managers sharing `state_dir`, and restarts.
#[derive(Debug, Default)]
pub struct MemoryLeaseStore {
    leases: BTreeMap<String, String>,
    fences: BTreeMap<(String, String), u64>,
    active_holders: BTreeMap<String, DeviceRecord>,
    pending_cleanups: BTreeMap<String, DeviceRecord>,
    fence_file: Option<PathBuf>,
    lock_file: Option<PathBuf>,
}

impl MemoryLeaseStore {
    /// Creates a store whose per-device fences, active holders, and pending cleanups persist
    /// atomically under `state_dir`, coordinated with an exclusive OS file lock.
    pub fn with_state_dir(state_dir: &Path) -> Result<Self, String> {
        ensure_private_dir(state_dir)?;
        let fence_file = state_dir.join(FENCES_FILE_NAME);
        let lock_file = state_dir.join(FENCES_LOCK_NAME);
        let _lock = acquire_state_lock(&lock_file)?;
        let persisted = load_persisted_state(&fence_file)?;
        let fences = flatten_fences(persisted.fences);
        Ok(Self {
            leases: BTreeMap::new(),
            fences,
            active_holders: persisted.active_holders,
            pending_cleanups: persisted.pending_cleanups,
            fence_file: Some(fence_file),
            lock_file: Some(lock_file),
        })
    }

    /// Acquires the OS file lock (when durable) and merges the latest on-disk state.
    pub(super) fn lock_and_reload(&mut self) -> Result<Option<File>, String> {
        let Some(lock_path) = &self.lock_file else {
            return Ok(None);
        };
        let lock = acquire_state_lock(lock_path)?;
        self.reload_locked()?;
        Ok(Some(lock))
    }

    fn reload_locked(&mut self) -> Result<(), String> {
        let Some(path) = &self.fence_file else {
            return Ok(());
        };
        let persisted = load_persisted_state(path)?;
        for ((kind, id), fence) in flatten_fences(persisted.fences) {
            let entry = self.fences.entry((kind, id)).or_insert(0);
            if fence > *entry {
                *entry = fence;
            }
        }
        self.active_holders = persisted.active_holders;
        self.pending_cleanups = persisted.pending_cleanups;
        Ok(())
    }

    pub(super) fn active_holder(&self, device_id: &str) -> Option<&DeviceRecord> {
        self.active_holders.get(device_id)
    }

    pub(super) fn pending_cleanup_record(&self, device_id: &str) -> Option<&DeviceRecord> {
        self.pending_cleanups.get(device_id)
    }

    pub(super) fn mark_active_holder_locked(
        &mut self,
        grant: &MobileSessionGrant,
        fence: u64,
    ) -> Result<(), String> {
        let prev = self.active_holders.insert(
            grant.device_id.clone(),
            DeviceRecord::from_grant(grant, fence, "active"),
        );
        if let Err(err) = self.persist_state() {
            match prev {
                Some(old) => {
                    self.active_holders.insert(grant.device_id.clone(), old);
                }
                None => {
                    self.active_holders.remove(&grant.device_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn clear_active_holder(&mut self, device_id: &str) -> Result<(), String> {
        let _lock = self.lock_and_reload()?;
        let Some(prev) = self.active_holders.remove(device_id) else {
            return Ok(());
        };
        if let Err(err) = self.persist_state() {
            self.active_holders.insert(device_id.to_owned(), prev);
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn mark_pending_cleanup(
        &mut self,
        grant: &MobileSessionGrant,
        fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        let _lock = self.lock_and_reload()?;
        let prev_active = self.active_holders.remove(&grant.device_id);
        let prev_pending = self.pending_cleanups.insert(
            grant.device_id.clone(),
            DeviceRecord::from_grant(grant, fence, reason),
        );
        if let Err(err) = self.persist_state() {
            if let Some(old) = prev_active {
                self.active_holders.insert(grant.device_id.clone(), old);
            }
            match prev_pending {
                Some(old) => {
                    self.pending_cleanups.insert(grant.device_id.clone(), old);
                }
                None => {
                    self.pending_cleanups.remove(&grant.device_id);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn clear_pending_cleanup(&mut self, device_id: &str) -> Result<(), String> {
        let _lock = self.lock_and_reload()?;
        let prev_active = self.active_holders.remove(device_id);
        let prev_pending = self.pending_cleanups.remove(device_id);
        if prev_active.is_none() && prev_pending.is_none() {
            return Ok(());
        }
        if let Err(err) = self.persist_state() {
            if let Some(old) = prev_active {
                self.active_holders.insert(device_id.to_owned(), old);
            }
            if let Some(old) = prev_pending {
                self.pending_cleanups.insert(device_id.to_owned(), old);
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn durable_snapshot(
        &mut self,
    ) -> (
        BTreeMap<String, BTreeMap<String, u64>>,
        BTreeMap<String, String>,
    ) {
        if let Ok(_lock) = self.lock_and_reload() {
            // Merged freshest state from disk when durable.
        }
        let pending = self
            .pending_cleanups
            .iter()
            .map(|(k, v)| (k.clone(), v.reason.clone()))
            .collect();
        (nest_fences(&self.fences), pending)
    }

    fn persist_state(&self) -> Result<(), String> {
        let Some(path) = &self.fence_file else {
            return Ok(());
        };
        let state = PersistedState {
            fences: nest_fences(&self.fences),
            active_holders: self.active_holders.clone(),
            pending_cleanups: self.pending_cleanups.clone(),
        };
        let bytes = serde_json::to_vec(&state)
            .map_err(|e| format!("failed encoding mobile fences: {e}"))?;
        sw_store::durable::replace(path, &bytes)
            .map_err(|e| format!("failed persisting mobile fences {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed securing mobile fences {}: {e}", path.display()))?;
        Ok(())
    }
}

fn acquire_state_lock(lock_path: &Path) -> Result<File, String> {
    if let Ok(meta) = std::fs::symlink_metadata(lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "refusing symlink or non-file mobile fence lock: {}",
            lock_path.display()
        ));
    }
    let file = match sw_store::durable::create_private(lock_path) {
        Ok(f) => f,
        Err(_) => File::open(lock_path).map_err(|e| {
            format!(
                "failed opening mobile fence lock {}: {e}",
                lock_path.display()
            )
        })?,
    };
    let meta = file.metadata().map_err(|e| {
        format!(
            "failed stating mobile fence lock {}: {e}",
            lock_path.display()
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "mobile fence lock is not a regular file: {}",
            lock_path.display()
        ));
    }
    std::fs::set_permissions(lock_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "failed securing mobile fence lock {}: {e}",
            lock_path.display()
        )
    })?;
    file.lock().map_err(|e| {
        format!(
            "failed locking mobile fence lock {}: {e}",
            lock_path.display()
        )
    })?;
    Ok(file)
}

fn flatten_fences(
    nested: BTreeMap<String, BTreeMap<String, u64>>,
) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    for (kind, entries) in nested {
        for (id, fence) in entries {
            out.insert((kind.clone(), id), fence);
        }
    }
    out
}

fn nest_fences(
    fences: &BTreeMap<(String, String), u64>,
) -> BTreeMap<String, BTreeMap<String, u64>> {
    let mut nested: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for ((kind, id), fence) in fences {
        nested
            .entry(kind.clone())
            .or_default()
            .insert(id.clone(), *fence);
    }
    nested
}

fn load_persisted_state(path: &Path) -> Result<PersistedState, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!(
                    "refusing symlink or non-file mobile fence store: {}",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedState::default());
        }
        Err(err) => {
            return Err(format!(
                "failed inspecting mobile fence store {}: {err}",
                path.display()
            ));
        }
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed reading mobile fence store {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid mobile fence store {}: {e}", path.display()))
}

impl LeaseStore for MemoryLeaseStore {
    type Error = String;

    fn read_fence(&self, kind: &str, id: &str) -> Result<Option<u64>, Self::Error> {
        Ok(self.fences.get(&(kind.to_owned(), id.to_owned())).copied())
    }

    fn write_lease(&mut self, id: LeaseId, body: &str) -> Result<(), Self::Error> {
        self.leases.insert(id.to_string(), body.to_owned());
        Ok(())
    }

    fn write_fence(&mut self, kind: &str, id: &str, fence: u64) -> Result<(), Self::Error> {
        let key = (kind.to_owned(), id.to_owned());
        let prev = self.fences.get(&key).copied();
        if prev.is_some_and(|p| p >= fence) {
            return Ok(());
        }
        self.fences.insert(key.clone(), fence);
        if let Err(err) = self.persist_state() {
            match prev {
                Some(p) => {
                    self.fences.insert(key, p);
                }
                None => {
                    self.fences.remove(&key);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn delete_lease(&mut self, id: LeaseId) -> Result<(), Self::Error> {
        self.leases.remove(&id.to_string());
        Ok(())
    }

    fn encode_error(&self, error: serde_json::Error) -> Self::Error {
        error.to_string()
    }
}

/// Explicit lifecycle phase for a managed mobile session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SessionPhase {
    Active,
    Revoking { reason: String },
    CleanupPending { reason: String },
    Released,
}

impl SessionPhase {
    pub(super) fn reason(&self) -> Option<&str> {
        match self {
            Self::Active | Self::Released => None,
            Self::Revoking { reason } | Self::CleanupPending { reason } => Some(reason),
        }
    }
}

pub(super) struct SessionEntry {
    pub(super) session_id: String,
    pub(super) grant: MobileSessionGrant,
    pub(super) lease_id: LeaseId,
    pub(super) holder: OperationId,
    pub(super) fence: u64,
    pub(super) expires_at: Timestamp,
    pub(super) phase: SessionPhase,
    pub(super) backend: Arc<dyn MobileToolBackend>,
    pub(super) cancel_tx: watch::Sender<bool>,
    pub(super) cleanup_tx: watch::Sender<u64>,
    pub(super) cleanup_rx: watch::Receiver<u64>,
    pub(super) in_flight: Arc<AtomicU64>,
    pub(super) last_backend_error: Option<String>,
}

pub(super) struct ManagerState {
    pub(super) leases: LeaseState,
    pub(super) store: MemoryLeaseStore,
    pub(super) sessions: BTreeMap<String, SessionEntry>,
    pub(super) managed_handles: BTreeMap<String, ManagedSessionHandle>,
    pub(super) cleanup_tasks: JoinSet<()>,
    pub(super) revoke_timeout: Duration,
    seq: u64,
}

impl Default for ManagerState {
    fn default() -> Self {
        Self {
            leases: LeaseState::default(),
            store: MemoryLeaseStore::default(),
            sessions: BTreeMap::new(),
            managed_handles: BTreeMap::new(),
            cleanup_tasks: JoinSet::new(),
            revoke_timeout: REVOKE_BACKEND_TIMEOUT,
            seq: 0,
        }
    }
}

impl ManagerState {
    pub(super) fn new(store: MemoryLeaseStore) -> Self {
        Self {
            store,
            ..Self::default()
        }
    }

    pub(super) fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub(super) fn reap_cleanup_tasks(&mut self) {
        while self.cleanup_tasks.try_join_next().is_some() {}
    }
}

/// Shared runtime handle given to the per-session Unix socket listener task.
pub(crate) struct SessionRuntime {
    pub(crate) session_id: String,
    pub(crate) grant: MobileSessionGrant,
    pub(crate) fence: u64,
    pub(crate) expires_at: Timestamp,
    pub(crate) backend: Arc<dyn MobileToolBackend>,
    pub(crate) cancel_rx: watch::Receiver<bool>,
    pub(crate) accept_stop_rx: watch::Receiver<bool>,
    pub(crate) in_flight: Arc<AtomicU64>,
    pub(super) state: Arc<Mutex<ManagerState>>,
    pub(super) clock: Arc<dyn Clock>,
}

impl SessionRuntime {
    /// Checks whether the session is active, its kernel lease is unfenced, and `clock.now() < expires_at`.
    pub(crate) fn check_live(&self) -> Result<(), String> {
        let now = self.clock.now();
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = guard.sessions.get(&self.session_id) else {
            return Err("managed session no longer exists".into());
        };
        if let Some(reason) = entry.phase.reason() {
            return Err(format!("managed session revoked: {reason}"));
        }
        if matches!(entry.phase, SessionPhase::Released) {
            return Err("managed session released".into());
        }
        if now >= entry.expires_at {
            return Err("managed session expired".into());
        }
        let Some(lease) = guard.leases.find(entry.lease_id) else {
            return Err("managed session lease is no longer held".into());
        };
        if lease.fenced || lease.fence.get() != entry.fence {
            return Err("managed session lease fence is no longer current".into());
        }
        Ok(())
    }

    pub(crate) fn remaining_ttl(&self) -> SignedDuration {
        self.expires_at.duration_since(self.clock.now())
    }
}

pub(super) fn validate_token(
    field: &str,
    value: &str,
    reject_flag_or_ws: bool,
) -> Result<(), String> {
    if value.is_empty() || policy::has_ascii_ctl_byte(value) {
        return Err(format!(
            "{field} must be non-empty without ASCII control bytes"
        ));
    }
    if reject_flag_or_ws {
        if value.starts_with('-') {
            return Err(format!("{field} must not start with '-'"));
        }
        if value.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(format!("{field} must not contain whitespace"));
        }
    }
    Ok(())
}
