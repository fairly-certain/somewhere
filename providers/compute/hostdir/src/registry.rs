//! Durable enrolment registry and active process-group tracking for `hostdir`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sw_compute::{Action, ProviderError, ProviderRefusal, reason};

use crate::managed_services;
use crate::routes_validate;

const ENROLMENTS_FILE: &str = "enrolments.json";
const ROUTES_DIR: &str = "routes";
const REPO_ROUTES_REL: &str = ".somewhere/routes";

/// One enrolled host directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledEntry {
    pub name: String,
    pub canonical_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routes_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedRegistry {
    #[serde(default)]
    next_generation: u64,
    #[serde(default)]
    entries: BTreeMap<String, EnrolledEntry>,
}

#[derive(Debug, Default)]
struct RegistryState {
    persisted: PersistedRegistry,
    /// Active process-group IDs spawned for each enrolled machine name.
    active_pgids: BTreeMap<String, BTreeSet<u32>>,
    /// Machine names currently undergoing `detach` (blocks new spawns and re-enrols).
    closing: BTreeSet<String>,
    /// Generation-scoped active execution reservations for clean detach coordination.
    active_execs: BTreeMap<(String, u64), usize>,
}

/// RAII reservation tying one in-flight execution or step to a specific enrolment generation.
#[derive(Debug)]
pub(crate) struct ExecReservation {
    registry: HostdirRegistry,
    name: String,
    generation: u64,
    canonical_root: PathBuf,
}

impl ExecReservation {
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }
}

impl Drop for ExecReservation {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (self.name.clone(), self.generation);
        if let Some(count) = guard.active_execs.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.active_execs.remove(&key);
            }
        }
    }
}

/// Thread-safe, cloneable registry of enrolled host directories with optional durable JSON
/// persistence and active process-group tracking for clean detach.
#[derive(Debug, Clone)]
pub struct HostdirRegistry {
    state_dir: Option<PathBuf>,
    service_state_dir: Option<PathBuf>,
    state: Arc<Mutex<RegistryState>>,
}

impl HostdirRegistry {
    /// Creates an ephemeral in-memory registry (used when no `state_dir` is configured).
    pub fn in_memory() -> Self {
        Self {
            state_dir: None,
            service_state_dir: None,
            state: Arc::new(Mutex::new(RegistryState::default())),
        }
    }

    /// Overrides the managed service state directory used during `detach` and reconciliation.
    #[must_use]
    pub fn with_service_state_dir(mut self, dir: PathBuf) -> Self {
        self.service_state_dir = Some(dir);
        self
    }

    /// Opens or initializes a durable registry under `state_dir` and reconciles any orphaned
    /// host-scoped managed services whose machine is not enrolled.
    pub fn open(state_dir: PathBuf) -> Result<Self, ProviderError> {
        Self::open_inner(state_dir, None)
    }

    /// Opens a durable registry with an explicit managed service state directory for
    /// orphan reconciliation and `detach` teardown.
    pub fn open_with_service_state_dir(
        state_dir: PathBuf,
        service_state_dir: PathBuf,
    ) -> Result<Self, ProviderError> {
        Self::open_inner(state_dir, Some(service_state_dir))
    }

    fn open_inner(
        state_dir: PathBuf,
        service_state_dir: Option<PathBuf>,
    ) -> Result<Self, ProviderError> {
        let enrolments_path = state_dir.join(ENROLMENTS_FILE);
        let persisted = match std::fs::read(&enrolments_path) {
            Ok(bytes) => serde_json::from_slice::<PersistedRegistry>(&bytes).map_err(|e| {
                ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("failed to parse {}: {e}", enrolments_path.display()),
                }
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PersistedRegistry::default(),
            Err(e) => {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!("failed to read {}: {e}", enrolments_path.display()),
                });
            }
        };

        if let Some(svc_dir) =
            managed_services::resolve_service_state_dir(service_state_dir.as_deref())
        {
            let enrolled: BTreeSet<String> = persisted.entries.keys().cloned().collect();
            for warning in managed_services::reconcile_orphaned_services(&svc_dir, &enrolled) {
                eprintln!("sw-provider-hostdir: orphan service cleanup warning: {warning}");
            }
        }

        Ok(Self {
            state_dir: Some(state_dir),
            service_state_dir,
            state: Arc::new(Mutex::new(RegistryState {
                persisted,
                active_pgids: BTreeMap::new(),
                closing: BTreeSet::new(),
                active_execs: BTreeMap::new(),
            })),
        })
    }

    /// Returns the configured persistence directory, if any.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Ensures a static seed enrolment matches the validated incoming spec without bumping
    /// `generation` or rewriting files when `(canonical_root, realm, routes)` are unchanged.
    pub(crate) fn ensure_seed(
        &self,
        name: &str,
        path: &Path,
        realm: Option<String>,
        routes: &[String],
    ) -> Result<EnrolledEntry, ProviderError> {
        let (canonical_root, normalized_realm) = validate_enroll_inputs(name, path, realm, routes)?;
        let incoming_routes = routes_validate::format_routes(routes);
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.persisted.entries.get(name)
                && !guard.closing.contains(name)
                && existing.canonical_root == canonical_root
                && existing.realm == normalized_realm
                && self.read_owned_route_content(existing.routes_file.as_deref()) == incoming_routes
            {
                return Ok(existing.clone());
            }
        }
        self.enroll(name, path, normalized_realm, routes)
    }

    /// Enrolls a host directory under `name`, validating the name, sensitive roots, and the
    /// complete route declaration slice before mutating state. Re-enrolling bumps `generation`.
    pub fn enroll(
        &self,
        name: &str,
        path: &Path,
        realm: Option<String>,
        routes: &[String],
    ) -> Result<EnrolledEntry, ProviderError> {
        let (canonical_root, normalized_realm) = validate_enroll_inputs(name, path, realm, routes)?;
        let formatted_routes = routes_validate::format_routes(routes);

        let (entry, old_routes_file) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.closing.contains(name) {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_CHANGED,
                    format!("hostdir {name} is currently detaching"),
                )
                .action(Action::CREATE)
                .resource(name)
                .into());
            }
            let generation = guard.persisted.next_generation.saturating_add(1);
            let new_routes_file = if let Some(body) = formatted_routes.as_deref() {
                let state_dir = self.state_dir.as_deref().ok_or_else(|| {
                    ProviderRefusal::new(
                        reason::SW_PROVIDER_CONFIGURATION,
                        "explicit routes require hostdir state_dir to be configured",
                    )
                    .action(Action::CREATE)
                    .resource(name)
                })?;
                let route_path = state_dir
                    .join(ROUTES_DIR)
                    .join(format!("{name}.g{generation}"));
                write_private_durable(&route_path, body.as_bytes())?;
                Some(route_path)
            } else {
                None
            };

            let entry = EnrolledEntry {
                name: name.to_owned(),
                canonical_root,
                realm: normalized_realm,
                generation,
                routes_file: new_routes_file.clone(),
            };
            let mut next = guard.persisted.clone();
            next.next_generation = generation;
            next.entries.insert(name.to_owned(), entry.clone());
            if let Err(err) = self.persist_locked(&next) {
                if let Some(created) = &new_routes_file {
                    self.remove_owned_route_file(created);
                }
                return Err(err);
            }
            let old_routes_file = guard
                .persisted
                .entries
                .get(name)
                .and_then(|prev| prev.routes_file.clone());
            guard.persisted = next;
            (entry, old_routes_file)
        };

        if let Some(old_path) = old_routes_file
            && entry.routes_file.as_deref() != Some(old_path.as_path())
        {
            self.remove_owned_route_file(&old_path);
        }
        Ok(entry)
    }

    /// Detaches `name`: blocks new spawns, kills tracked process groups, stops verified managed
    /// host services, persists removal durably, and only then clears tracking and the retired
    /// generation's route file. Never deletes any file inside the enrolled folder.
    pub fn detach(&self, name: &str) -> Result<EnrolledEntry, ProviderError> {
        let (existing, pgids) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(existing) = guard.persisted.entries.get(name).cloned() else {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("no enrolled hostdir named {name}"),
                )
                .action(Action::DELETE)
                .resource(name)
                .into());
            };
            if guard.closing.contains(name) {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("hostdir {name} is already detaching"),
                )
                .action(Action::DELETE)
                .resource(name)
                .into());
            }
            guard.closing.insert(name.to_owned());
            let pgids = guard.active_pgids.get(name).cloned().unwrap_or_default();
            (existing, pgids)
        };

        for pgid in pgids {
            kill_pgid(pgid);
        }

        if let Some(svc_dir) =
            managed_services::resolve_service_state_dir(self.service_state_dir.as_deref())
            && let Err(err) = managed_services::stop_managed_services_for(&svc_dir, name)
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.closing.remove(name);
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: err,
            });
        }

        let removed_routes_file = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = guard.persisted.clone();
            next.entries.remove(name);
            if let Err(err) = self.persist_locked(&next) {
                guard.closing.remove(name);
                return Err(err);
            }
            guard.persisted = next;
            guard.closing.remove(name);
            guard.active_pgids.remove(name);
            existing.routes_file.clone()
        };

        if let Some(route_path) = removed_routes_file {
            self.remove_owned_route_file(&route_path);
        }
        Ok(existing)
    }

    /// Returns all currently enrolled entries in deterministic name order.
    pub fn list(&self) -> Vec<EnrolledEntry> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.persisted.entries.values().cloned().collect()
    }

    /// Looks up one enrolled entry by name.
    pub fn get(&self, name: &str) -> Option<EnrolledEntry> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.persisted.entries.get(name).cloned()
    }

    /// Returns the enrolled entry's explicit generation-scoped route file if it exists as a
    /// regular file, else `<canonical_root>/.somewhere/routes` if it exists as a regular file
    /// inside `canonical_root`.
    pub fn routes_file(&self, name: &str) -> Option<PathBuf> {
        let entry = self.get(name)?;
        if let Some(explicit) = entry.routes_file
            && is_regular_file(&explicit)
        {
            return Some(explicit);
        }
        let dot_dir = entry.canonical_root.join(".somewhere");
        let dot_meta = std::fs::symlink_metadata(&dot_dir).ok()?;
        if !dot_meta.file_type().is_dir() {
            return None;
        }
        let candidate = entry.canonical_root.join(REPO_ROUTES_REL);
        let cand_meta = std::fs::symlink_metadata(&candidate).ok()?;
        if !cand_meta.file_type().is_file() {
            return None;
        }
        let canon = std::fs::canonicalize(&candidate).ok()?;
        canon.starts_with(&entry.canonical_root).then_some(canon)
    }

    /// Reserves an execution slot for the current generation of `name`, refusing if absent
    /// or currently detaching.
    pub(crate) fn begin_exec(&self, name: &str) -> Result<ExecReservation, ProviderError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closing.contains(name) {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("hostdir {name} is detaching"),
            )
            .action(Action::EXEC)
            .resource(name)
            .into());
        }
        let Some(entry) = guard.persisted.entries.get(name).cloned() else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("no enrolled hostdir named {name}"),
            )
            .action(Action::EXEC)
            .resource(name)
            .into());
        };
        *guard
            .active_execs
            .entry((name.to_owned(), entry.generation))
            .or_insert(0) += 1;
        Ok(ExecReservation {
            registry: self.clone(),
            name: name.to_owned(),
            generation: entry.generation,
            canonical_root: entry.canonical_root,
        })
    }

    /// Returns whether `name` is still enrolled at `generation` and not detaching.
    pub(crate) fn is_reservation_live(&self, name: &str, generation: u64) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.closing.contains(name)
            && guard
                .persisted
                .entries
                .get(name)
                .is_some_and(|e| e.generation == generation)
    }

    /// Records an active process group spawned for `(name, generation)`.
    /// Returns `false` if `detach` or re-enrolment raced in; caller must kill `-pgid` immediately.
    pub(crate) fn register_pgid(&self, name: &str, generation: u64, pgid: u32) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.closing.contains(name)
            || !guard
                .persisted
                .entries
                .get(name)
                .is_some_and(|e| e.generation == generation)
        {
            return false;
        }
        guard
            .active_pgids
            .entry(name.to_owned())
            .or_default()
            .insert(pgid);
        true
    }

    /// Removes a finished process group from tracking for `name`.
    pub(crate) fn unregister_pgid(&self, name: &str, pgid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(set) = guard.active_pgids.get_mut(name) {
            set.remove(&pgid);
            if set.is_empty() {
                guard.active_pgids.remove(name);
            }
        }
    }

    /// Returns the number of currently tracked process groups for `name`.
    #[cfg(test)]
    pub(crate) fn active_pgid_count(&self, name: &str) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.active_pgids.get(name).map_or(0, BTreeSet::len)
    }

    /// Returns whether `name` is currently marked as closing during `detach`.
    #[cfg(test)]
    pub(crate) fn is_closing(&self, name: &str) -> bool {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.closing.contains(name)
    }

    fn read_owned_route_content(&self, route_path: Option<&Path>) -> Option<String> {
        let path = route_path?;
        let state_dir = self.state_dir.as_deref()?;
        let routes_dir = state_dir.join(ROUTES_DIR);
        if path.parent() != Some(routes_dir.as_path()) || !is_regular_file(path) {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    fn remove_owned_route_file(&self, path: &Path) {
        let Some(state_dir) = &self.state_dir else {
            return;
        };
        let routes_dir = state_dir.join(ROUTES_DIR);
        if path.parent() == Some(routes_dir.as_path()) {
            // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort cleanup of stale route file
            let _ = sw_store::durable::remove(path);
        }
    }

    fn persist_locked(&self, persisted: &PersistedRegistry) -> Result<(), ProviderError> {
        let Some(state_dir) = &self.state_dir else {
            return Ok(());
        };
        std::fs::create_dir_all(state_dir).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("create state dir {}: {e}", state_dir.display()),
        })?;
        let path = state_dir.join(ENROLMENTS_FILE);
        let bytes = serde_json::to_vec_pretty(persisted).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("serialize enrolments: {e}"),
        })?;
        sw_store::durable::replace(&path, &bytes).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("persist {}: {e}", path.display()),
        })
    }
}

fn validate_enroll_inputs(
    name: &str,
    path: &Path,
    realm: Option<String>,
    routes: &[String],
) -> Result<(PathBuf, Option<String>), ProviderError> {
    validate_name(name)?;
    let canonical_root = std::fs::canonicalize(path).map_err(|e| {
        ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!("cannot resolve enrolled path {}: {e}", path.display()),
        )
        .action(Action::CREATE)
        .resource(name)
    })?;
    let meta = std::fs::metadata(&canonical_root).map_err(|e| {
        ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!(
                "cannot inspect enrolled path {}: {e}",
                canonical_root.display()
            ),
        )
        .action(Action::CREATE)
        .resource(name)
    })?;
    if !meta.is_dir() {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!(
                "enrolled path {} is not a directory",
                canonical_root.display()
            ),
        )
        .action(Action::CREATE)
        .resource(name)
        .into());
    }
    refuse_sensitive_root(name, &canonical_root)?;
    routes_validate::validate_routes(name, routes)?;
    let normalized_realm = realm.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    Ok((canonical_root, normalized_realm))
}

/// Validates an enrolment name matches `[a-z0-9][a-z0-9-]{0,62}`.
pub(crate) fn validate_name(name: &str) -> Result<(), ProviderError> {
    let bytes = name.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if valid {
        Ok(())
    } else {
        Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!("invalid hostdir name {name:?}: expected [a-z0-9][a-z0-9-]{{0,62}}"),
        )
        .action(Action::CREATE)
        .resource(name)
        .into())
    }
}

fn refuse_sensitive_root(name: &str, canonical_root: &Path) -> Result<(), ProviderError> {
    let refuse = |detail: &str| -> Result<(), ProviderError> {
        Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            format!(
                "refusing to enroll sensitive path {}: {detail}",
                canonical_root.display()
            ),
        )
        .action(Action::CREATE)
        .resource(name)
        .into())
    };
    if canonical_root == Path::new("/") {
        return refuse("filesystem root is forbidden");
    }
    if let Some(home_raw) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home_path = PathBuf::from(home_raw);
        let home = std::fs::canonicalize(&home_path).unwrap_or(home_path);
        if canonical_root == home {
            return refuse("home directory itself is forbidden");
        }
        for rel in [".ssh", ".config/somewhere", ".local/state/somewhere"] {
            let raw_sub = home.join(rel);
            let canon_sub = std::fs::canonicalize(&raw_sub).unwrap_or_else(|_| raw_sub.clone());
            if canonical_root.starts_with(&raw_sub) || canonical_root.starts_with(&canon_sub) {
                return refuse("sensitive credential or daemon state directory is forbidden");
            }
        }
    }
    Ok(())
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn write_private_durable(path: &Path, bytes: &[u8]) -> Result<(), ProviderError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("create directory {}: {e}", parent.display()),
        })?;
    }
    let mut tmp_name = OsString::from(path.file_name().unwrap_or_default());
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort removal of any stale .tmp before create_private
    let _ = sw_store::durable::remove(&tmp);
    let mut file = sw_store::durable::create_private(&tmp).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("create private file {}: {e}", tmp.display()),
    })?;
    file.write_all(bytes).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("write private file {}: {e}", tmp.display()),
    })?;
    file.sync_all().map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("sync private file {}: {e}", tmp.display()),
    })?;
    drop(file);
    sw_store::durable::rename(&tmp, path).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("commit private file {}: {e}", path.display()),
    })
}

/// Sends SIGKILL to a tracked process group using safe `rustix`.
pub(crate) fn kill_pgid(pgid: u32) {
    if let Some(pid) = i32::try_from(pgid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}
