//! Durable enrolment registry and active process-group tracking for `hostdir`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sw_compute::{Action, ProviderError, ProviderRefusal, reason};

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
}

/// Thread-safe, cloneable registry of enrolled host directories with optional durable JSON
/// persistence and active process-group tracking for clean detach.
#[derive(Debug, Clone)]
pub struct HostdirRegistry {
    state_dir: Option<PathBuf>,
    state: Arc<Mutex<RegistryState>>,
}

impl HostdirRegistry {
    /// Creates an ephemeral in-memory registry (used when no `state_dir` is configured).
    pub fn in_memory() -> Self {
        Self {
            state_dir: None,
            state: Arc::new(Mutex::new(RegistryState::default())),
        }
    }

    /// Opens or initializes a durable registry under `state_dir`.
    pub fn open(state_dir: PathBuf) -> Result<Self, ProviderError> {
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
        Ok(Self {
            state_dir: Some(state_dir),
            state: Arc::new(Mutex::new(RegistryState {
                persisted,
                active_pgids: BTreeMap::new(),
            })),
        })
    }

    /// Returns the configured persistence directory, if any.
    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    /// Enrolls a host directory under `name`, validating the name and refusing sensitive roots.
    /// Re-enrolling an existing `name` bumps its monotonic `generation`.
    pub fn enroll(
        &self,
        name: &str,
        path: &Path,
        realm: Option<String>,
        routes: &[String],
    ) -> Result<EnrolledEntry, ProviderError> {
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

        let normalized_realm = realm.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = guard.persisted.next_generation.saturating_add(1);
        let routes_file = if !routes.is_empty() {
            let state_dir = self.state_dir.as_deref().ok_or_else(|| {
                ProviderRefusal::new(
                    reason::SW_PROVIDER_CONFIGURATION,
                    "explicit routes require hostdir state_dir to be configured",
                )
                .action(Action::CREATE)
                .resource(name)
            })?;
            let path = state_dir.join(ROUTES_DIR).join(name);
            let mut body = routes.join("\n");
            if !body.ends_with('\n') {
                body.push('\n');
            }
            write_private_durable(&path, body.as_bytes())?;
            Some(path)
        } else {
            self.state_dir
                .as_deref()
                .map(|dir| dir.join(ROUTES_DIR).join(name))
                .filter(|p| is_regular_file(p))
        };

        let entry = EnrolledEntry {
            name: name.to_owned(),
            canonical_root,
            realm: normalized_realm,
            generation,
            routes_file,
        };
        let mut next = guard.persisted.clone();
        next.next_generation = generation;
        next.entries.insert(name.to_owned(), entry.clone());
        self.persist_locked(&next)?;
        guard.persisted = next;
        Ok(entry)
    }

    /// Detaches `name`: kills tracked process groups, removes its enrolment record and its
    /// `<state_dir>/routes/<name>` file, and never deletes any file inside the enrolled folder.
    pub fn detach(&self, name: &str) -> Result<EnrolledEntry, ProviderError> {
        let (removed, pgids) = {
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
            let pgids = guard.active_pgids.remove(name).unwrap_or_default();
            let mut next = guard.persisted.clone();
            next.entries.remove(name);
            self.persist_locked(&next)?;
            guard.persisted = next;
            (existing, pgids)
        };

        for pgid in pgids {
            kill_pgid(pgid);
        }
        if let Some(state_dir) = &self.state_dir {
            let route_path = state_dir.join(ROUTES_DIR).join(name);
            let _ = sw_store::durable::remove(&route_path);
        }
        Ok(removed)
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

    /// Returns `<state_dir>/routes/<name>` if it exists as a regular file, else
    /// `<canonical_root>/.somewhere/routes` if it exists as a regular file inside `canonical_root`.
    pub fn routes_file(&self, name: &str) -> Option<PathBuf> {
        if let Some(state_dir) = &self.state_dir {
            let explicit = state_dir.join(ROUTES_DIR).join(name);
            if is_regular_file(&explicit) {
                return Some(explicit);
            }
        }
        let entry = self.get(name)?;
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

    /// Records an active process group spawned for `name`.
    pub fn register_pgid(&self, name: &str, pgid: u32) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .active_pgids
            .entry(name.to_owned())
            .or_default()
            .insert(pgid);
    }

    /// Removes a finished process group from tracking for `name`.
    pub fn unregister_pgid(&self, name: &str, pgid: u32) {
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
