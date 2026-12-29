//! Persistent file-backed state for `sw-testcloud`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::time::now_utc;

use crate::TestCloudError;

/// How long the cloud keeps a write's record under its `Idempotency-Key`.
pub const KEPT_FOR: SignedDuration = SignedDuration::from_secs(24 * 3600);

/// Clock callback type for deterministic tests.
pub type ClockFn = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// A cloud machine record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Machine {
    /// Stable identifier while the machine exists (`m-<n>`).
    pub id: String,
    /// Unique machine name.
    pub name: String,
    /// `"stopped"` or `"running"`.
    pub state: String,
    /// Revision at the machine's last change.
    pub generation: u64,
    /// Free-text key/value labels.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// UTC creation timestamp.
    pub created_at: Timestamp,
}

/// A capture of a stopped machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capture {
    /// Capture identifier (`c-<n>`).
    pub id: String,
    /// Source machine name.
    pub machine: String,
    /// Copied labels from the source machine.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// UTC creation timestamp.
    pub created_at: Timestamp,
}

/// Stored idempotent write record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Operation {
    /// Caller's `Idempotency-Key`.
    pub key: String,
    /// HTTP method.
    pub method: String,
    /// Request path and query string.
    pub path: String,
    /// Request fingerprint kept out of API responses.
    #[serde(skip)]
    pub fingerprint: String,
    /// HTTP status returned by the original write.
    pub status: u16,
    /// JSON response body returned by the original write.
    pub response: Value,
    /// UTC timestamp when the write completed.
    pub at: Timestamp,
}

/// On-disk JSON state of the cloud.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Monotonic revision counter across all state changes.
    #[serde(default)]
    pub revision: u64,
    /// Counter for generating `m-<n>` and `c-<n>` IDs.
    #[serde(default)]
    pub next: u64,
    /// Machines keyed by name.
    #[serde(default)]
    pub machines: BTreeMap<String, Machine>,
    /// Captures keyed by ID.
    #[serde(default)]
    pub captures: BTreeMap<String, Capture>,
    /// Operations keyed by `Idempotency-Key`.
    #[serde(default)]
    pub operations: BTreeMap<String, Operation>,
    /// Operation fingerprints stored separately so `GET /v1/operations/{key}` omits them.
    #[serde(default)]
    pub fingerprints: HashMap<String, String>,
}

/// Standard JSON error body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Failure {
    /// Short error code.
    pub error: String,
    /// Human-readable description.
    pub message: String,
    /// Optional machine state when relevant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Optional cloud revision when relevant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

impl Failure {
    /// Builds a simple error payload with no state or revision.
    pub(crate) fn new(error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
            state: None,
            revision: None,
        }
    }

    /// Builds an error payload carrying the machine's current state.
    pub(crate) fn with_state(
        error: impl Into<String>,
        message: impl Into<String>,
        state: impl Into<String>,
    ) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
            state: Some(state.into()),
            revision: None,
        }
    }

    /// Builds an error payload carrying the cloud's current revision.
    pub(crate) fn with_revision(
        error: impl Into<String>,
        message: impl Into<String>,
        revision: u64,
    ) -> Self {
        Self {
            error: error.into(),
            message: message.into(),
            state: None,
            revision: Some(revision),
        }
    }
}

/// File-backed cloud store and configuration.
pub struct Cloud {
    pub(crate) path: PathBuf,
    pub(crate) disks: PathBuf,
    pub(crate) token: String,
    pub(crate) state: State,
    pub(crate) now: ClockFn,
}

impl std::fmt::Debug for Cloud {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cloud")
            .field("path", &self.path)
            .field("disks", &self.disks)
            .field("revision", &self.state.revision)
            .field("machines", &self.state.machines.len())
            .field("captures", &self.state.captures.len())
            .field("operations", &self.state.operations.len())
            .finish_non_exhaustive()
    }
}

impl Cloud {
    /// Opens an existing `state.json` or initializes empty state, creating `disks` (`0700`).
    pub fn open(path: PathBuf, disks: PathBuf, token: String) -> Result<Self, TestCloudError> {
        Self::open_with_clock(path, disks, token, Arc::new(now_utc))
    }

    /// Opens cloud state with an injectable clock.
    pub fn open_with_clock(
        path: PathBuf,
        disks: PathBuf,
        token: String,
        now: ClockFn,
    ) -> Result<Self, TestCloudError> {
        let mut state = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<State>(&bytes)
                .map_err(|e| TestCloudError::Message(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
            Err(e) => {
                return Err(TestCloudError::Message(format!("{}: {e}", path.display())));
            }
        };
        for (key, op) in &mut state.operations {
            if let Some(fp) = state.fingerprints.get(key) {
                op.fingerprint.clone_from(fp);
            }
        }
        ensure_dir(&disks, 0o700)?;
        Ok(Self {
            path,
            disks,
            token,
            state,
            now,
        })
    }

    /// Atomically persists `state.json` via temporary sibling and rename.
    pub(crate) fn save(&mut self) -> Result<(), TestCloudError> {
        self.state.fingerprints.clear();
        for (key, op) in &self.state.operations {
            self.state
                .fingerprints
                .insert(key.clone(), op.fingerprint.clone());
        }
        let bytes = serde_json::to_vec(&self.state)
            .map_err(|e| TestCloudError::Message(format!("marshal state: {e}")))?;
        write_atomic(&self.path, &bytes, 0o600, 0o700)?;
        Ok(())
    }

    pub(crate) fn expire(&mut self) {
        let now = (self.now)();
        let cut = now.checked_sub(KEPT_FOR).unwrap_or(now);
        self.state.operations.retain(|_, op| op.at >= cut);
    }

    pub(crate) fn changed(&mut self) -> u64 {
        self.state.revision += 1;
        self.state.revision
    }

    pub(crate) fn next_id(&mut self, prefix: &str) -> String {
        self.state.next += 1;
        format!("{prefix}{}", self.state.next)
    }
}

/// Validates a machine name: 1 to 128 bytes of `a-z`, `0-9`, `.`, `_`, or `-`.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
}

/// Returns true if `labels` matches every `k=v` filter.
pub(crate) fn matches_labels(labels: &BTreeMap<String, String>, filters: &[String]) -> bool {
    for f in filters {
        let (k, v) = match f.split_once('=') {
            Some((k, v)) => (k, v),
            None => (f.as_str(), ""),
        };
        let actual = labels.get(k).map_or("", String::as_str);
        if actual != v {
            return false;
        }
    }
    true
}

/// Normalizes a relative `dir` under `home`, mirroring Go's `filepath.Join(home, filepath.Clean("/"+dir))`.
pub(crate) fn resolve_machine_dir(home: &Path, rel: &str) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => cleaned.push(part),
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    home.join(cleaned)
}

/// Replaces `to` with a copy of regular files and directories under `from`, skipping symlinks.
pub(crate) fn copy_tree(from: &Path, to: &Path) -> Result<(), TestCloudError> {
    if to.exists() {
        fs::remove_dir_all(to)
            .map_err(|e| TestCloudError::Message(format!("remove {}: {e}", to.display())))?;
    }
    ensure_dir(to, 0o700)?;
    copy_dir_contents(from, to)
}

fn copy_dir_contents(from: &Path, to: &Path) -> Result<(), TestCloudError> {
    let entries = fs::read_dir(from)
        .map_err(|e| TestCloudError::Message(format!("read_dir {}: {e}", from.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            TestCloudError::Message(format!("read_dir entry {}: {e}", from.display()))
        })?;
        let src = entry.path();
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| TestCloudError::Message(format!("stat {}: {e}", src.display())))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        let dst = to.join(entry.file_name());
        if ft.is_dir() {
            ensure_dir(&dst, 0o700)?;
            copy_dir_contents(&src, &dst)?;
        } else if ft.is_file() {
            let bytes = fs::read(&src)
                .map_err(|e| TestCloudError::Message(format!("read {}: {e}", src.display())))?;
            write_atomic(&dst, &bytes, 0o600, 0o700)?;
        }
    }
    Ok(())
}
