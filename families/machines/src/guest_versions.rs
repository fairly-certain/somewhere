//! Persistent guest version tracking store (`<state_dir>/guest-versions.json`).
//!
//! Records the last observed `sw-guestd` and guest `sw` version/commit metadata per canonical
//! machine key (`<kind>/<name>` or machine resource ID) so sleeping VMs retain accurate drift
//! status across VM sleep and `swd` restarts. Files are written atomically as `0600` regular
//! files (`create_private` + `sync_all` + `rename` + folder sync) and read bounded (`<= 256 KiB`)
//! while refusing symlinks via `symlink_metadata`, `O_NOFOLLOW`, and `(dev, ino)` verification.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

/// Default file name inside the daemon state directory.
pub const GUEST_VERSIONS_FILENAME: &str = "guest-versions.json";

/// Schema version stored in `guest-versions.json`.
pub const GUEST_VERSIONS_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of `guest-versions.json` (256 KiB).
pub const MAX_GUEST_VERSIONS_BYTES: usize = 256 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Last observed version metadata for one machine's guest binaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestVersionRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guestd_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guestd_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_control_protocol: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_sw_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
}

impl GuestVersionRecord {
    /// Returns `true` when this record lags the host's target version or commit.
    ///
    /// Commit comparison is performed whenever both observed and target commits are known
    /// (supporting exact match and >=7-char hex prefix match for short vs full SHAs).
    /// Version comparison checks `guestd_version` against `target_version` when commit
    /// comparison did not already match for `sw-guestd`.
    pub fn is_lagging(&self, target_version: Option<&str>, target_commit: Option<&str>) -> bool {
        let tv = clean_opt(target_version);
        let tc = clean_opt(target_commit);
        if tv.is_none() && tc.is_none() {
            return false;
        }
        let gv = clean_opt(self.guestd_version.as_deref());
        let gc = clean_opt(self.guestd_commit.as_deref());
        let sc = clean_opt(self.guest_sw_commit.as_deref());

        if let (Some(obs_c), Some(tgt_c)) = (gc, tc) {
            if !commits_match(obs_c, tgt_c) {
                return true;
            }
        } else if let (Some(obs_v), Some(tgt_v)) = (gv, tv)
            && obs_v != tgt_v
        {
            return true;
        }
        if let (Some(obs_sw), Some(tgt_c)) = (sc, tc)
            && !commits_match(obs_sw, tgt_c)
        {
            return true;
        }
        false
    }

    /// Merges non-empty `Some(...)` fields from `other` into `self`, preserving existing fields
    /// that `other` left unset. When `other.guestd_version` advances/changes relative to
    /// `self.guestd_version` without providing a `guestd_commit`, clears any stale
    /// `self.guestd_commit` so an older release's commit never shadows the new version.
    /// Returns `true` if any field changed.
    pub fn merge_from(&mut self, other: &GuestVersionRecord) -> bool {
        let mut changed = false;
        let new_gv = clean_opt(other.guestd_version.as_deref());
        let new_gc = clean_opt(other.guestd_commit.as_deref());
        let version_changed = matches!(
            (clean_opt(self.guestd_version.as_deref()), new_gv),
            (Some(old_v), Some(nv)) if old_v != nv
        );
        if let Some(val) = new_gv
            && self.guestd_version.as_deref() != Some(val)
        {
            self.guestd_version = Some(val.to_owned());
            changed = true;
        }
        if let Some(val) = new_gc {
            if self.guestd_commit.as_deref() != Some(val) {
                self.guestd_commit = Some(val.to_owned());
                changed = true;
            }
        } else if version_changed && self.guestd_commit.take().is_some() {
            changed = true;
        }
        if let Some(val) = other.guest_control_protocol {
            if self.guest_control_protocol != Some(val) {
                self.guest_control_protocol = Some(val);
                changed = true;
            }
        } else if version_changed && self.guest_control_protocol.take().is_some() {
            changed = true;
        }
        for (dst, src) in [
            (&mut self.guest_sw_commit, &other.guest_sw_commit),
            (&mut self.guest_arch, &other.guest_arch),
            (&mut self.observed_at, &other.observed_at),
        ] {
            if let Some(val) = clean_opt(src.as_deref())
                && dst.as_deref() != Some(val)
            {
                *dst = Some(val.to_owned());
                changed = true;
            }
        }
        changed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestVersionsFile {
    schema_version: u32,
    #[serde(default)]
    machines: BTreeMap<String, GuestVersionRecord>,
}

fn clean_opt(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unknown")
}

/// Compares two git commit SHAs (case-insensitive, allowing >=7-char hex prefix match).
pub(crate) fn commits_match(a: &str, b: &str) -> bool {
    let a = a.trim().to_ascii_lowercase();
    let b = b.trim().to_ascii_lowercase();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let hex_a = a.len() >= 7 && a.bytes().all(|c| c.is_ascii_hexdigit());
    let hex_b = b.len() >= 7 && b.bytes().all(|c| c.is_ascii_hexdigit());
    if hex_a && hex_b {
        return a.starts_with(&b) || b.starts_with(&a);
    }
    false
}

/// Formats the calm informational summary emitted on the `updates` View host row.
pub fn sleeping_pending_summary(count: u64) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 sleeping VM will upgrade on next start".to_owned()),
        n => Some(format!("{n} sleeping VMs will upgrade on next start")),
    }
}

/// Reads a regular, non-symlink file bounded to `max_bytes`.
/// Returns `Ok(None)` when the path does not exist, and `Err` on symlinks, non-regular files,
/// oversized files, or I/O errors.
pub(crate) fn read_regular_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("{}: refuses symlink", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "read-only open with O_NOFOLLOW | O_NONBLOCK; writes use sw_store::durable"
    )]
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != fmeta.dev() || meta.ino() != fmeta.ino() {
            return Err(format!("{}: file changed during open", path.display()));
        }
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    Ok(Some(bytes))
}

/// Atomically writes `bytes` to `path` as a `0600` regular file, refusing symlinks at `path`.
fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_GUEST_VERSIONS_BYTES {
        return Err(format!(
            "{}: payload exceeds {MAX_GUEST_VERSIONS_BYTES} bytes",
            path.display()
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{}: refuses symlink", path.display()));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!("{}: not a regular file", path.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(GUEST_VERSIONS_FILENAME);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut file = sw_store::durable::create_private(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = sw_store::durable::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {err}", path.display()));
    }
    Ok(())
}

/// Strictly loads `guest-versions.json` from disk, failing closed on symlinks, non-regular
/// files, oversized payloads, invalid JSON, or unsupported `schema_version`.
pub fn load_records(path: &Path) -> Result<BTreeMap<String, GuestVersionRecord>, String> {
    let Some(bytes) = read_regular_bounded(path, MAX_GUEST_VERSIONS_BYTES)? else {
        return Ok(BTreeMap::new());
    };
    let file: GuestVersionsFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if file.schema_version != GUEST_VERSIONS_SCHEMA_VERSION {
        return Err(format!(
            "{}: unsupported schema_version {} (expected {GUEST_VERSIONS_SCHEMA_VERSION})",
            path.display(),
            file.schema_version
        ));
    }
    Ok(file.machines)
}

#[derive(Debug, Default)]
struct StoreInner {
    records: BTreeMap<String, GuestVersionRecord>,
    load_error: Option<String>,
}

/// Thread-safe persistent store of per-machine [`GuestVersionRecord`] entries.
#[derive(Debug)]
pub struct GuestVersionsStore {
    path: Option<PathBuf>,
    inner: Mutex<StoreInner>,
}

impl GuestVersionsStore {
    /// Canonical instance-scoped storage key for one machine (`<instance>::<qualified>`).
    pub fn key(instance: &sw_compute::InstanceId, qualified: &str) -> String {
        Self::key_str(instance.as_str(), qualified)
    }

    pub(crate) fn key_str(instance: &str, qualified: &str) -> String {
        format!("{instance}::{qualified}")
    }

    /// Creates an in-memory store with no backing file.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            inner: Mutex::new(StoreInner::default()),
        }
    }

    /// Opens `path` strictly, returning `Err` if the file is symlinked, oversized, or corrupt.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let records = load_records(&path)?;
        Ok(Self {
            path: Some(path),
            inner: Mutex::new(StoreInner {
                records,
                load_error: None,
            }),
        })
    }

    /// Opens `path` tolerantly for daemon startup: logs a warning if corrupt/symlinked and
    /// retains `load_error` so mutating calls still fail closed until the file is valid.
    pub fn open_tolerant(path: Option<PathBuf>) -> Self {
        let Some(path) = path else {
            return Self::in_memory();
        };
        match load_records(&path) {
            Ok(records) => Self {
                path: Some(path),
                inner: Mutex::new(StoreInner {
                    records,
                    load_error: None,
                }),
            },
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "guest versions file could not be loaded on startup; mutations will fail closed until valid"
                );
                Self {
                    path: Some(path),
                    inner: Mutex::new(StoreInner {
                        records: BTreeMap::new(),
                        load_error: Some(err),
                    }),
                }
            }
        }
    }

    /// Returns the last load error, if any.
    pub fn load_error(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .load_error
            .clone()
    }

    /// Returns the backing file path, if configured.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Reads the stored record for `key`.
    pub fn get(&self, key: &str) -> Option<GuestVersionRecord> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .records
            .get(key)
            .cloned()
    }

    /// Returns a snapshot of all stored records.
    pub fn all(&self) -> BTreeMap<String, GuestVersionRecord> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .records
            .clone()
    }

    /// Replaces the stored record for `key` and persists atomically to disk.
    pub fn upsert(&self, key: &str, record: GuestVersionRecord) -> Result<(), String> {
        if key.trim().is_empty() {
            return Err("guest version key cannot be empty".into());
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = self.reload_locked(&mut guard)?;
        if next.get(key) == Some(&record) {
            guard.records = next;
            return Ok(());
        }
        next.insert(key.to_owned(), record);
        self.persist_locked(&next)?;
        guard.records = next;
        guard.load_error = None;
        Ok(())
    }

    /// Merges non-empty fields from `partial` into any existing record for `key` and persists
    /// atomically when anything changed.
    pub fn merge_upsert(&self, key: &str, partial: GuestVersionRecord) -> Result<(), String> {
        if key.trim().is_empty() {
            return Err("guest version key cannot be empty".into());
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = self.reload_locked(&mut guard)?;
        let mut entry = next.get(key).cloned().unwrap_or_default();
        if !entry.merge_from(&partial) {
            guard.records = next;
            return Ok(());
        }
        next.insert(key.to_owned(), entry);
        self.persist_locked(&next)?;
        guard.records = next;
        guard.load_error = None;
        Ok(())
    }

    /// Removes `key` (e.g. on machine delete) and persists atomically if present.
    pub fn remove(&self, key: &str) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = self.reload_locked(&mut guard)?;
        let removed = next.remove(key).is_some();
        if removed {
            self.persist_locked(&next)?;
        }
        guard.records = next;
        guard.load_error = None;
        Ok(removed)
    }

    /// Counts distinct sleeping machine keys whose stored record lags the target release.
    pub fn sleeping_pending_count(
        &self,
        sleeping_keys: &[String],
        target_version: Option<&str>,
        target_commit: Option<&str>,
    ) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut seen = std::collections::BTreeSet::new();
        for key in sleeping_keys {
            if !seen.insert(key.as_str()) {
                continue;
            }
            if guard
                .records
                .get(key.as_str())
                .is_some_and(|rec| rec.is_lagging(target_version, target_commit))
            {
                // Keep in set as lagging.
            } else {
                seen.remove(key.as_str());
            }
        }
        seen.len() as u64
    }

    fn reload_locked(
        &self,
        guard: &mut StoreInner,
    ) -> Result<BTreeMap<String, GuestVersionRecord>, String> {
        let Some(path) = &self.path else {
            return Ok(guard.records.clone());
        };
        match load_records(path) {
            Ok(records) => {
                guard.load_error = None;
                Ok(records)
            }
            Err(err) => {
                guard.load_error = Some(err.clone());
                Err(err)
            }
        }
    }

    fn persist_locked(&self, records: &BTreeMap<String, GuestVersionRecord>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let payload = GuestVersionsFile {
            schema_version: GUEST_VERSIONS_SCHEMA_VERSION,
            machines: records.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
        write_atomic_private(path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_reloads_merges_removes_and_counts_sleeping_pending() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(GUEST_VERSIONS_FILENAME);

        let store = GuestVersionsStore::open(path.clone()).expect("open fresh");
        store
            .upsert(
                "firecracker/vm-sleep-1",
                GuestVersionRecord {
                    guestd_version: Some("0.1.0".into()),
                    guestd_commit: Some("aaaaaaa1111111".into()),
                    guest_control_protocol: Some(2),
                    guest_sw_commit: Some("aaaaaaa1111111".into()),
                    guest_arch: Some("amd64".into()),
                    observed_at: Some("2026-12-27T12:00:00Z".into()),
                },
            )
            .expect("upsert vm-sleep-1");
        store
            .upsert(
                "firecracker/vm-current",
                GuestVersionRecord {
                    guestd_version: Some("0.2.0".into()),
                    guestd_commit: Some("bbbbbbb2222222".into()),
                    guest_control_protocol: Some(2),
                    guest_sw_commit: Some("bbbbbbb2222222".into()),
                    guest_arch: Some("arm64".into()),
                    observed_at: Some("2026-12-27T12:00:00Z".into()),
                },
            )
            .expect("upsert vm-current");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::symlink_metadata(&path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "guest-versions.json must be 0600");
        }

        // Simulate daemon restart with a brand new store instance.
        let reloaded = GuestVersionsStore::open(path.clone()).expect("reload after restart");
        let rec = reloaded
            .get("firecracker/vm-sleep-1")
            .expect("record survives restart");
        assert_eq!(rec.guestd_version.as_deref(), Some("0.1.0"));
        assert_eq!(rec.guestd_commit.as_deref(), Some("aaaaaaa1111111"));
        assert_eq!(rec.guest_control_protocol, Some(2));
        assert_eq!(rec.guest_sw_commit.as_deref(), Some("aaaaaaa1111111"));
        assert_eq!(rec.guest_arch.as_deref(), Some("amd64"));
        assert!(rec.is_lagging(Some("0.2.0"), Some("bbbbbbb")));
        assert!(!rec.is_lagging(Some("0.1.0"), Some("aaaaaaa")));

        let sleeping = vec![
            "firecracker/vm-sleep-1".to_owned(),
            "firecracker/vm-sleep-1".to_owned(),
            "firecracker/vm-current".to_owned(),
            "firecracker/vm-unknown".to_owned(),
        ];
        assert_eq!(
            reloaded.sleeping_pending_count(&sleeping, Some("0.2.0"), Some("bbbbbbb")),
            1
        );
        assert_eq!(
            sleeping_pending_summary(1).as_deref(),
            Some("1 sleeping VM will upgrade on next start")
        );
        assert_eq!(
            sleeping_pending_summary(6).as_deref(),
            Some("6 sleeping VMs will upgrade on next start")
        );
        assert_eq!(sleeping_pending_summary(0), None);

        // Merge preserves unset fields.
        reloaded
            .merge_upsert(
                "firecracker/vm-sleep-1",
                GuestVersionRecord {
                    guestd_version: Some("0.2.0".into()),
                    guestd_commit: Some("bbbbbbb2222222".into()),
                    ..GuestVersionRecord::default()
                },
            )
            .expect("merge");
        let merged = reloaded.get("firecracker/vm-sleep-1").expect("merged");
        assert_eq!(merged.guest_arch.as_deref(), Some("amd64"));
        assert_eq!(merged.guest_sw_commit.as_deref(), Some("aaaaaaa1111111"));
        assert!(merged.is_lagging(Some("0.2.0"), Some("bbbbbbb2222222")));

        // Remove persists across restart.
        assert!(reloaded.remove("firecracker/vm-current").expect("remove"));
        assert!(
            !reloaded
                .remove("firecracker/vm-current")
                .expect("remove again")
        );
        let after_rm = GuestVersionsStore::open(path).expect("reload");
        assert!(after_rm.get("firecracker/vm-current").is_none());
    }

    #[test]
    fn refuses_symlink_corrupt_oversized_and_bad_schema() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Corrupt JSON fails closed.
        let corrupt = dir.path().join("corrupt.json");
        fs::write(&corrupt, "{not valid json").expect("write");
        assert!(GuestVersionsStore::open(corrupt.clone()).is_err());
        let tolerant = GuestVersionsStore::open_tolerant(Some(corrupt.clone()));
        assert!(tolerant.load_error().is_some());
        assert!(
            tolerant
                .upsert("fc/m1", GuestVersionRecord::default())
                .is_err()
        );

        // Unsupported schema_version fails closed.
        let bad_schema = dir.path().join("bad-schema.json");
        fs::write(&bad_schema, r#"{"schema_version":99,"machines":{}}"#).expect("write");
        assert!(GuestVersionsStore::open(bad_schema).is_err());

        // Oversized (> 256 KiB) fails closed.
        let huge = dir.path().join("huge.json");
        fs::write(&huge, vec![b' '; MAX_GUEST_VERSIONS_BYTES + 1]).expect("write");
        assert!(GuestVersionsStore::open(huge).is_err());

        // Symlink fails closed on both read and write.
        #[cfg(unix)]
        {
            let target = dir.path().join("real.json");
            fs::write(&target, r#"{"schema_version":1,"machines":{}}"#).expect("write target");
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(GuestVersionsStore::open(link.clone()).is_err());
            let store = GuestVersionsStore::open_tolerant(Some(link));
            assert!(store.load_error().is_some());
            assert!(
                store
                    .upsert("fc/m1", GuestVersionRecord::default())
                    .is_err()
            );
        }
    }

    #[test]
    fn merge_from_clears_stale_commit_on_version_change_without_new_commit() {
        let mut rec = GuestVersionRecord {
            guestd_version: Some("0.1.0".into()),
            guestd_commit: Some("aaaaaaa1111111".into()),
            guest_control_protocol: Some(1),
            guest_sw_commit: Some("aaaaaaa1111111".into()),
            guest_arch: Some("amd64".into()),
            observed_at: Some("2026-12-27T11:00:00Z".into()),
        };

        // Unrelated partial update (same version, no commit/protocol) preserves commit and protocol.
        assert!(!rec.merge_from(&GuestVersionRecord {
            guestd_version: Some("0.1.0".into()),
            ..Default::default()
        }));
        assert_eq!(rec.guestd_commit.as_deref(), Some("aaaaaaa1111111"));
        assert_eq!(rec.guest_control_protocol, Some(1));

        // Version changes without commit/protocol -> stale commit and protocol MUST be cleared.
        assert!(rec.merge_from(&GuestVersionRecord {
            guestd_version: Some("0.2.0".into()),
            ..Default::default()
        }));
        assert_eq!(rec.guestd_version.as_deref(), Some("0.2.0"));
        assert_eq!(rec.guestd_commit, None);
        assert_eq!(rec.guest_control_protocol, None);
        assert_eq!(rec.guest_arch.as_deref(), Some("amd64"));
        // Even with target commit provided, guestd_sw_commit might still lag; clear it only when updated.
        rec.guest_sw_commit = None;
        assert!(!rec.is_lagging(Some("0.2.0"), Some("bbbbbbb2222222")));
        assert!(!rec.is_lagging(Some("0.2.0"), None));

        // Version + new commit + new protocol updates all three.
        assert!(rec.merge_from(&GuestVersionRecord {
            guestd_version: Some("0.3.0".into()),
            guestd_commit: Some("ccccccc3333333".into()),
            guest_control_protocol: Some(2),
            ..Default::default()
        }));
        assert_eq!(rec.guestd_version.as_deref(), Some("0.3.0"));
        assert_eq!(rec.guestd_commit.as_deref(), Some("ccccccc3333333"));
        assert_eq!(rec.guest_control_protocol, Some(2));
        assert!(!rec.is_lagging(Some("0.3.0"), Some("ccccccc3333333")));
    }

    #[test]
    fn instance_scoped_keys_isolate_identical_machine_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(GUEST_VERSIONS_FILENAME);
        let fc_a = sw_compute::InstanceId::new("fc-a").expect("fc-a");
        let fc_b = sw_compute::InstanceId::new("fc-b").expect("fc-b");
        let key_a = GuestVersionsStore::key(&fc_a, "firecracker/box");
        let key_b = GuestVersionsStore::key(&fc_b, "firecracker/box");
        assert_ne!(key_a, key_b);

        let store = GuestVersionsStore::open(path.clone()).expect("open");
        store
            .upsert(
                &key_a,
                GuestVersionRecord {
                    guestd_version: Some("0.1.0".into()),
                    guestd_commit: Some("aaaaaaa1111111".into()),
                    ..Default::default()
                },
            )
            .expect("upsert fc-a");
        store
            .upsert(
                &key_b,
                GuestVersionRecord {
                    guestd_version: Some("0.2.0".into()),
                    guestd_commit: Some("bbbbbbb2222222".into()),
                    ..Default::default()
                },
            )
            .expect("upsert fc-b");

        let reloaded = GuestVersionsStore::open(path.clone()).expect("reload");
        assert_eq!(
            reloaded.get(&key_a).and_then(|r| r.guestd_version),
            Some("0.1.0".into())
        );
        assert_eq!(
            reloaded.get(&key_b).and_then(|r| r.guestd_version),
            Some("0.2.0".into())
        );

        // Updating fc-a never touches fc-b.
        reloaded
            .merge_upsert(
                &key_a,
                GuestVersionRecord {
                    guestd_version: Some("0.3.0".into()),
                    ..Default::default()
                },
            )
            .expect("update fc-a");
        assert_eq!(
            reloaded.get(&key_a).and_then(|r| r.guestd_version),
            Some("0.3.0".into())
        );
        assert_eq!(
            reloaded.get(&key_b).and_then(|r| r.guestd_version),
            Some("0.2.0".into())
        );

        // Deleting fc-a never deletes fc-b.
        assert!(reloaded.remove(&key_a).expect("remove fc-a"));
        let after_rm = GuestVersionsStore::open(path).expect("reload after rm");
        assert!(after_rm.get(&key_a).is_none());
        assert_eq!(
            after_rm.get(&key_b).and_then(|r| r.guestd_version),
            Some("0.2.0".into())
        );
    }
}
