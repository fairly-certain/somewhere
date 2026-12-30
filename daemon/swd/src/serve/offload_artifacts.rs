//! Daemon-owned private filesystem store for durable verified offload artefacts.
//!
//! Stores artefact bytes outside SQLite inside a `0700` directory (`<state>/offload-artifacts/`)
//! held open as a trusted directory descriptor. Every stage, commit, prune, and read uses
//! descriptor-relative `openat`/`renameat`/`unlinkat` with `O_NOFOLLOW`, a single shared
//! store-level lock, per-run retention pinning, and bounded metadata reads.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use rand::Rng as _;
use rustix::fs::{AtFlags, Dir, Mode, OFlags, fchmod, fsync, open, openat, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_compute::{
    Clock, OFFLOAD_ARTIFACT_ID_PREFIX, OffloadArtifactStore, OffloadArtifactWriter,
    OpenedOffloadArtifact, StoredOffloadArtifact, validate_offload_artifact_id,
};

/// Default retention TTL for durable offload artefacts (24 hours).
const DEFAULT_MAX_AGE_SECS: i64 = 24 * 60 * 60;

/// Default maximum total bytes retained in the offload artefact store (4 GiB).
const DEFAULT_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum permitted size of one `<id>.json` metadata record (64 KiB).
const MAX_METADATA_BYTES: u64 = 64 * 1024;

/// Grace window keeping recently committed run scopes pinned until settlement (5 minutes).
const ACTIVE_RUN_PIN_SECS: i64 = 300;

#[derive(Debug, Default)]
struct StoreAccounting {
    /// Refcounts for runs currently executing `pin_run` or holding open writers.
    active_pins: HashMap<String, usize>,
    /// Recently committed run scopes pinned through settlement (`run_scope -> pinned_at_secs`).
    recent_runs: HashMap<String, i64>,
    /// Aggregate bytes currently reserved by open uncommitted writers.
    staged_bytes: u64,
}

impl StoreAccounting {
    fn is_run_pinned(&self, scope: &str, active_run_scope: Option<&str>, now_secs: i64) -> bool {
        if active_run_scope == Some(scope) || self.active_pins.contains_key(scope) {
            return true;
        }
        self.recent_runs
            .get(scope)
            .is_some_and(|&ts| now_secs.saturating_sub(ts) <= ACTIVE_RUN_PIN_SECS)
    }

    fn inc_pin(&mut self, scope: &str) {
        *self.active_pins.entry(scope.to_owned()).or_insert(0) += 1;
    }

    fn dec_pin(&mut self, scope: &str) {
        if let Some(cnt) = self.active_pins.get_mut(scope) {
            if *cnt <= 1 {
                self.active_pins.remove(scope);
            } else {
                *cnt -= 1;
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactMetadataRecord {
    artifact_id: String,
    context_id: String,
    path: String,
    sha256: String,
    size_bytes: u64,
    created_unix_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run_scope: Option<String>,
}

struct StoreInner {
    root_path: PathBuf,
    root_fd: OwnedFd,
    clock: Arc<dyn Clock>,
    max_age_secs: i64,
    max_total_bytes: u64,
    accounting: Mutex<StoreAccounting>,
}

impl StoreInner {
    fn lock(&self) -> std::sync::MutexGuard<'_, StoreAccounting> {
        self.accounting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn read_meta_nofollow(&self, name: &str) -> Result<Option<ArtifactMetadataRecord>, String> {
        let fd = match openat(
            &self.root_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) => {
                return Err("refusing symlinked offload artifact metadata".into());
            }
            Err(err) => return Err(format!("open artifact metadata: {err}")),
        };
        let file = File::from(fd);
        let stat = file
            .metadata()
            .map_err(|e| format!("stat artifact metadata: {e}"))?;
        if !stat.is_file() {
            return Err("refusing non-regular offload artifact metadata".into());
        }
        if stat.len() > MAX_METADATA_BYTES {
            return Err("offload artifact metadata exceeds maximum size".into());
        }
        let mut raw = Vec::new();
        file.take(MAX_METADATA_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read artifact metadata: {e}"))?;
        if raw.len() as u64 > MAX_METADATA_BYTES {
            return Err("offload artifact metadata exceeds maximum size".into());
        }
        let meta: ArtifactMetadataRecord =
            serde_json::from_slice(&raw).map_err(|e| format!("decode artifact metadata: {e}"))?;
        Ok(Some(meta))
    }

    fn remove_entry(&self, id: &str) -> Result<(), String> {
        // Unlink payload before metadata so a failed payload removal leaves its metadata visible
        // to accounting rather than silently dropping unaccounted bytes (Finding K).
        for suffix in ["bin", "json"] {
            let name = format!("{id}.{suffix}");
            match unlinkat(&self.root_fd, &name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(err) => return Err(format!("evict offload artifact {name}: {err}")),
            }
        }
        Ok(())
    }

    /// Enumerates committed metadata strictly from the held trusted `root_fd` (Finding K),
    /// failing closed on any directory or metadata error, while pinning every active or settling
    /// run and reserving aggregate staged bytes (Finding J).
    fn reserve_budget_locked(
        &self,
        acct: &mut StoreAccounting,
        now_unix_secs: i64,
        incoming_bytes: u64,
        active_run_scope: Option<&str>,
    ) -> Result<(), String> {
        acct.recent_runs
            .retain(|_, ts| now_unix_secs.saturating_sub(*ts) <= ACTIVE_RUN_PIN_SECS);
        let staged_plus_incoming = acct.staged_bytes.saturating_add(incoming_bytes);
        if staged_plus_incoming > self.max_total_bytes {
            return Err(format!(
                "offload artifact staged reservation ({staged_plus_incoming} bytes) exceeds retention budget ({} bytes)",
                self.max_total_bytes
            ));
        }
        let dir_fd = openat(
            &self.root_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("open trusted offload artifact directory for accounting: {e}"))?;
        let dir = Dir::new(dir_fd)
            .map_err(|e| format!("iterate trusted offload artifact directory: {e}"))?;
        let mut pinned_bytes: u64 = 0;
        let mut evictable: Vec<ArtifactMetadataRecord> = Vec::new();
        for entry_res in dir {
            let entry = entry_res
                .map_err(|e| format!("read trusted offload artifact directory entry: {e}"))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if !validate_offload_artifact_id(id) {
                continue;
            }
            let Some(meta) = self.read_meta_nofollow(name)? else {
                continue;
            };
            if meta.artifact_id != id {
                return Err(format!("mismatched artifact metadata identifier in {name}"));
            }
            let is_pinned = meta
                .run_scope
                .as_deref()
                .is_some_and(|scope| acct.is_run_pinned(scope, active_run_scope, now_unix_secs));
            if !is_pinned
                && now_unix_secs.saturating_sub(meta.created_unix_secs) > self.max_age_secs
            {
                self.remove_entry(id)?;
                continue;
            }
            if is_pinned {
                pinned_bytes = pinned_bytes.saturating_add(meta.size_bytes);
            } else {
                evictable.push(meta);
            }
        }
        let mandatory = pinned_bytes.saturating_add(staged_plus_incoming);
        if mandatory > self.max_total_bytes {
            return Err(format!(
                "offload artifact retention budget ({} bytes) exceeded by active runs",
                self.max_total_bytes
            ));
        }
        evictable.sort_by_key(|r| (r.created_unix_secs, r.artifact_id.clone()));
        let mut total =
            mandatory.saturating_add(evictable.iter().map(|r| r.size_bytes).sum::<u64>());
        for rec in evictable {
            if total <= self.max_total_bytes {
                break;
            }
            self.remove_entry(&rec.artifact_id)?;
            total = total.saturating_sub(rec.size_bytes);
        }
        Ok(())
    }
}

/// Private disk-backed [`OffloadArtifactStore`] using descriptor-relative no-follow operations.
pub(crate) struct DiskOffloadArtifactStore {
    inner: Arc<StoreInner>,
}

impl std::fmt::Debug for DiskOffloadArtifactStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskOffloadArtifactStore")
            .field("root", &self.inner.root_path)
            .field("max_age_secs", &self.inner.max_age_secs)
            .field("max_total_bytes", &self.inner.max_total_bytes)
            .finish_non_exhaustive()
    }
}

impl DiskOffloadArtifactStore {
    /// Opens or creates a private `0700` artefact storage directory at `root`, rejecting any
    /// symlinked directory and retaining the trusted directory descriptor.
    pub(crate) fn open(root: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let root_path = root.into();
        let root_fd = open_private_dir_nofollow(&root_path)?;
        Ok(Self {
            inner: Arc::new(StoreInner {
                root_path,
                root_fd,
                clock,
                max_age_secs: DEFAULT_MAX_AGE_SECS,
                max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
                accounting: Mutex::new(StoreAccounting::default()),
            }),
        })
    }

    #[cfg(test)]
    fn with_limits(self, max_age_secs: i64, max_total_bytes: u64) -> Self {
        let root_fd = open_private_dir_nofollow(&self.inner.root_path).expect("reopen root");
        Self {
            inner: Arc::new(StoreInner {
                root_path: self.inner.root_path.clone(),
                root_fd,
                clock: self.inner.clock.clone(),
                max_age_secs,
                max_total_bytes,
                accounting: Mutex::new(StoreAccounting::default()),
            }),
        }
    }

    fn generate_id() -> String {
        let mut raw = [0u8; 16];
        rand::make_rng::<rand::rngs::StdRng>().fill_bytes(&mut raw);
        let mut out = String::with_capacity(OFFLOAD_ARTIFACT_ID_PREFIX.len() + 32);
        out.push_str(OFFLOAD_ARTIFACT_ID_PREFIX);
        for byte in raw {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

struct DiskArtifactWriter {
    inner: Arc<StoreInner>,
    artifact_id: String,
    context_id: String,
    declared_path: String,
    run_scope: Option<String>,
    stage_name: String,
    file: Option<File>,
    hasher: Sha256,
    size_bytes: u64,
    reserved_bytes: u64,
    committed: bool,
}

impl Drop for DiskArtifactWriter {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = unlinkat(&self.inner.root_fd, &self.stage_name, AtFlags::empty());
        }
        let mut acct = self.inner.lock();
        if self.reserved_bytes > 0 {
            acct.staged_bytes = acct.staged_bytes.saturating_sub(self.reserved_bytes);
            self.reserved_bytes = 0;
        }
        if let Some(scope) = &self.run_scope {
            acct.dec_pin(scope);
        }
    }
}

impl OffloadArtifactWriter for DiskArtifactWriter {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        let add = chunk.len() as u64;
        if add > 0 {
            let mut acct = self.inner.lock();
            let now_secs = self.inner.clock.now().as_second();
            self.inner.reserve_budget_locked(
                &mut acct,
                now_secs,
                add,
                self.run_scope.as_deref(),
            )?;
            acct.staged_bytes = acct.staged_bytes.saturating_add(add);
            self.reserved_bytes = self.reserved_bytes.saturating_add(add);
        }
        let Some(file) = self.file.as_mut() else {
            return Err("artifact writer is already closed".into());
        };
        file.write_all(chunk)
            .map_err(|e| format!("write staged offload artifact: {e}"))?;
        self.hasher.update(chunk);
        self.size_bytes = self.size_bytes.saturating_add(add);
        Ok(())
    }

    fn commit(
        mut self: Box<Self>,
        expected_sha256: Option<&str>,
    ) -> Result<StoredOffloadArtifact, String> {
        let Some(file) = self.file.take() else {
            return Err("artifact writer is already closed".into());
        };
        file.sync_all()
            .map_err(|e| format!("sync staged offload artifact: {e}"))?;
        drop(file);

        let digest = self.hasher.clone().finalize();
        let mut got_hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(got_hex, "{byte:02x}");
        }
        if let Some(raw_expected) = expected_sha256 {
            let expected = raw_expected
                .trim()
                .strip_prefix("sha256:")
                .unwrap_or(raw_expected.trim())
                .to_ascii_lowercase();
            if expected != got_hex {
                return Err(format!(
                    "offload artifact {:?} SHA-256 mismatch during capture (expected {expected}, got {got_hex})",
                    self.declared_path
                ));
            }
        }

        let mut acct = self.inner.lock();
        let now_secs = self.inner.clock.now().as_second();
        self.inner
            .reserve_budget_locked(&mut acct, now_secs, 0, self.run_scope.as_deref())?;

        let data_name = format!("{}.bin", self.artifact_id);
        let meta_tmp_name = format!(".meta-{}.tmp", self.artifact_id);
        let meta_name = format!("{}.json", self.artifact_id);
        let meta = ArtifactMetadataRecord {
            artifact_id: self.artifact_id.clone(),
            context_id: self.context_id.clone(),
            path: self.declared_path.clone(),
            sha256: got_hex.clone(),
            size_bytes: self.size_bytes,
            created_unix_secs: now_secs,
            run_scope: self.run_scope.clone(),
        };
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| format!("encode artifact metadata: {e}"))?;

        renameat(
            &self.inner.root_fd,
            &self.stage_name,
            &self.inner.root_fd,
            &data_name,
        )
        .map_err(|e| format!("publish offload artifact bytes: {e}"))?;

        let meta_fd = openat(
            &self.inner.root_fd,
            &meta_tmp_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| {
            let _ = unlinkat(&self.inner.root_fd, &data_name, AtFlags::empty());
            format!("stage offload artifact metadata: {e}")
        })?;
        let mut meta_file = File::from(meta_fd);
        if let Err(err) = meta_file
            .write_all(&meta_bytes)
            .and_then(|()| meta_file.sync_all())
        {
            drop(meta_file);
            let _ = unlinkat(&self.inner.root_fd, &meta_tmp_name, AtFlags::empty());
            let _ = unlinkat(&self.inner.root_fd, &data_name, AtFlags::empty());
            return Err(format!("write offload artifact metadata: {err}"));
        }
        drop(meta_file);
        if let Err(err) = renameat(
            &self.inner.root_fd,
            &meta_tmp_name,
            &self.inner.root_fd,
            &meta_name,
        ) {
            let _ = unlinkat(&self.inner.root_fd, &meta_tmp_name, AtFlags::empty());
            let _ = unlinkat(&self.inner.root_fd, &data_name, AtFlags::empty());
            return Err(format!("publish offload artifact metadata: {err}"));
        }
        self.committed = true;
        // Finding K: propagate directory fsync failure rather than discarding it.
        fsync(&self.inner.root_fd).map_err(|e| {
            format!("sync offload artifact directory after publish; inspect before retrying: {e}")
        })?;
        if self.reserved_bytes > 0 {
            acct.staged_bytes = acct.staged_bytes.saturating_sub(self.reserved_bytes);
            self.reserved_bytes = 0;
        }
        if let Some(scope) = &self.run_scope {
            acct.recent_runs.insert(scope.clone(), now_secs);
        }
        drop(acct);

        Ok(StoredOffloadArtifact {
            artifact_id: self.artifact_id.clone(),
            path: self.declared_path.clone(),
            sha256: got_hex,
            size_bytes: self.size_bytes,
        })
    }
}

impl OffloadArtifactStore for DiskOffloadArtifactStore {
    fn begin_write(
        &self,
        context_id: &str,
        declared_path: &str,
    ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
        self.begin_write_for_run(context_id, declared_path, None)
    }

    fn begin_write_for_run(
        &self,
        context_id: &str,
        declared_path: &str,
        run_scope: Option<&str>,
    ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
        let artifact_id = Self::generate_id();
        let stage_name = format!(".stage-{artifact_id}.tmp");
        let fd = openat(
            &self.inner.root_fd,
            &stage_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| format!("create private offload artifact staging file: {e}"))?;
        if let Some(scope) = run_scope {
            self.inner.lock().inc_pin(scope);
        }
        Ok(Box::new(DiskArtifactWriter {
            inner: self.inner.clone(),
            artifact_id,
            context_id: context_id.to_owned(),
            declared_path: declared_path.to_owned(),
            run_scope: run_scope.map(str::to_owned),
            stage_name,
            file: Some(File::from(fd)),
            // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
            hasher: Sha256::new(),
            size_bytes: 0,
            reserved_bytes: 0,
            committed: false,
        }))
    }

    fn pin_run(&self, run_scope: &str) {
        self.inner.lock().inc_pin(run_scope);
    }

    fn release_run(&self, run_scope: &str) {
        // Decrement the active capture refcount while preserving `recent_runs` (populated on
        // commit) for the settlement grace window so a returning capture child does not expose
        // its parent offload's committed artefacts to eviction before parent settlement (Finding J).
        self.inner.lock().dec_pin(run_scope);
    }

    fn open_for_context(
        &self,
        artifact_id: &str,
        context_id: &str,
    ) -> Result<Option<OpenedOffloadArtifact>, String> {
        if !validate_offload_artifact_id(artifact_id) {
            return Ok(None);
        }
        let Some(meta) = self
            .inner
            .read_meta_nofollow(&format!("{artifact_id}.json"))?
        else {
            return Ok(None);
        };
        if meta.artifact_id != artifact_id || meta.context_id != context_id {
            return Ok(None);
        }

        let data_fd = match openat(
            &self.inner.root_fd,
            format!("{artifact_id}.bin"),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) => {
                return Err("refusing symlinked offload artifact payload".into());
            }
            Err(err) => return Err(format!("open artifact payload: {err}")),
        };
        let file = File::from(data_fd);
        let opened_stat = file
            .metadata()
            .map_err(|e| format!("stat opened artifact payload: {e}"))?;
        if !opened_stat.is_file() || opened_stat.len() != meta.size_bytes {
            return Err("offload artifact payload size does not match recorded metadata".into());
        }
        Ok(Some(OpenedOffloadArtifact {
            artifact_id: meta.artifact_id,
            path: meta.path,
            sha256: meta.sha256,
            size_bytes: meta.size_bytes,
            file,
        }))
    }

    fn retire_for_context(&self, artifact_id: &str, context_id: &str) -> Result<bool, String> {
        if !validate_offload_artifact_id(artifact_id) {
            return Ok(false);
        }
        let _guard = self.inner.lock();
        let Some(meta) = self
            .inner
            .read_meta_nofollow(&format!("{artifact_id}.json"))?
        else {
            return Ok(false);
        };
        if meta.artifact_id != artifact_id || meta.context_id != context_id {
            return Ok(false);
        }
        self.inner.remove_entry(artifact_id)?;
        Ok(true)
    }
}

fn open_private_dir_nofollow(path: &Path) -> Result<OwnedFd, String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "refusing symlinked or non-directory offload artifact root {}",
                path.display()
            ));
        }
    } else {
        fs::create_dir_all(path).map_err(|e| format!("create offload artifact directory: {e}"))?;
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open private offload artifact root without following links: {e}"))?;
    fchmod(fd.as_fd(), Mode::from_raw_mode(0o700))
        .map_err(|e| format!("set 0700 permissions on offload artifact root: {e}"))?;
    Ok(fd)
}

/// Opens the daemon's durable offload artefact store and registers `sw-family-compute`.
pub(crate) fn open_and_register_compute(
    composer: &mut sw_core::FamilyRegistrar,
    state_dir: &Path,
    clock: Arc<dyn Clock>,
    config: &crate::config::Config,
    allowance: Option<sw_family_compute::PersonAllowancePolicy>,
    daily_spend: Arc<sw_compute::DailySpendTracker>,
) -> Result<Arc<dyn OffloadArtifactStore>, String> {
    let primary = config.instances.iter().find_map(|spec| {
        composer
            .instances()
            .find(|i| i.id.as_str() == spec.id)
            .map(|i| i.id.clone())
    });
    let store: Arc<dyn OffloadArtifactStore> = Arc::new(DiskOffloadArtifactStore::open(
        state_dir.join("offload-artifacts"),
        clock,
    )?);
    let compute = sw_family_compute::Settings {
        primary,
        contract_version: sw_contract::CONTRACT_VERSION,
        follow: true,
    };
    let provider_owners = config
        .instances
        .iter()
        .filter_map(|spec| {
            crate::contexts::context_for_provider(&config.contexts, &spec.id)
                .map(|ctx| (spec.id.clone(), ctx.as_str().to_owned()))
        })
        .collect();
    sw_family_compute::register_with_policy_spend_artifacts_and_owners(
        composer,
        compute,
        allowance,
        daily_spend,
        Some(store.clone()),
        provider_owners,
    )
    .map_err(|e| e.to_string())?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::sync::Arc;

    use super::DiskOffloadArtifactStore;
    use sw_compute::{ManualClock, OffloadArtifactStore, sha256_hex};

    fn test_clock() -> Arc<dyn sw_compute::Clock> {
        Arc::new(ManualClock::new(
            "2026-12-15T00:00:00Z".parse().expect("ts"),
        ))
    }

    #[test]
    fn large_artifact_commits_verifies_and_enforces_context_isolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            DiskOffloadArtifactStore::open(dir.path().join("offload-artifacts"), test_clock())
                .expect("open store");

        let payload: Vec<u8> = (0..(1536 * 1024 + 17))
            .map(|i| ((i * 53 + 11) % 256) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);

        let mut writer = store
            .begin_write("work", "dist/large.bin")
            .expect("begin write");
        for chunk in payload.chunks(64 * 1024) {
            writer.write_chunk(chunk).expect("write chunk");
        }
        let receipt = writer
            .commit(Some(&format!("sha256:{expected_sha}")))
            .expect("commit");
        assert_eq!(receipt.size_bytes, payload.len() as u64);
        assert_eq!(receipt.sha256, expected_sha);

        assert!(
            store
                .open_for_context(&receipt.artifact_id, "personal")
                .expect("open personal")
                .is_none()
        );

        let mut opened = store
            .open_for_context(&receipt.artifact_id, "work")
            .expect("open work")
            .expect("artifact present");
        let mut read_back = Vec::new();
        opened.file.read_to_end(&mut read_back).expect("read back");
        assert_eq!(read_back, payload);
    }

    #[test]
    fn digest_mismatch_and_drop_discard_staging_without_publishing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("offload-artifacts");
        let store = DiskOffloadArtifactStore::open(&root, test_clock()).expect("open store");

        let mut writer = store.begin_write("default", "bad.bin").expect("begin");
        writer.write_chunk(b"hello").expect("write");
        assert!(writer.commit(Some(&"0".repeat(64))).is_err());

        let mut dropped = store.begin_write("default", "drop.bin").expect("begin");
        dropped.write_chunk(b"partial").expect("write");
        drop(dropped);

        let remaining: Vec<_> = std::fs::read_dir(&root)
            .expect("readdir")
            .flatten()
            .collect();
        assert!(remaining.is_empty(), "leaked staging files: {remaining:?}");
    }

    #[test]
    fn retention_budget_pins_active_run_rejects_oversized_and_prunes_older_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-12-15T00:00:00Z".parse().expect("ts"),
        ));
        let store = DiskOffloadArtifactStore::open(
            dir.path().join("offload-artifacts"),
            clock.clone() as Arc<dyn sw_compute::Clock>,
        )
        .expect("open store")
        .with_limits(3600, 120);

        // Single write exceeding max_total_bytes is rejected before publish.
        let mut too_big = store.begin_write("default", "big.bin").expect("begin big");
        assert!(too_big.write_chunk(&[9u8; 121]).is_err());
        drop(too_big);

        // Simulate capture-child lifecycle: pin_run -> commit r1 & r2 -> release_run.
        store.pin_run("op_run1");
        let mut w1 = store
            .begin_write_for_run("default", "a.bin", Some("op_run1"))
            .expect("begin 1");
        w1.write_chunk(&[1u8; 60]).expect("write 1");
        let r1 = w1.commit(None).expect("commit 1");

        let mut w2 = store
            .begin_write_for_run("default", "b.bin", Some("op_run1"))
            .expect("begin 2");
        w2.write_chunk(&[2u8; 60]).expect("write 2");
        let r2 = w2.commit(None).expect("commit 2");

        // A third output in the SAME run that exceeds total budget fails immediately at
        // write_chunk (staging reservation) without evicting r1/r2.
        let mut w3 = store
            .begin_write_for_run("default", "c.bin", Some("op_run1"))
            .expect("begin 3");
        assert!(w3.write_chunk(&[3u8; 10]).is_err());
        drop(w3);

        // Capture child returns and calls release_run, BEFORE parent offload settles.
        // Finding J: the 5-minute settlement grace window MUST still protect op_run1 from Run 2!
        store.release_run("op_run1");
        let mut w_conc = store
            .begin_write_for_run("default", "d.bin", Some("op_run2"))
            .expect("begin concurrent");
        assert!(
            w_conc.write_chunk(&[4u8; 100]).is_err(),
            "concurrent run must not evict op_run1 during settlement grace window after release_run"
        );
        drop(w_conc);
        assert!(
            store
                .open_for_context(&r1.artifact_id, "default")
                .expect("r1")
                .is_some()
        );
        assert!(
            store
                .open_for_context(&r2.artifact_id, "default")
                .expect("r2")
                .is_some()
        );

        // Once the settlement grace window elapses, Run 2 can evict op_run1's older outputs cleanly.
        clock.advance(jiff::SignedDuration::from_secs(
            super::ACTIVE_RUN_PIN_SECS + 1,
        ));
        let mut w4 = store
            .begin_write_for_run("default", "d.bin", Some("op_run2"))
            .expect("begin 4");
        w4.write_chunk(&[4u8; 100]).expect("write 4");
        let r4 = w4.commit(None).expect("commit 4");
        assert!(
            store
                .open_for_context(&r1.artifact_id, "default")
                .expect("r1 gone")
                .is_none()
        );
        assert!(
            store
                .open_for_context(&r4.artifact_id, "default")
                .expect("r4 ok")
                .is_some()
        );
        clock.advance(jiff::SignedDuration::from_secs(
            super::ACTIVE_RUN_PIN_SECS + 1,
        ));

        // Finding J: aggregate uncommitted staged bytes across concurrent writers are reserved
        // before writing, and freed on drop.
        let mut s1 = store
            .begin_write_for_run("default", "s1.bin", Some("op_s1"))
            .expect("s1");
        let mut s2 = store
            .begin_write_for_run("default", "s2.bin", Some("op_s2"))
            .expect("s2");
        s1.write_chunk(&[5u8; 80]).expect("s1 reserves 80");
        assert!(
            s2.write_chunk(&[6u8; 50]).is_err(),
            "aggregate staged reservation 80+50 > 120 must refuse before writing"
        );
        drop(s1);
        s2.write_chunk(&[6u8; 50])
            .expect("dropping s1 frees reservation");
        let _ = s2.commit(None).expect("s2 commits");
    }

    #[test]
    fn eviction_fails_closed_when_unlink_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("offload-artifacts");
        let clock = Arc::new(ManualClock::new(
            "2026-12-15T00:00:00Z".parse().expect("ts"),
        ));
        let store =
            DiskOffloadArtifactStore::open(&root, clock.clone() as Arc<dyn sw_compute::Clock>)
                .expect("open")
                .with_limits(3600, 100);

        let mut w1 = store
            .begin_write_for_run("default", "old.bin", Some("op_old"))
            .expect("begin old");
        w1.write_chunk(&[1u8; 70]).expect("write old");
        let r1 = w1.commit(None).expect("commit old");

        // Replace payload file with a directory so unlinkat(AT_EMPTY) returns EISDIR.
        let bin_path = root.join(format!("{}.bin", r1.artifact_id));
        std::fs::remove_file(&bin_path).expect("rm bin");
        std::fs::create_dir(&bin_path).expect("mkdir bin");

        // Expire op_old's settlement pin so op_new attempts to evict it.
        clock.advance(jiff::SignedDuration::from_secs(
            super::ACTIVE_RUN_PIN_SECS + 1,
        ));
        let mut w2 = store
            .begin_write_for_run("default", "new.bin", Some("op_new"))
            .expect("begin new");
        assert!(
            w2.write_chunk(&[2u8; 60]).is_err(),
            "failed payload unlink must fail eviction closed instead of crediting space"
        );
    }

    #[test]
    fn descriptor_relative_accounting_survives_renamed_root_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orig = dir.path().join("offload-artifacts");
        let moved = dir.path().join("offload-artifacts-moved");
        let store = DiskOffloadArtifactStore::open(&orig, test_clock())
            .expect("open")
            .with_limits(3600, 100);

        let mut w1 = store
            .begin_write_for_run("default", "a.bin", Some("op_a"))
            .expect("begin a");
        w1.write_chunk(&[1u8; 70]).expect("write a");
        let r1 = w1.commit(None).expect("commit a");

        // Rename the directory path on disk underneath the open store descriptor.
        std::fs::rename(&orig, &moved).expect("rename store dir");

        // Finding K: budget accounting uses the held trusted root_fd (NOT root_path), so Run B
        // still sees pinned Run A's 70 bytes and refuses 50 bytes instead of failing open!
        let mut w2 = store
            .begin_write_for_run("default", "b.bin", Some("op_b"))
            .expect("begin b");
        assert!(
            w2.write_chunk(&[2u8; 50]).is_err(),
            "renamed store dir must still enforce descriptor-relative budget"
        );
        drop(w2);
        assert!(
            store
                .open_for_context(&r1.artifact_id, "default")
                .expect("r1 still readable through fd")
                .is_some()
        );
    }

    #[test]
    fn refuses_symlinked_root_metadata_and_payload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_dir = dir.path().join("real");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        let link_root = dir.path().join("link-root");
        std::os::unix::fs::symlink(&real_dir, &link_root).expect("symlink root");
        assert!(
            DiskOffloadArtifactStore::open(&link_root, test_clock()).is_err(),
            "symlinked store root must be rejected"
        );

        let store_dir = dir.path().join("store");
        let store = DiskOffloadArtifactStore::open(&store_dir, test_clock()).expect("open");
        let mut w = store.begin_write("default", "x.bin").expect("begin");
        w.write_chunk(b"secret").expect("write");
        let rec = w.commit(None).expect("commit");

        // Replace payload with symlink to outside file -> must refuse.
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, b"secret").expect("write outside");
        let bin_path = store_dir.join(format!("{}.bin", rec.artifact_id));
        std::fs::remove_file(&bin_path).expect("rm bin");
        std::os::unix::fs::symlink(&outside, &bin_path).expect("symlink bin");
        assert!(
            store.open_for_context(&rec.artifact_id, "default").is_err(),
            "symlinked payload must be rejected"
        );
    }
}
