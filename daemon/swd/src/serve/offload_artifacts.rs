//! Daemon-owned private filesystem store for durable verified offload artefacts.
//!
//! Stores artefact bytes outside SQLite inside a `0700` directory (`<state>/offload-artifacts/`).
//! Writes every payload through `sw_store::durable` (`0600` private staging, SHA-256 verification,
//! fsync, and atomic rename), enforces `ContextId` ownership on reads, and bounds retained storage
//! by age and total byte budget.

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::Rng as _;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactMetadataRecord {
    artifact_id: String,
    context_id: String,
    path: String,
    sha256: String,
    size_bytes: u64,
    created_unix_secs: i64,
}

/// Private disk-backed [`OffloadArtifactStore`] using `sw_store::durable` for atomic writes.
pub(crate) struct DiskOffloadArtifactStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
    max_age_secs: i64,
    max_total_bytes: u64,
    prune_lock: Mutex<()>,
}

impl std::fmt::Debug for DiskOffloadArtifactStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskOffloadArtifactStore")
            .field("root", &self.root)
            .field("max_age_secs", &self.max_age_secs)
            .field("max_total_bytes", &self.max_total_bytes)
            .finish_non_exhaustive()
    }
}

impl DiskOffloadArtifactStore {
    /// Opens or creates a private `0700` artefact storage directory at `root`.
    pub(crate) fn open(root: impl Into<PathBuf>, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let root = root.into();
        ensure_private_dir(&root)?;
        Ok(Self {
            root,
            clock,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            prune_lock: Mutex::new(()),
        })
    }

    #[cfg(test)]
    fn with_limits(mut self, max_age_secs: i64, max_total_bytes: u64) -> Self {
        self.max_age_secs = max_age_secs;
        self.max_total_bytes = max_total_bytes;
        self
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.json"))
    }

    fn stage_path(&self, id: &str) -> PathBuf {
        self.root.join(format!(".stage-{id}.tmp"))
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

    fn prune_best_effort(&self, now_unix_secs: i64, keep_id: &str) {
        let _guard = self.prune_lock.lock();
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        let mut records: Vec<ArtifactMetadataRecord> = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if !validate_offload_artifact_id(id) {
                continue;
            }
            let Ok(raw) = fs::read(entry.path()) else {
                continue;
            };
            let Ok(meta) = serde_json::from_slice::<ArtifactMetadataRecord>(&raw) else {
                continue;
            };
            if meta.artifact_id != id {
                continue;
            }
            if id != keep_id
                && now_unix_secs.saturating_sub(meta.created_unix_secs) > self.max_age_secs
            {
                let _ = sw_store::durable::remove(&self.data_path(id));
                let _ = sw_store::durable::remove(&self.meta_path(id));
                continue;
            }
            records.push(meta);
        }
        records.sort_by_key(|r| r.created_unix_secs);
        let mut total: u64 = records.iter().map(|r| r.size_bytes).sum();
        for rec in records {
            if total <= self.max_total_bytes {
                break;
            }
            if rec.artifact_id == keep_id {
                continue;
            }
            let _ = sw_store::durable::remove(&self.data_path(&rec.artifact_id));
            let _ = sw_store::durable::remove(&self.meta_path(&rec.artifact_id));
            total = total.saturating_sub(rec.size_bytes);
        }
    }
}

struct DiskArtifactWriter {
    store_root: PathBuf,
    clock: Arc<dyn Clock>,
    max_age_secs: i64,
    max_total_bytes: u64,
    artifact_id: String,
    context_id: String,
    declared_path: String,
    stage_path: PathBuf,
    data_path: PathBuf,
    meta_path: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    size_bytes: u64,
    committed: bool,
}

impl Drop for DiskArtifactWriter {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = sw_store::durable::remove(&self.stage_path);
        }
    }
}

impl OffloadArtifactWriter for DiskArtifactWriter {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        let Some(file) = self.file.as_mut() else {
            return Err("artifact writer is already closed".into());
        };
        file.write_all(chunk)
            .map_err(|e| format!("write staged offload artifact: {e}"))?;
        self.hasher.update(chunk);
        self.size_bytes = self.size_bytes.saturating_add(chunk.len() as u64);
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

        sw_store::durable::rename(&self.stage_path, &self.data_path)
            .map_err(|e| format!("publish offload artifact bytes: {e}"))?;
        let now_secs = self.clock.now().as_second();
        let meta = ArtifactMetadataRecord {
            artifact_id: self.artifact_id.clone(),
            context_id: self.context_id.clone(),
            path: self.declared_path.clone(),
            sha256: got_hex.clone(),
            size_bytes: self.size_bytes,
            created_unix_secs: now_secs,
        };
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| format!("encode artifact metadata: {e}"))?;
        if let Err(err) = sw_store::durable::replace(&self.meta_path, &meta_bytes) {
            let _ = sw_store::durable::remove(&self.data_path);
            return Err(format!("publish offload artifact metadata: {err}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.meta_path, fs::Permissions::from_mode(0o600));
        }
        self.committed = true;

        // Best-effort bounded retention pruning after publishing.
        let pruner = DiskOffloadArtifactStore {
            root: self.store_root.clone(),
            clock: self.clock.clone(),
            max_age_secs: self.max_age_secs,
            max_total_bytes: self.max_total_bytes,
            prune_lock: Mutex::new(()),
        };
        pruner.prune_best_effort(now_secs, &self.artifact_id);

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
        ensure_private_dir(&self.root)?;
        let artifact_id = Self::generate_id();
        let stage_path = self.stage_path(&artifact_id);
        let file = sw_store::durable::create_private(&stage_path)
            .map_err(|e| format!("create private offload artifact staging file: {e}"))?;
        Ok(Box::new(DiskArtifactWriter {
            store_root: self.root.clone(),
            clock: self.clock.clone(),
            max_age_secs: self.max_age_secs,
            max_total_bytes: self.max_total_bytes,
            data_path: self.data_path(&artifact_id),
            meta_path: self.meta_path(&artifact_id),
            artifact_id,
            context_id: context_id.to_owned(),
            declared_path: declared_path.to_owned(),
            stage_path,
            file: Some(file),
            hasher: Sha256::new(),
            size_bytes: 0,
            committed: false,
        }))
    }

    fn open_for_context(
        &self,
        artifact_id: &str,
        context_id: &str,
    ) -> Result<Option<OpenedOffloadArtifact>, String> {
        if !validate_offload_artifact_id(artifact_id) {
            return Ok(None);
        }
        let meta_path = self.meta_path(artifact_id);
        let meta_stat = match fs::symlink_metadata(&meta_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("inspect artifact metadata: {e}")),
        };
        if meta_stat.file_type().is_symlink() || !meta_stat.is_file() {
            return Err("refusing non-regular offload artifact metadata".into());
        }
        let raw_meta = fs::read(&meta_path).map_err(|e| format!("read artifact metadata: {e}"))?;
        let meta: ArtifactMetadataRecord = serde_json::from_slice(&raw_meta)
            .map_err(|e| format!("decode artifact metadata: {e}"))?;
        if meta.artifact_id != artifact_id || meta.context_id != context_id {
            return Ok(None);
        }

        let data_path = self.data_path(artifact_id);
        let data_stat = match fs::symlink_metadata(&data_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("inspect artifact payload: {e}")),
        };
        if data_stat.file_type().is_symlink() || !data_stat.is_file() {
            return Err("refusing non-regular offload artifact payload".into());
        }
        let file = File::open(&data_path).map_err(|e| format!("open artifact payload: {e}"))?;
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
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("create offload artifact directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("set 0700 permissions on offload artifact directory: {e}"))?;
    }
    Ok(())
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

        // 1.5 MiB binary payload (> 256 KiB inline cap).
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

        // Cross-context read MUST return None.
        assert!(
            store
                .open_for_context(&receipt.artifact_id, "personal")
                .expect("open personal")
                .is_none()
        );

        // Matching context reads exact verified bytes.
        let mut opened = store
            .open_for_context(&receipt.artifact_id, "work")
            .expect("open work")
            .expect("artifact present");
        assert_eq!(opened.size_bytes, payload.len() as u64);
        assert_eq!(opened.sha256, expected_sha);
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
    fn retention_budget_prunes_oldest_artifacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            DiskOffloadArtifactStore::open(dir.path().join("offload-artifacts"), test_clock())
                .expect("open store")
                .with_limits(3600, 100);

        let mut w1 = store.begin_write("default", "a.bin").expect("begin 1");
        w1.write_chunk(&[1u8; 80]).expect("write 1");
        let r1 = w1.commit(None).expect("commit 1");

        let mut w2 = store.begin_write("default", "b.bin").expect("begin 2");
        w2.write_chunk(&[2u8; 80]).expect("write 2");
        let r2 = w2.commit(None).expect("commit 2");

        assert!(
            store
                .open_for_context(&r1.artifact_id, "default")
                .expect("open 1")
                .is_none(),
            "oldest artifact should be pruned when exceeding max_total_bytes"
        );
        assert!(
            store
                .open_for_context(&r2.artifact_id, "default")
                .expect("open 2")
                .is_some(),
            "newest artifact must be kept"
        );
    }
}
