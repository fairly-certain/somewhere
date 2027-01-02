//! Bounded, disk-backed, generation-scoped staging store for [`crate::file_transfer::DockerFileTransfer`].

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sha2::{Digest as _, Sha256};
use sw_compute::{
    Action, ProviderError, ProviderRefusal, ResourceGeneration, StageWriteReply, reason,
    sha256_hex, transfer,
};

/// Maximum size of one staged Docker upload file (256 MiB; streamed via `PUT /archive`).
pub(crate) const MAX_STAGED_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum aggregate staged bytes retained across all active uploads (512 MiB).
pub(crate) const MAX_TOTAL_STAGED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum number of concurrent staged uploads before refusing new stages.
pub(crate) const MAX_STAGED_ENTRIES: usize = 32;
/// Inactivity expiry window for abandoned stages (10 minutes).
pub(crate) const STAGE_EXPIRY_SECS: i64 = 600;

static STAGE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Generates an unpredictable 24-hex token for private staging names.
pub(crate) fn random_stage_token(salt: &str) -> String {
    let mut raw = [0u8; 16];
    let urandom_ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .is_ok();
    let seq = STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    if urandom_ok {
        hasher.update(raw);
    }
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(salt.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// RAII guard for a private temporary file (such as a streamed tar archive) that removes the
/// file on drop even when an async upload/download is cancelled.
#[must_use]
#[derive(Debug)]
pub(crate) struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    /// Reserves a fresh non-existent temp path for `Transfer::DownloadBounded` (which creates
    /// the file exclusively with `O_CREAT | O_EXCL` mode `0600`).
    pub(crate) fn reserve_path(prefix: &str, salt: &str) -> Self {
        let dir = std::env::temp_dir();
        let token = random_stage_token(salt);
        Self {
            path: dir.join(format!(".sw-docker-{prefix}-{token}.tmp")),
        }
    }

    /// Creates a new private `0600` temp file with `create_new(true)`.
    pub(crate) fn create_private(prefix: &str, salt: &str) -> Result<(Self, File), ProviderError> {
        let dir = std::env::temp_dir();
        for _ in 0..8 {
            let token = random_stage_token(salt);
            let path = dir.join(format!(".sw-docker-{prefix}-{token}.tmp"));
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            // Ephemeral private 0600 staging file (not durable state; unlinked on drop).
            #[allow(clippy::disallowed_methods)]
            let opened = opts.open(&path);
            match opened {
                Ok(file) => return Ok((Self { path }, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: format!("failed creating private Docker temp file: {e}"),
                    });
                }
            }
        }
        Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: "exhausted unique private Docker temp filenames".into(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Streams a SHA-256 hex digest over `[offset, offset + len)` of `file` using a 64 KiB buffer.
pub(crate) fn hash_file_slice(
    file: &mut File,
    offset: u64,
    len: u64,
) -> Result<String, ProviderError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("failed seeking Docker archive file: {e}"),
        })?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = file
            .read(&mut buf[..want])
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed reading Docker archive file: {e}"),
            })?;
        if n == 0 {
            return Err(ProviderError::Failed {
                reason: transfer::reason::SW_TRANSFER_INTEGRITY,
                message: format!(
                    "Docker archive payload ended early ({} bytes remaining)",
                    remaining
                ),
            });
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StageKey {
    pub(crate) machine: String,
    pub(crate) stage_id: String,
    pub(crate) path: String,
}

/// Private `0600` disk-backed staging file that removes itself on drop and releases any
/// in-flight commit byte reservation held against [`StagedStore`].
#[derive(Debug)]
pub(crate) struct StagedFile {
    pub(crate) container_id: String,
    pub(crate) generation: ResourceGeneration,
    pub(crate) updated_secs: i64,
    pub(crate) len: u64,
    path: PathBuf,
    file: File,
    in_flight: Option<(Arc<AtomicU64>, u64)>,
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        if let Some((counter, reserved)) = self.in_flight.take() {
            counter.fetch_sub(reserved, Ordering::SeqCst);
        }
    }
}

impl StagedFile {
    fn create(
        machine: &str,
        container_id: &str,
        generation: ResourceGeneration,
        now_secs: i64,
    ) -> Result<Self, ProviderError> {
        let dir = std::env::temp_dir();
        for _ in 0..8 {
            let token = random_stage_token(machine);
            let path = dir.join(format!(".sw-docker-upload-{token}.tmp"));
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            // Ephemeral private 0600 staging file (not durable state; unlinked on drop).
            #[allow(clippy::disallowed_methods)]
            let opened = opts.open(&path);
            match opened {
                Ok(file) => {
                    return Ok(Self {
                        container_id: container_id.to_owned(),
                        generation,
                        updated_secs: now_secs,
                        len: 0,
                        path,
                        file,
                        in_flight: None,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: format!("failed creating private Docker staging file: {e}"),
                    });
                }
            }
        }
        Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: "exhausted unique private Docker staging filenames".into(),
        })
    }

    pub(crate) fn verify_and_hash(&mut self) -> Result<String, ProviderError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed seeking Docker staging file: {e}"),
            })?;
        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = self
                .file
                .read(&mut buf)
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("failed reading Docker staging file: {e}"),
                })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        if total != self.len {
            return Err(ProviderError::Failed {
                reason: transfer::reason::SW_TRANSFER_INTEGRITY,
                message: format!(
                    "staged file length changed on disk ({total} != {})",
                    self.len
                ),
            });
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    }

    pub(crate) fn open_read(&self) -> Result<File, ProviderError> {
        // Ephemeral private 0600 staging file owned by `self`.
        #[allow(clippy::disallowed_methods)]
        File::open(&self.path).map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("failed opening Docker staging file: {e}"),
        })
    }

    pub(crate) fn write_tar_to_temp(
        &mut self,
        leaf: &str,
        mode: u32,
    ) -> Result<TempFileGuard, ProviderError> {
        let (guard, mut tar_file) = TempFileGuard::create_private("tar", leaf)?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed seeking Docker staging file: {e}"),
            })?;
        crate::tar::encode_single_file_tar_to_writer(
            leaf,
            &mut self.file,
            self.len,
            mode,
            &mut tar_file,
        )
        .map_err(|e| {
            ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, e)
                .action(Action::EXEC)
                .resource(&self.container_id)
        })?;
        Ok(guard)
    }
}

/// Bounded disk-backed staging map for Docker uploads.
#[derive(Debug)]
pub(crate) struct StagedStore {
    inner: Mutex<BTreeMap<StageKey, StagedFile>>,
    /// Bytes held by staged files currently taken out for commit and not yet dropped (Finding B).
    in_flight_bytes: Arc<AtomicU64>,
    max_file_bytes: u64,
    max_total_bytes: u64,
}

impl Default for StagedStore {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            in_flight_bytes: Arc::new(AtomicU64::new(0)),
            max_file_bytes: MAX_STAGED_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_STAGED_BYTES,
        }
    }
}

impl StagedStore {
    #[cfg(test)]
    pub(crate) fn with_limits(max_file_bytes: u64, max_total_bytes: u64) -> Self {
        Self {
            inner: Mutex::default(),
            in_flight_bytes: Arc::new(AtomicU64::new(0)),
            max_file_bytes,
            max_total_bytes,
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<StageKey, StagedFile>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn prune_expired(guard: &mut BTreeMap<StageKey, StagedFile>, now_secs: i64) {
        guard.retain(|_, buf| now_secs.saturating_sub(buf.updated_secs) <= STAGE_EXPIRY_SECS);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_chunk(
        &self,
        key: StageKey,
        machine: &str,
        container_id: &str,
        current_gen: ResourceGeneration,
        now_secs: i64,
        offset: u64,
        data: &[u8],
    ) -> Result<StageWriteReply, ProviderError> {
        let mut guard = self.lock();
        Self::prune_expired(&mut guard, now_secs);
        let total_held: u64 = guard
            .values()
            .map(|b| b.len)
            .sum::<u64>()
            .saturating_add(self.in_flight_bytes.load(Ordering::SeqCst));

        if offset == 0 {
            if guard.contains_key(&key) {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_CONFLICT,
                    "staging slot already exists for this stage_id and destination",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            if guard.len() >= MAX_STAGED_ENTRIES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_NO_SPACE,
                    "maximum concurrent Docker transfer stages reached",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            let created = StagedFile::create(machine, container_id, current_gen, now_secs)?;
            guard.insert(key.clone(), created);
        }

        let Some(buf) = guard.get_mut(&key) else {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                "missing staged upload buffer for non-zero offset",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        };
        if buf.container_id != container_id || buf.generation != current_gen {
            guard.remove(&key);
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                "container generation changed during staged upload",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if buf.len != offset {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                format!(
                    "staged offset {offset} does not match current length {}",
                    buf.len
                ),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let next_len = buf.len.saturating_add(data.len() as u64);
        let next_total = total_held.saturating_add(data.len() as u64);
        if next_len > self.max_file_bytes || next_total > self.max_total_bytes {
            if offset == 0 && buf.len == 0 {
                guard.remove(&key);
            }
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_NO_SPACE,
                "Docker staged upload exceeds configured byte budget",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let chunk_sha256 = sha256_hex(data);
        buf.file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| buf.file.write_all(data))
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("failed writing Docker staging chunk: {e}"),
            })?;
        buf.len = next_len;
        buf.updated_secs = now_secs;
        Ok(StageWriteReply {
            bytes_written: data.len() as u64,
            chunk_sha256,
        })
    }

    pub(crate) fn take_for_commit(
        &self,
        key: &StageKey,
        machine: &str,
        container_id: &str,
        current_gen: ResourceGeneration,
        now_secs: i64,
    ) -> Result<StagedFile, ProviderError> {
        let mut guard = self.lock();
        let mut staged = guard.remove(key).ok_or_else(|| {
            Self::prune_expired(&mut guard, now_secs);
            ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("no staged upload found for stage {:?}", key.stage_id),
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        // Retain the file's byte reservation until the returned StagedFile drops (Finding B).
        if staged.len > 0 {
            self.in_flight_bytes.fetch_add(staged.len, Ordering::SeqCst);
            staged.in_flight = Some((self.in_flight_bytes.clone(), staged.len));
        }
        Self::prune_expired(&mut guard, now_secs);
        drop(guard);
        // Finding H: enforce expiry on commit even when no intervening write triggered pruning.
        if now_secs.saturating_sub(staged.updated_secs) > STAGE_EXPIRY_SECS {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_RESUME_EXPIRED,
                "staged upload expired before commit",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if staged.container_id != container_id || staged.generation != current_gen {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                "container generation changed before commit",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(staged)
    }

    pub(crate) fn abort(&self, key: &StageKey) {
        self.lock().remove(key);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(stage_id: &str, path: &str) -> StageKey {
        StageKey {
            machine: "box".into(),
            stage_id: stage_id.into(),
            path: path.into(),
        }
    }

    #[test]
    fn enforces_entry_limit_expiry_on_write_and_commit_and_generation_binding() {
        let store = StagedStore::default();
        let gen1 = ResourceGeneration(1);
        let gen2 = ResourceGeneration(2);

        for i in 0..MAX_STAGED_ENTRIES {
            store
                .write_chunk(
                    key(&format!("s{i}"), "a.bin"),
                    "box",
                    "cid-1",
                    gen1,
                    100,
                    0,
                    b"hi",
                )
                .expect("within limit");
        }
        let overflow = store
            .write_chunk(
                key("overflow", "a.bin"),
                "box",
                "cid-1",
                gen1,
                100,
                0,
                b"hi",
            )
            .expect_err("entry cap must refuse");
        assert_eq!(
            overflow.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_NO_SPACE
        );

        // Advancing past STAGE_EXPIRY_SECS prunes abandoned entries automatically.
        store
            .write_chunk(
                key("fresh", "a.bin"),
                "box",
                "cid-1",
                gen1,
                100 + STAGE_EXPIRY_SECS + 1,
                0,
                b"ok",
            )
            .expect("expired entries pruned");
        assert_eq!(store.len(), 1);

        // Finding H: idle stage older than STAGE_EXPIRY_SECS refuses on commit without any write.
        let expired = store
            .take_for_commit(
                &key("fresh", "a.bin"),
                "box",
                "cid-1",
                gen1,
                100 + (STAGE_EXPIRY_SECS * 2) + 5,
            )
            .expect_err("expired commit must refuse");
        assert_eq!(
            expired.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_RESUME_EXPIRED
        );

        // Recreated container with a new generation refuses stale commit.
        store
            .write_chunk(key("gen", "a.bin"), "box", "cid-1", gen1, 2000, 0, b"ok")
            .expect("write");
        let stale = store
            .take_for_commit(&key("gen", "a.bin"), "box", "cid-2", gen2, 2001)
            .expect_err("stale generation must refuse");
        assert_eq!(
            stale.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_GENERATION_CHANGED
        );

        // Duplicate offset=0 on same destination refuses with SW_TRANSFER_CONFLICT,
        // while same stage_id for a different destination stays isolated.
        store
            .write_chunk(key("dup", "one.bin"), "box", "cid-1", gen1, 2000, 0, b"1")
            .expect("first");
        let conflict = store
            .write_chunk(key("dup", "one.bin"), "box", "cid-1", gen1, 2000, 0, b"2")
            .expect_err("duplicate offset 0 must refuse");
        assert_eq!(
            conflict.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_CONFLICT
        );
        store
            .write_chunk(key("dup", "two.bin"), "box", "cid-1", gen1, 2000, 0, b"2")
            .expect("distinct destination allowed");
        store.abort(&key("dup", "one.bin"));
        store.abort(&key("dup", "two.bin"));
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn in_flight_commit_retains_aggregate_budget_until_drop() {
        let store = StagedStore::with_limits(32 * 1024 * 1024, 64 * 1024 * 1024);
        let gen1 = ResourceGeneration(1);
        let chunk = vec![0xABu8; 2 * 1024 * 1024];

        // Fill two 32 MiB staged files = 64 MiB (aggregate limit).
        for sid in ["a", "b"] {
            for i in 0..16u64 {
                store
                    .write_chunk(
                        key(sid, &format!("{sid}.bin")),
                        "box",
                        "cid-1",
                        gen1,
                        100,
                        i * (chunk.len() as u64),
                        &chunk,
                    )
                    .expect("within 64 MiB budget");
            }
        }
        // Take "a" out for an in-progress commit: its 32 MiB disk allocation is STILL live.
        let in_flight = store
            .take_for_commit(&key("a", "a.bin"), "box", "cid-1", gen1, 101)
            .expect("take for commit");
        let over = store
            .write_chunk(key("c", "c.bin"), "box", "cid-1", gen1, 102, 0, b"x")
            .expect_err("in-flight commit must still count against aggregate byte budget");
        assert_eq!(
            over.refusal().expect("refusal").reason,
            transfer::reason::SW_TRANSFER_NO_SPACE
        );
        // Once the commit finishes and drops `in_flight`, its 32 MiB budget is reclaimed.
        drop(in_flight);
        store
            .write_chunk(key("c", "c.bin"), "box", "cid-1", gen1, 103, 0, b"x")
            .expect("budget reclaimed after StagedFile drop");
        store.abort(&key("b", "b.bin"));
        store.abort(&key("c", "c.bin"));
    }
}
