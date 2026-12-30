//! Incremental content-addressed tree sync engine (`cas_sync`).
//!
//! Scans a local tree in bounded constant memory (`O_NOFOLLOW` via symlink metadata, refusing
//! symlinks, FIFOs, devices, sockets, set-id bits, and case/Unicode collisions), plans a 3-way
//! incremental delta against a baseline, and executes over either:
//! - Fast path: [`GuestCas`] (`cas.manifest` -> `cas.missing` -> `cas.put` -> `cas.apply`)
//! - Universal fallback: [`FileTransfer`] (`stat_file` -> `stage_write_range` -> `commit_staged_file`)

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cas_sync_plan::{CasSyncBaseline, check_tree_path_collisions, plan_cas_sync};
#[path = "cas_stat_cache.rs"]
mod stat_cache;
use crate::error::{ProviderError, ProviderRefusal};
use crate::file_transfer::{FileTransferReply, sha256_hex};
use crate::guest_cas::{
    CasConflictPolicy, DEFAULT_CAS_CHUNK_BYTES, GuestCas, GuestCasConflict, GuestCasManifestEntry,
    GuestCasManifestRequest, MAX_CAS_CHUNK_BYTES,
};
use crate::identity::Action;
use crate::traits::OperationContext;
use crate::transfer::reason as transfer_reason;

const MAX_SCAN_ENTRIES: usize = 100_000;
/// Maximum chunk digests in a single `cas.missing` or `cas.apply` call so metadata stays far
/// below the 24 MiB v2 frame ceiling even at the smallest 4 KiB chunk size.
pub const MAX_CAS_DIGESTS_PER_CALL: usize = 4096;
/// Default unique payload byte budget per CAS apply wave (half of the 512 MiB guest CAS cache).
pub const DEFAULT_CAS_WAVE_BYTES: u64 = 256 * 1024 * 1024;

/// Summary returned by an incremental CAS tree sync run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasSyncReport {
    pub applied: bool,
    pub written: u32,
    pub unchanged: u32,
    pub deleted: u32,
    pub chunks_sent: u32,
    pub chunks_reused: u32,
    pub payload_bytes_sent: u64,
    pub conflicts: Vec<GuestCasConflict>,
    pub updated_baseline: CasSyncBaseline,
}

/// Bounded-memory chunk reader for local files participating in a CAS sync.
#[derive(Debug, Clone)]
pub struct LocalTreeSource {
    root: PathBuf,
    chunk_size: usize,
    /// Maps chunk digest -> (relative path, byte offset, byte length) for on-demand streaming.
    chunk_locations: HashMap<String, (String, u64, usize)>,
}

impl LocalTreeSource {
    /// Scans `root` deterministically in sorted order, hashing files in `chunk_size` slices.
    pub fn scan(
        root: &Path,
        machine: &str,
        chunk_size: usize,
    ) -> Result<(Self, Vec<GuestCasManifestEntry>), ProviderError> {
        Self::scan_with_cache(
            root,
            machine,
            chunk_size,
            stat_cache::global(),
            stat_cache::now_ns(),
        )
    }

    fn scan_with_cache(
        root: &Path,
        machine: &str,
        chunk_size: usize,
        cache: &stat_cache::CasStatCache,
        now_ns: i128,
    ) -> Result<(Self, Vec<GuestCasManifestEntry>), ProviderError> {
        let chunk_size = chunk_size.clamp(4096, MAX_CAS_CHUNK_BYTES);
        let mut entries = Vec::new();
        let mut chunk_locations = HashMap::new();
        let mut scratch = vec![0u8; chunk_size];
        scan_dir(
            root,
            root,
            "",
            machine,
            chunk_size,
            cache,
            now_ns,
            &mut scratch,
            &mut entries,
            &mut chunk_locations,
        )?;
        check_tree_path_collisions(entries.iter().map(|e| e.path.as_str()), machine)?;
        Ok((
            Self {
                root: root.to_path_buf(),
                chunk_size,
                chunk_locations,
            },
            entries,
        ))
    }

    pub fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Reads one verified chunk directly from disk without buffering the full tree in memory.
    pub fn read_chunk(&self, digest: &str, machine: &str) -> Result<Vec<u8>, ProviderError> {
        let Some((rel, offset, len)) = self.chunk_locations.get(digest) else {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                format!("unknown chunk digest {digest}"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        };
        let full = self.root.join(rel);
        let meta = std::fs::symlink_metadata(&full).map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("stat {rel}: {e}"),
        })?;
        if !meta.file_type().is_file() {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("source {rel} changed into a non-regular entry"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let mut file = File::open(&full).map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("open {rel}: {e}"),
        })?;
        file.seek(SeekFrom::Start(*offset))
            .map_err(|e| ProviderError::Failed {
                reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
                message: format!("seek {rel}: {e}"),
            })?;
        let mut buf = vec![0u8; *len];
        let mut filled = 0usize;
        while filled < *len {
            let n = file
                .read(&mut buf[filled..])
                .map_err(|e| ProviderError::Failed {
                    reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
                    message: format!("read {rel}: {e}"),
                })?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        buf.truncate(filled);
        let actual = sha256_hex(&buf);
        if actual != digest {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_SOURCE_CHANGED,
                format!("source {rel} changed while reading chunk at offset {offset}"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(buf)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dir(
    root: &Path,
    dir: &Path,
    prefix: &str,
    machine: &str,
    chunk_size: usize,
    cache: &stat_cache::CasStatCache,
    now_ns: i128,
    buf: &mut [u8],
    entries: &mut Vec<GuestCasManifestEntry>,
    chunk_locations: &mut HashMap<String, (String, u64, usize)>,
) -> Result<(), ProviderError> {
    let mut names: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| ProviderError::Failed {
        reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
        message: format!("read_dir {}: {e}", dir.display()),
    })?;
    for item in rd {
        let item = item.map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("read_dir entry: {e}"),
        })?;
        let name = item.file_name().into_string().map_err(|_| {
            ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                "non-UTF-8 filename is refused in CAS sync",
            )
            .action(Action::EXEC)
            .resource(machine)
        })?;
        if name.starts_with(".sw-gt-") || name.starts_with(".sw-cas-") {
            continue;
        }
        names.push(name);
    }
    names.sort_unstable();

    for name in names {
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if rel == ".cache/sw-cas" {
            continue;
        }
        let full = dir.join(&name);
        let meta = std::fs::symlink_metadata(&full).map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("lstat {rel}: {e}"),
        })?;
        let ft = meta.file_type();
        if ft.is_dir() {
            scan_dir(
                root,
                &full,
                &rel,
                machine,
                chunk_size,
                cache,
                now_ns,
                buf,
                entries,
                chunk_locations,
            )?;
            continue;
        }
        if !ft.is_file() {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("non-regular entry {rel:?} is refused in CAS sync"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let raw_mode = meta.permissions().mode();
        if raw_mode & 0o6000 != 0 {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("set-id file {rel:?} is refused in CAS sync"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if entries.len() >= MAX_SCAN_ENTRIES {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!("source tree exceeds {MAX_SCAN_ENTRIES} entries"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        let stat_key = stat_cache::StatKey::from_metadata(&meta, chunk_size);
        let file_size = meta.len();
        if let Some(cached) = cache.lookup_at(&stat_key, now_ns) {
            for (idx, digest) in cached.chunks.iter().enumerate() {
                let chunk_offset = (idx as u64).saturating_mul(chunk_size as u64);
                let len = file_size
                    .saturating_sub(chunk_offset)
                    .min(chunk_size as u64) as usize;
                chunk_locations
                    .entry(digest.clone())
                    .or_insert_with(|| (rel.clone(), chunk_offset, len));
            }
            entries.push(GuestCasManifestEntry {
                path: rel,
                size: file_size,
                mode: raw_mode & 0o777,
                sha256: cached.sha256,
                chunks: cached.chunks,
            });
            continue;
        }
        let mut file = File::open(&full).map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("open {rel}: {e}"),
        })?;
        let pre_key = file
            .metadata()
            .ok()
            .map(|m| stat_cache::StatKey::from_metadata(&m, chunk_size));
        let mut whole: Option<Sha256> = None;
        let mut pending_single: Option<(Vec<u8>, String)> = None;
        let mut chunks = Vec::new();
        let mut offset = 0u64;
        loop {
            let mut filled = 0usize;
            while filled < chunk_size {
                let n =
                    file.read(&mut buf[filled..chunk_size])
                        .map_err(|e| ProviderError::Failed {
                            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
                            message: format!("read {rel}: {e}"),
                        })?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            let digest = sha256_hex(slice);
            chunk_locations
                .entry(digest.clone())
                .or_insert_with(|| (rel.clone(), offset, filled));
            offset = offset.saturating_add(filled as u64);
            if chunks.is_empty() && filled < chunk_size {
                chunks.push(digest.clone());
                pending_single = Some((Vec::new(), digest));
                break;
            }
            if let Some((first_bytes, _)) = pending_single.take() {
                // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
                let mut h = Sha256::new();
                h.update(&first_bytes);
                h.update(slice);
                whole = Some(h);
            } else if let Some(h) = whole.as_mut() {
                h.update(slice);
            } else {
                pending_single = Some((slice.to_vec(), digest.clone()));
            }
            chunks.push(digest);
        }
        let whole_hex = if let Some((_, single_digest)) = pending_single {
            single_digest
        } else if let Some(h) = whole {
            let final_digest = h.finalize();
            let mut hex = String::with_capacity(64);
            for byte in final_digest {
                use std::fmt::Write as _;
                let _ = write!(hex, "{byte:02x}");
            }
            hex
        } else {
            sha256_hex(&[])
        };
        if offset == file_size
            && let Some(pre) = pre_key
            && let Ok(post_meta) = file.metadata()
        {
            let post_key = stat_cache::StatKey::from_metadata(&post_meta, chunk_size);
            if post_key == pre {
                cache.store_at(
                    post_key,
                    stat_cache::CachedHash {
                        sha256: whole_hex.clone(),
                        chunks: chunks.clone(),
                    },
                    now_ns,
                );
            }
        }
        entries.push(GuestCasManifestEntry {
            path: rel,
            size: offset,
            mode: raw_mode & 0o777,
            sha256: whole_hex,
            chunks,
        });
    }
    let _ = root;
    Ok(())
}

/// Runs incremental CAS sync against a guest companion implementing [`GuestCas`].
#[allow(clippy::too_many_arguments)]
pub async fn sync_tree_via_guest_cas(
    cas: &dyn GuestCas,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    local_root: &Path,
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    allow_delete: bool,
    chunk_size: u32,
) -> Result<FileTransferReply<CasSyncReport>, ProviderError> {
    let eff_chunk = if chunk_size == 0 {
        DEFAULT_CAS_CHUNK_BYTES
    } else {
        chunk_size.clamp(4096, MAX_CAS_CHUNK_BYTES as u32)
    };
    let (source, src_entries) = LocalTreeSource::scan(local_root, machine, eff_chunk as usize)?;
    let target_manifest = match cas
        .manifest(
            op,
            GuestCasManifestRequest {
                machine: machine.to_owned(),
                root: guest_root.to_owned(),
                max_entries: MAX_SCAN_ENTRIES as u32,
                chunk_size: eff_chunk,
            },
        )
        .await?
    {
        FileTransferReply::NotRunning(state) => return Ok(FileTransferReply::NotRunning(state)),
        FileTransferReply::Ok(m) => m,
    };
    if target_manifest.truncated {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            format!("guest manifest for {guest_root:?} was truncated; refusing unsafe sync"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }

    let plan = plan_cas_sync(
        machine,
        &src_entries,
        &target_manifest.entries,
        baseline,
        conflict_policy,
        allow_delete,
    )?;

    if !plan.conflicts.is_empty() && conflict_policy == CasConflictPolicy::Fail {
        return Ok(FileTransferReply::Ok(CasSyncReport {
            applied: false,
            written: 0,
            unchanged: plan.unchanged,
            deleted: 0,
            chunks_sent: 0,
            chunks_reused: 0,
            payload_bytes_sent: 0,
            conflicts: plan.conflicts,
            updated_baseline: baseline.clone(),
        }));
    }

    if plan.writes.is_empty() && plan.deletes.is_empty() {
        let updated_baseline = baseline_from_entries(&src_entries);
        return Ok(FileTransferReply::Ok(CasSyncReport {
            applied: true,
            written: 0,
            unchanged: plan.unchanged,
            deleted: 0,
            chunks_sent: 0,
            chunks_reused: 0,
            payload_bytes_sent: 0,
            conflicts: plan.conflicts,
            updated_baseline,
        }));
    }

    crate::cas_sync_fallback::apply_cas_waves(
        cas,
        op,
        machine,
        guest_root,
        &source,
        &src_entries,
        baseline,
        conflict_policy,
        plan.unchanged,
        plan.writes,
        plan.deletes,
        DEFAULT_CAS_WAVE_BYTES,
        MAX_CAS_DIGESTS_PER_CALL,
    )
    .await
}

pub use crate::cas_sync_fallback::{stat_files_bounded, sync_tree_via_file_transfer};

fn is_cas_route_unsupported(err: &ProviderError) -> bool {
    matches!(
        err,
        ProviderError::Refused(r)
            if r.reason == crate::reason::SW_PROVIDER_ACTION_UNSUPPORTED
                || r.reason == transfer_reason::SW_TRANSFER_UNSUPPORTED
    )
}

/// Negotiates between [`GuestCas`] and [`crate::FileTransfer`] before any mutation starts.
///
/// Only falls back to `file_transfer` when `guest_cas` is absent or its initial read-only
/// `manifest` probe refuses with `SW_PROVIDER_ACTION_UNSUPPORTED` / `SW_TRANSFER_UNSUPPORTED`.
/// Once `manifest` succeeds, any subsequent failure is returned directly without switching routes.
#[allow(clippy::too_many_arguments)]
pub async fn sync_tree_negotiated(
    guest_cas: Option<&dyn GuestCas>,
    file_transfer: Option<&dyn crate::file_transfer::FileTransfer>,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    local_root: &Path,
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    allow_delete: bool,
    chunk_size: u32,
    stage_prefix: &str,
) -> Result<FileTransferReply<CasSyncReport>, ProviderError> {
    if let Some(cas) = guest_cas {
        let eff_chunk = if chunk_size == 0 {
            DEFAULT_CAS_CHUNK_BYTES
        } else {
            chunk_size.clamp(4096, MAX_CAS_CHUNK_BYTES as u32)
        };
        match cas
            .manifest(
                op,
                GuestCasManifestRequest {
                    machine: machine.to_owned(),
                    root: guest_root.to_owned(),
                    max_entries: MAX_SCAN_ENTRIES as u32,
                    chunk_size: eff_chunk,
                },
            )
            .await
        {
            Ok(FileTransferReply::NotRunning(state)) => {
                return Ok(FileTransferReply::NotRunning(state));
            }
            Ok(FileTransferReply::Ok(target_manifest)) => {
                if target_manifest.truncated {
                    return Err(ProviderRefusal::new(
                        transfer_reason::SW_TRANSFER_UNSUPPORTED,
                        format!(
                            "guest manifest for {guest_root:?} was truncated; refusing unsafe sync"
                        ),
                    )
                    .action(Action::EXEC)
                    .resource(machine)
                    .into());
                }
                let (source, src_entries) =
                    LocalTreeSource::scan(local_root, machine, eff_chunk as usize)?;
                let plan = plan_cas_sync(
                    machine,
                    &src_entries,
                    &target_manifest.entries,
                    baseline,
                    conflict_policy,
                    allow_delete,
                )?;
                if !plan.conflicts.is_empty() && conflict_policy == CasConflictPolicy::Fail {
                    return Ok(FileTransferReply::Ok(CasSyncReport {
                        applied: false,
                        written: 0,
                        unchanged: plan.unchanged,
                        deleted: 0,
                        chunks_sent: 0,
                        chunks_reused: 0,
                        payload_bytes_sent: 0,
                        conflicts: plan.conflicts,
                        updated_baseline: baseline.clone(),
                    }));
                }
                if plan.writes.is_empty() && plan.deletes.is_empty() {
                    return Ok(FileTransferReply::Ok(CasSyncReport {
                        applied: true,
                        written: 0,
                        unchanged: plan.unchanged,
                        deleted: 0,
                        chunks_sent: 0,
                        chunks_reused: 0,
                        payload_bytes_sent: 0,
                        conflicts: plan.conflicts,
                        updated_baseline: baseline_from_entries(&src_entries),
                    }));
                }
                // Route is now committed to GuestCas; never switch routes mid-mutation.
                return crate::cas_sync_fallback::apply_cas_waves(
                    cas,
                    op,
                    machine,
                    guest_root,
                    &source,
                    &src_entries,
                    baseline,
                    conflict_policy,
                    plan.unchanged,
                    plan.writes,
                    plan.deletes,
                    DEFAULT_CAS_WAVE_BYTES,
                    MAX_CAS_DIGESTS_PER_CALL,
                )
                .await;
            }
            Err(err) if is_cas_route_unsupported(&err) && file_transfer.is_some() => {
                // Pre-mutation probe showed guest lacks cas.*; fall through to FileTransfer.
            }
            Err(err) => return Err(err),
        }
    }
    if let Some(ft) = file_transfer {
        return sync_tree_via_file_transfer(
            ft,
            op,
            machine,
            guest_root,
            local_root,
            baseline,
            conflict_policy,
            allow_delete,
            stage_prefix,
        )
        .await;
    }
    Err(ProviderRefusal::new(
        transfer_reason::SW_TRANSFER_UNSUPPORTED,
        format!("machine {machine} supports neither GuestCas nor FileTransfer"),
    )
    .action(Action::EXEC)
    .resource(machine)
    .into())
}

pub(crate) fn baseline_from_entries(entries: &[GuestCasManifestEntry]) -> CasSyncBaseline {
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(entry.path.clone(), entry.sha256.clone());
    }
    CasSyncBaseline { entries: map }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount};

    use crate::file_transfer::TransferFuture;
    use crate::guest_cas::{
        GuestCasApplyReply, GuestCasApplyRequest, GuestCasManifestReply, GuestCasMissingReply,
        GuestCasMissingRequest, GuestCasPutReply, GuestCasPutRequest,
    };

    #[derive(Default)]
    struct FakeGuestCasState {
        files: BTreeMap<String, (Vec<u8>, u32)>,
        cache: HashMap<String, Vec<u8>>,
        cache_access: HashMap<String, u64>,
        access_seq: u64,
        max_cache_bytes: Option<usize>,
        fail_after_puts: Option<usize>,
        put_count: usize,
        apply_calls: usize,
        max_deletes_in_call: usize,
    }

    impl FakeGuestCasState {
        fn touch(&mut self, digest: &str) {
            self.access_seq += 1;
            self.cache_access.insert(digest.to_owned(), self.access_seq);
        }

        fn evict_if_needed(&mut self) {
            let Some(cap) = self.max_cache_bytes else {
                return;
            };
            let mut total: usize = self.cache.values().map(Vec::len).sum();
            while total > cap {
                let oldest = self
                    .cache
                    .keys()
                    .min_by_key(|k| self.cache_access.get(*k).copied().unwrap_or(0))
                    .cloned();
                let Some(evict) = oldest else {
                    break;
                };
                if let Some(bytes) = self.cache.remove(&evict) {
                    total = total.saturating_sub(bytes.len());
                }
                self.cache_access.remove(&evict);
            }
        }
    }

    struct FakeGuestCas {
        state: Arc<Mutex<FakeGuestCasState>>,
    }

    impl GuestCas for FakeGuestCas {
        fn manifest<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: GuestCasManifestRequest,
        ) -> crate::file_transfer::TransferFuture<'a, GuestCasManifestReply> {
            let state = self.state.clone();
            Box::pin(async move {
                let guard = state.lock().unwrap();
                let chunk_size = req.chunk_size.max(4096) as usize;
                let mut entries = Vec::new();
                let mut total = 0u64;
                for (path, (bytes, mode)) in &guard.files {
                    let chunks: Vec<String> = bytes.chunks(chunk_size).map(sha256_hex).collect();
                    total += bytes.len() as u64;
                    entries.push(GuestCasManifestEntry {
                        path: path.clone(),
                        size: bytes.len() as u64,
                        mode: *mode,
                        sha256: sha256_hex(bytes),
                        chunks,
                    });
                }
                Ok(FileTransferReply::Ok(GuestCasManifestReply {
                    entries,
                    total_bytes: total,
                    truncated: false,
                }))
            })
        }

        fn missing_chunks<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: GuestCasMissingRequest,
        ) -> crate::file_transfer::TransferFuture<'a, GuestCasMissingReply> {
            let state = self.state.clone();
            Box::pin(async move {
                let mut guard = state.lock().unwrap();
                let mut missing = Vec::new();
                for d in req.digests {
                    if guard.cache.contains_key(&d) {
                        guard.touch(&d);
                    } else {
                        missing.push(d);
                    }
                }
                Ok(FileTransferReply::Ok(GuestCasMissingReply { missing }))
            })
        }

        fn put_chunk<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: GuestCasPutRequest,
        ) -> crate::file_transfer::TransferFuture<'a, GuestCasPutReply> {
            let state = self.state.clone();
            Box::pin(async move {
                let mut guard = state.lock().unwrap();
                if let Some(limit) = guard.fail_after_puts
                    && guard.put_count >= limit
                {
                    return Err(ProviderError::Failed {
                        reason: crate::error::reason::SW_PROVIDER_FAILED,
                        message: "simulated crash mid-put".into(),
                    });
                }
                guard.put_count += 1;
                let len = req.data.len() as u64;
                let digest = req.digest;
                let stored = guard.cache.insert(digest.clone(), req.data).is_none();
                guard.touch(&digest);
                guard.evict_if_needed();
                Ok(FileTransferReply::Ok(GuestCasPutReply {
                    stored,
                    size: len,
                }))
            })
        }

        fn apply_tree<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: GuestCasApplyRequest,
        ) -> crate::file_transfer::TransferFuture<'a, GuestCasApplyReply> {
            let state = self.state.clone();
            Box::pin(async move {
                let mut guard = state.lock().unwrap();
                guard.apply_calls += 1;
                guard.max_deletes_in_call = guard.max_deletes_in_call.max(req.deletes.len());
                let mut written = 0u32;
                let mut deleted = 0u32;
                for f in &req.files {
                    let mut out = Vec::new();
                    for c in &f.chunks {
                        out.extend_from_slice(
                            guard
                                .cache
                                .get(c)
                                .expect("chunk present (must not be evicted before apply)"),
                        );
                    }
                    assert_eq!(sha256_hex(&out), f.sha256);
                    let target = if req.conflict_policy == CasConflictPolicy::KeepBoth
                        && guard.files.contains_key(&f.path)
                        && f.base_sha256.as_deref()
                            != Some(sha256_hex(&guard.files[&f.path].0).as_str())
                    {
                        format!("{}.sw-conflict-{}", f.path, &f.sha256[..8])
                    } else {
                        f.path.clone()
                    };
                    guard.files.insert(target, (out, f.mode));
                    written += 1;
                }
                for d in &req.deletes {
                    if guard.files.remove(&d.path).is_some() {
                        deleted += 1;
                    }
                }
                Ok(FileTransferReply::Ok(GuestCasApplyReply {
                    applied: true,
                    written,
                    unchanged: 0,
                    deleted,
                    conflicts: vec![],
                }))
            })
        }
    }

    fn test_op() -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("workspace.sync.v1").unwrap(),
            None,
        )
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            if let std::task::Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }

    #[test]
    fn phase4_exit_gate_unchanged_zero_bytes_single_edit_conflict_and_crash_recovery() {
        let dir = std::env::temp_dir().join(format!("sw-cas-sync-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let big_a = vec![b'A'; 12_000];
        let big_b = vec![b'B'; 12_000];
        std::fs::write(dir.join("src/a.bin"), &big_a).unwrap();
        std::fs::write(dir.join("src/b.bin"), &big_b).unwrap();

        let state = Arc::new(Mutex::new(FakeGuestCasState {
            fail_after_puts: Some(1),
            ..Default::default()
        }));
        let cas = FakeGuestCas {
            state: state.clone(),
        };
        let op = test_op();

        // 1. Crash mid-put after 1 chunk: retry reuses that cached chunk!
        let crashed = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            true,
            8192,
        ));
        assert!(crashed.is_err());
        state.lock().unwrap().fail_after_puts = None;

        let FileTransferReply::Ok(first) = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            true,
            8192,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(first.applied);
        assert_eq!(first.written, 2);
        assert_eq!(
            first.chunks_reused, 1,
            "resumed after crash reused stored chunk"
        );

        // 2. Repeat unchanged tree: ZERO payload bytes sent!
        let FileTransferReply::Ok(repeat) = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &first.updated_baseline,
            CasConflictPolicy::Fail,
            true,
            8192,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(repeat.applied);
        assert_eq!(repeat.payload_bytes_sent, 0);
        assert_eq!(repeat.written, 0);
        assert_eq!(repeat.unchanged, 2);

        // 3. Edit only tail chunk of b.bin: sends ONLY the 1 changed chunk (3808 bytes), reuses first 8192-byte chunk!
        let mut edited_b = big_b.clone();
        edited_b[10_000] = b'Z';
        std::fs::write(dir.join("src/b.bin"), &edited_b).unwrap();
        let FileTransferReply::Ok(edit_res) = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &repeat.updated_baseline,
            CasConflictPolicy::Fail,
            true,
            8192,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(edit_res.applied);
        assert_eq!(edit_res.written, 1);
        assert_eq!(edit_res.unchanged, 1);
        assert_eq!(edit_res.chunks_sent, 1);
        assert_eq!(edit_res.chunks_reused, 1);
        assert_eq!(edit_res.payload_bytes_sent, (12_000 - 8192) as u64);

        // 4. Target concurrently modifies a.bin while local also modifies a.bin -> Fail policy refuses with 0 bytes sent!
        state
            .lock()
            .unwrap()
            .files
            .insert("src/a.bin".into(), (b"target-concurrent".to_vec(), 0o644));
        std::fs::write(dir.join("src/a.bin"), b"source-concurrent").unwrap();
        let FileTransferReply::Ok(conflict) = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &edit_res.updated_baseline,
            CasConflictPolicy::Fail,
            true,
            8192,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(!conflict.applied);
        assert_eq!(conflict.payload_bytes_sent, 0);
        assert_eq!(conflict.conflicts.len(), 1);
        assert_eq!(conflict.conflicts[0].reason, "target_modified");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn waves_bound_metadata_and_prevent_cache_eviction_and_reject_truncated_manifest() {
        let dir = std::env::temp_dir().join(format!("sw-cas-waves-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Six 16 KiB unique files = 96 KiB unique payload at smallest 4 KiB chunk size (24 chunks)
        for i in 0u8..6 {
            let mut data = vec![0u8; 16 * 1024];
            for (idx, b) in data.iter_mut().enumerate() {
                *b = i.wrapping_mul(31).wrapping_add((idx % 251) as u8);
            }
            std::fs::write(dir.join(format!("f{i}.bin")), data).unwrap();
        }
        let (source, src_entries) = LocalTreeSource::scan(&dir, "vm-1", 4096).unwrap();
        let plan = plan_cas_sync(
            "vm-1",
            &src_entries,
            &[],
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            false,
        )
        .unwrap();
        // Wave budget 32 KiB + max 6 chunk refs splits 96 KiB (24 chunks) into bounded waves.
        let waves = crate::cas_sync_fallback::partition_apply_waves(&plan.writes, 32 * 1024, 6);
        assert!(
            waves.len() >= 4,
            "expected multiple waves, got {}",
            waves.len()
        );
        for wave in &waves {
            let refs: usize = wave.iter().map(|f| f.chunks.len()).sum();
            let bytes: u64 = wave.iter().map(|f| f.size).sum();
            assert!(refs <= 6 && bytes <= 32 * 1024);
        }

        // Apply with small 32 KiB wave budget on mock guest, then repeat -> 0 bytes sent!
        let state = Arc::new(Mutex::new(FakeGuestCasState::default()));
        let cas = FakeGuestCas { state };
        let op = test_op();
        let FileTransferReply::Ok(first) = block_on(crate::cas_sync_fallback::apply_cas_waves(
            &cas,
            &op,
            "vm-1",
            "work",
            &source,
            &src_entries,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            0,
            plan.writes,
            vec![],
            32 * 1024,
            6,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(first.applied);
        assert_eq!(first.written, 6);
        assert_eq!(first.payload_bytes_sent, 96 * 1024);

        let FileTransferReply::Ok(repeat) = block_on(sync_tree_via_guest_cas(
            &cas,
            &op,
            "vm-1",
            "work",
            &dir,
            &first.updated_baseline,
            CasConflictPolicy::Fail,
            true,
            4096,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(repeat.applied);
        assert_eq!(repeat.payload_bytes_sent, 0);
        assert_eq!(repeat.unchanged, 6);

        // Truncated manifest must be refused before any mutation
        #[derive(Debug)]
        struct TruncatedCas;
        impl GuestCas for TruncatedCas {
            fn manifest<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasManifestRequest,
            ) -> TransferFuture<'a, GuestCasManifestReply> {
                Box::pin(async {
                    Ok(FileTransferReply::Ok(GuestCasManifestReply {
                        entries: vec![],
                        total_bytes: 0,
                        truncated: true,
                    }))
                })
            }
            fn missing_chunks<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasMissingRequest,
            ) -> TransferFuture<'a, GuestCasMissingReply> {
                unreachable!()
            }
            fn put_chunk<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasPutRequest,
            ) -> TransferFuture<'a, GuestCasPutReply> {
                unreachable!()
            }
            fn apply_tree<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasApplyRequest,
            ) -> TransferFuture<'a, GuestCasApplyReply> {
                unreachable!()
            }
        }
        let err = block_on(sync_tree_via_guest_cas(
            &TruncatedCas,
            &op,
            "vm-1",
            "work",
            &dir,
            &first.updated_baseline,
            CasConflictPolicy::Fail,
            true,
            4096,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("truncated"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn negotiated_sync_falls_back_before_mutation_and_never_switches_mid_mutation() {
        use crate::file_transfer::{
            AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
            DownloadRangeRequest, FileTransfer, StageWriteReply, StageWriteRequest,
            TransferStatReply, TransferStatRequest,
        };
        use crate::transfer::TransferCapabilities;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct UnsupportedManifestCas;
        impl GuestCas for UnsupportedManifestCas {
            fn manifest<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: GuestCasManifestRequest,
            ) -> TransferFuture<'a, GuestCasManifestReply> {
                Box::pin(async move {
                    Err(ProviderRefusal::new(
                        crate::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        "guest does not advertise cas.manifest",
                    )
                    .action(Action::EXEC)
                    .resource(req.machine)
                    .into())
                })
            }
            fn missing_chunks<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasMissingRequest,
            ) -> TransferFuture<'a, GuestCasMissingReply> {
                unreachable!()
            }
            fn put_chunk<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasPutRequest,
            ) -> TransferFuture<'a, GuestCasPutReply> {
                unreachable!()
            }
            fn apply_tree<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasApplyRequest,
            ) -> TransferFuture<'a, GuestCasApplyReply> {
                unreachable!()
            }
        }

        #[derive(Debug)]
        struct MidMutationFailCas;
        impl GuestCas for MidMutationFailCas {
            fn manifest<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasManifestRequest,
            ) -> TransferFuture<'a, GuestCasManifestReply> {
                Box::pin(async {
                    Ok(FileTransferReply::Ok(GuestCasManifestReply {
                        entries: vec![],
                        total_bytes: 0,
                        truncated: false,
                    }))
                })
            }
            fn missing_chunks<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: GuestCasMissingRequest,
            ) -> TransferFuture<'a, GuestCasMissingReply> {
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(GuestCasMissingReply {
                        missing: req.digests,
                    }))
                })
            }
            fn put_chunk<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: GuestCasPutRequest,
            ) -> TransferFuture<'a, GuestCasPutReply> {
                Box::pin(async move {
                    Err(ProviderRefusal::new(
                        crate::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        "simulated failure during cas.put",
                    )
                    .action(Action::EXEC)
                    .resource(req.machine)
                    .into())
                })
            }
            fn apply_tree<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: GuestCasApplyRequest,
            ) -> TransferFuture<'a, GuestCasApplyReply> {
                unreachable!()
            }
        }

        #[derive(Debug, Default)]
        struct CountingFt {
            commits: Arc<AtomicUsize>,
        }
        impl FileTransfer for CountingFt {
            fn capabilities(&self) -> TransferCapabilities {
                TransferCapabilities::bounded_exec_baseline(4)
            }
            fn stat_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: TransferStatRequest,
            ) -> TransferFuture<'a, TransferStatReply> {
                Box::pin(async {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        mode: None,
                        sha256: None,
                    }))
                })
            }
            fn download_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: DownloadRangeRequest,
            ) -> TransferFuture<'a, DownloadRangeReply> {
                unreachable!()
            }
            fn stage_write_range<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: StageWriteRequest,
            ) -> TransferFuture<'a, StageWriteReply> {
                Box::pin(async move {
                    Ok(FileTransferReply::Ok(StageWriteReply {
                        bytes_written: req.data.len() as u64,
                        chunk_sha256: sha256_hex(&req.data),
                    }))
                })
            }
            fn commit_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                req: CommitStagedRequest,
            ) -> TransferFuture<'a, CommitStagedReply> {
                let commits = self.commits.clone();
                Box::pin(async move {
                    commits.fetch_add(1, Ordering::SeqCst);
                    Ok(FileTransferReply::Ok(CommitStagedReply {
                        size: req.expected_size,
                        sha256: req.expected_sha256,
                        mode: req.mode,
                    }))
                })
            }
            fn abort_staged_file<'a>(
                &'a self,
                _op: &'a OperationContext,
                _req: AbortStagedRequest,
            ) -> TransferFuture<'a, ()> {
                Box::pin(async { Ok(FileTransferReply::Ok(())) })
            }
        }

        let dir = std::env::temp_dir().join(format!("sw-cas-neg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"hello").unwrap();
        let op = test_op();

        // 1. Pre-mutation manifest unsupported -> falls back cleanly to FileTransfer
        let ft = CountingFt::default();
        let FileTransferReply::Ok(res) = block_on(sync_tree_negotiated(
            Some(&UnsupportedManifestCas),
            Some(&ft),
            &op,
            "vm-1",
            "work",
            &dir,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            false,
            4096,
            "p",
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(res.applied);
        assert_eq!(ft.commits.load(Ordering::SeqCst), 1);

        // 2. Failure after manifest succeeded (during cas.put) MUST NOT switch to FileTransfer
        let ft2 = CountingFt::default();
        let err = block_on(sync_tree_negotiated(
            Some(&MidMutationFailCas),
            Some(&ft2),
            &op,
            "vm-1",
            "work",
            &dir,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            false,
            4096,
            "p",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("cas.put"));
        assert_eq!(ft2.commits.load(Ordering::SeqCst), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn waves_protect_reused_chunks_under_lru_eviction_preflight_oversized_and_paginate_deletes() {
        let dir = std::env::temp_dir().join(format!("sw-cas-lru-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. H1 LRU eviction test: tight 32 KiB cache pre-filled with an OLD reused chunk R (8 KiB)
        // plus 3 newer filler chunks (24 KiB). When a wave reuses R and uploads 3 new chunks (24 KiB),
        // missing_chunks refreshes R's LRU recency so the filler chunks evict first and R survives apply.
        let reused_chunk = vec![b'R'; 8192];
        let reused_digest = sha256_hex(&reused_chunk);
        let mut f_bytes = reused_chunk.clone();
        f_bytes.extend_from_slice(&vec![b'1'; 8192]);
        let mut g_bytes = vec![b'2'; 8192];
        g_bytes.extend_from_slice(&vec![b'3'; 8192]);
        std::fs::write(dir.join("f.bin"), &f_bytes).unwrap();
        std::fs::write(dir.join("g.bin"), &g_bytes).unwrap();

        let state = Arc::new(Mutex::new(FakeGuestCasState {
            max_cache_bytes: Some(32 * 1024),
            ..Default::default()
        }));
        {
            let mut guard = state.lock().unwrap();
            // Insert reused chunk first (oldest) then 3 filler chunks (newer).
            guard.cache.insert(reused_digest.clone(), reused_chunk);
            guard.touch(&reused_digest);
            for filler_byte in *b"XYZ" {
                let filler = vec![filler_byte; 8192];
                let d = sha256_hex(&filler);
                guard.cache.insert(d.clone(), filler);
                guard.touch(&d);
            }
        }
        let cas = FakeGuestCas {
            state: state.clone(),
        };
        let op = test_op();
        let (source, src_entries) = LocalTreeSource::scan(&dir, "vm-1", 8192).unwrap();
        let plan = plan_cas_sync(
            "vm-1",
            &src_entries,
            &[],
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            false,
        )
        .unwrap();
        let FileTransferReply::Ok(res) = block_on(crate::cas_sync_fallback::apply_cas_waves(
            &cas,
            &op,
            "vm-1",
            "work",
            &source,
            &src_entries,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            0,
            plan.writes,
            vec![],
            32 * 1024,
            8,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(res.applied);
        assert_eq!(res.written, 2);
        assert_eq!(res.chunks_reused, 1);
        assert_eq!(res.chunks_sent, 3);

        // 2. M3 preflight: oversized single file fails BEFORE any wave is applied (0 apply calls).
        let dir2 = std::env::temp_dir().join(format!("sw-cas-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir2.join("a_small.bin"), vec![b'a'; 4096]).unwrap();
        std::fs::write(dir2.join("b_huge.bin"), vec![b'h'; 40 * 1024]).unwrap();
        let (src2, entries2) = LocalTreeSource::scan(&dir2, "vm-1", 4096).unwrap();
        let plan2 = plan_cas_sync(
            "vm-1",
            &entries2,
            &[],
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            false,
        )
        .unwrap();
        let st_oversize = Arc::new(Mutex::new(FakeGuestCasState::default()));
        let cas_oversize = FakeGuestCas {
            state: st_oversize.clone(),
        };
        let err_size = block_on(crate::cas_sync_fallback::apply_cas_waves(
            &cas_oversize,
            &op,
            "vm-1",
            "work",
            &src2,
            &entries2,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            0,
            plan2.writes.clone(),
            vec![],
            32 * 1024,
            16,
        ))
        .unwrap_err();
        assert!(err_size.to_string().contains("exceeds"));
        assert_eq!(
            st_oversize.lock().unwrap().apply_calls,
            0,
            "preflight must reject oversized file before applying any earlier wave"
        );

        // 3. M3 preflight: oversized chunk-ref count fails BEFORE any wave is applied (0 apply calls).
        let err_refs = block_on(crate::cas_sync_fallback::apply_cas_waves(
            &cas_oversize,
            &op,
            "vm-1",
            "work",
            &src2,
            &entries2,
            &CasSyncBaseline::default(),
            CasConflictPolicy::Fail,
            0,
            plan2.writes,
            vec![],
            64 * 1024,
            6,
        ))
        .unwrap_err();
        assert!(err_refs.to_string().contains("chunk references"));
        assert_eq!(
            st_oversize.lock().unwrap().apply_calls,
            0,
            "preflight must reject oversized chunk count before applying any earlier wave"
        );

        // 4. M3 mixed write+delete plan paginates deletes independently under max_chunk_refs = 3.
        let dir3 = std::env::temp_dir().join(format!("sw-cas-delpage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir3);
        std::fs::create_dir_all(&dir3).unwrap();
        std::fs::write(dir3.join("keep.bin"), vec![b'k'; 4096]).unwrap();
        let (src3, entries3) = LocalTreeSource::scan(&dir3, "vm-1", 4096).unwrap();
        let st_del = Arc::new(Mutex::new(FakeGuestCasState::default()));
        let mut base_entries = BTreeMap::new();
        let mut target_entries = Vec::new();
        for i in 0..7 {
            let p = format!("old_{i}.txt");
            let data = format!("old-{i}").into_bytes();
            let sha = sha256_hex(&data);
            st_del
                .lock()
                .unwrap()
                .files
                .insert(p.clone(), (data.clone(), 0o644));
            base_entries.insert(p.clone(), sha.clone());
            target_entries.push(GuestCasManifestEntry {
                path: p,
                size: data.len() as u64,
                mode: 0o644,
                sha256: sha,
                chunks: vec![],
            });
        }
        let baseline3 = CasSyncBaseline {
            entries: base_entries,
        };
        let plan3 = plan_cas_sync(
            "vm-1",
            &entries3,
            &target_entries,
            &baseline3,
            CasConflictPolicy::Fail,
            true,
        )
        .unwrap();
        assert_eq!(plan3.writes.len(), 1);
        assert_eq!(plan3.deletes.len(), 7);
        let cas_del = FakeGuestCas {
            state: st_del.clone(),
        };
        let FileTransferReply::Ok(del_res) = block_on(crate::cas_sync_fallback::apply_cas_waves(
            &cas_del,
            &op,
            "vm-1",
            "work",
            &src3,
            &entries3,
            &baseline3,
            CasConflictPolicy::Fail,
            0,
            plan3.writes,
            plan3.deletes,
            32 * 1024,
            3,
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(del_res.applied);
        assert_eq!(del_res.written, 1);
        assert_eq!(del_res.deleted, 7);
        let g = st_del.lock().unwrap();
        assert_eq!(g.apply_calls, 4, "1 write wave + 3 delete waves (3+3+1)");
        assert!(g.max_deletes_in_call <= 3);
        assert_eq!(g.files.len(), 1);
        assert!(g.files.contains_key("keep.bin"));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
    }

    #[test]
    fn stat_cache_hits_on_unchanged_and_invalidates_on_change_or_chunk_size() {
        let dir = std::env::temp_dir().join(format!(
            "sw-cas-stat-cache-test-{}-{}",
            std::process::id(),
            jiff::Timestamp::UNIX_EPOCH.as_nanosecond()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("multi.bin");
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        std::fs::write(&file_path, &payload).unwrap();

        let cache = stat_cache::CasStatCache::new();
        let meta = std::fs::symlink_metadata(&file_path).unwrap();
        let file_ts = stat_cache::StatKey::from_metadata(&meta, 4096).latest_ts_ns();
        let settled_now = file_ts + stat_cache::RACY_CLEAN_WINDOW_NS + 1_000_000_000;

        // Racy-clean timestamp (within 2s window) must bypass both store and lookup.
        let racy_now = file_ts + 500_000_000;
        let _ = LocalTreeSource::scan_with_cache(&dir, "vm-1", 4096, &cache, racy_now).unwrap();
        assert_eq!(cache.stats(), (0, 1));
        assert_eq!(cache.len(), 0, "racy-clean entry must not be stored");

        // Settled timestamp: first scan misses and populates the isolated cache.
        let (src1, entries1) =
            LocalTreeSource::scan_with_cache(&dir, "vm-1", 4096, &cache, settled_now).unwrap();
        assert_eq!(cache.stats(), (0, 2));
        assert_eq!(entries1.len(), 1);
        assert_eq!(entries1[0].chunks.len(), 3);
        assert_eq!(entries1[0].sha256, sha256_hex(&payload));
        assert_eq!(
            src1.read_chunk(&entries1[0].chunks[2], "vm-1").unwrap(),
            payload[8192..]
        );

        let (src2, entries2) =
            LocalTreeSource::scan_with_cache(&dir, "vm-1", 4096, &cache, settled_now).unwrap();
        assert_eq!(cache.stats(), (1, 2), "repeat scan should hit stat cache");
        assert_eq!(entries2, entries1);
        assert_eq!(
            src2.read_chunk(&entries2[0].chunks[1], "vm-1").unwrap(),
            payload[4096..8192]
        );

        // Changing chunk size must miss the cache and re-chunk accurately.
        let (_, entries_big) =
            LocalTreeSource::scan_with_cache(&dir, "vm-1", 8192, &cache, settled_now).unwrap();
        assert_eq!(cache.stats(), (1, 3));
        assert_eq!(entries_big[0].chunks.len(), 2);
        assert_eq!(entries_big[0].sha256, sha256_hex(&payload));

        // Same-size overwrite must invalidate when mtime advances (and even without mtime
        // change when within the racy-clean window).
        let mut modified = payload.clone();
        modified[0] ^= 0xFF;
        std::fs::write(&file_path, &modified).unwrap();
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap();
        let prev_mtime = f.metadata().unwrap().modified().unwrap();
        f.set_modified(prev_mtime + std::time::Duration::from_secs(10))
            .unwrap();
        drop(f);
        let mod_meta = std::fs::symlink_metadata(&file_path).unwrap();
        let mod_now = stat_cache::StatKey::from_metadata(&mod_meta, 4096).latest_ts_ns()
            + stat_cache::RACY_CLEAN_WINDOW_NS
            + 1_000_000_000;
        let (_, entries3) =
            LocalTreeSource::scan_with_cache(&dir, "vm-1", 4096, &cache, mod_now).unwrap();
        assert_eq!(entries3[0].sha256, sha256_hex(&modified));
        assert!(cache.len() <= stat_cache::MAX_ENTRIES);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
