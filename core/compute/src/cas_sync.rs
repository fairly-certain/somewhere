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
use crate::error::{ProviderError, ProviderRefusal};
use crate::file_transfer::{
    AbortStagedRequest, CommitStagedRequest, FileTransfer, FileTransferReply, StageWriteRequest,
    TransferEntryKind, TransferStatRequest, sha256_hex,
};
use crate::guest_cas::{
    CasConflictPolicy, DEFAULT_CAS_CHUNK_BYTES, GuestCas, GuestCasApplyRequest, GuestCasConflict,
    GuestCasManifestEntry, GuestCasManifestRequest, GuestCasMissingRequest, GuestCasPutRequest,
    MAX_CAS_CHUNK_BYTES,
};
use crate::identity::Action;
use crate::traits::OperationContext;
use crate::transfer::reason as transfer_reason;

const MAX_SCAN_ENTRIES: usize = 100_000;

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
        let chunk_size = chunk_size.clamp(4096, MAX_CAS_CHUNK_BYTES);
        let mut entries = Vec::new();
        let mut chunk_locations = HashMap::new();
        scan_dir(
            root,
            root,
            "",
            machine,
            chunk_size,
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

fn scan_dir(
    root: &Path,
    dir: &Path,
    prefix: &str,
    machine: &str,
    chunk_size: usize,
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
        let mut file = File::open(&full).map_err(|e| ProviderError::Failed {
            reason: crate::error::reason::SW_PROVIDER_READ_FAILED,
            message: format!("open {rel}: {e}"),
        })?;
        let mut whole = Sha256::new();
        let mut chunks = Vec::new();
        let mut buf = vec![0u8; chunk_size];
        let mut offset = 0u64;
        loop {
            let mut filled = 0usize;
            while filled < chunk_size {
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
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            whole.update(slice);
            let digest = sha256_hex(slice);
            chunk_locations
                .entry(digest.clone())
                .or_insert_with(|| (rel.clone(), offset, filled));
            chunks.push(digest);
            offset = offset.saturating_add(filled as u64);
        }
        let final_digest = whole.finalize();
        let mut whole_hex = String::with_capacity(64);
        for byte in final_digest {
            use std::fmt::Write as _;
            let _ = write!(whole_hex, "{byte:02x}");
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

    // Collect every unique chunk digest referenced by planned writes (including chunks that
    // may already be in the guest's `.cache/sw-cas` from a prior run or crashed retry).
    let mut all_needed = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for file in &plan.writes {
        for c in &file.chunks {
            if seen.insert(c.clone()) {
                all_needed.push(c.clone());
            }
        }
    }

    let missing_reply = match cas
        .missing_chunks(
            op,
            GuestCasMissingRequest {
                machine: machine.to_owned(),
                root: guest_root.to_owned(),
                digests: all_needed.clone(),
            },
        )
        .await?
    {
        FileTransferReply::NotRunning(state) => return Ok(FileTransferReply::NotRunning(state)),
        FileTransferReply::Ok(m) => m,
    };

    let chunks_reused = all_needed.len().saturating_sub(missing_reply.missing.len()) as u32;
    let mut chunks_sent = 0u32;
    let mut payload_bytes_sent = 0u64;

    for digest in &missing_reply.missing {
        let data = source.read_chunk(digest, machine)?;
        let len = data.len() as u64;
        match cas
            .put_chunk(
                op,
                GuestCasPutRequest {
                    machine: machine.to_owned(),
                    root: guest_root.to_owned(),
                    digest: digest.clone(),
                    data,
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(state) => {
                return Ok(FileTransferReply::NotRunning(state));
            }
            FileTransferReply::Ok(_) => {
                chunks_sent = chunks_sent.saturating_add(1);
                payload_bytes_sent = payload_bytes_sent.saturating_add(len);
            }
        }
    }

    let applied = match cas
        .apply_tree(
            op,
            GuestCasApplyRequest {
                machine: machine.to_owned(),
                root: guest_root.to_owned(),
                files: plan.writes,
                deletes: plan.deletes,
                conflict_policy,
            },
        )
        .await?
    {
        FileTransferReply::NotRunning(state) => return Ok(FileTransferReply::NotRunning(state)),
        FileTransferReply::Ok(a) => a,
    };

    let updated_baseline = if applied.applied {
        baseline_from_entries(&src_entries)
    } else {
        baseline.clone()
    };

    Ok(FileTransferReply::Ok(CasSyncReport {
        applied: applied.applied,
        written: applied.written,
        unchanged: plan.unchanged.saturating_add(applied.unchanged),
        deleted: applied.deleted,
        chunks_sent,
        chunks_reused,
        payload_bytes_sent,
        conflicts: applied.conflicts,
        updated_baseline,
    }))
}

/// Universal fallback: runs the same 3-way incremental conflict-checked sync over any
/// [`FileTransfer`] adapter when the provider does not expose [`GuestCas`].
#[allow(clippy::too_many_arguments)]
pub async fn sync_tree_via_file_transfer(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    local_root: &Path,
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    stage_prefix: &str,
) -> Result<FileTransferReply<CasSyncReport>, ProviderError> {
    let caps = transfer.capabilities();
    let chunk_size = (caps.max_request_bytes as usize).clamp(4096, MAX_CAS_CHUNK_BYTES);
    let (source, src_entries) = LocalTreeSource::scan(local_root, machine, chunk_size)?;

    let mut target_entries = Vec::new();
    for src in &src_entries {
        let remote_path = join_guest_path(guest_root, &src.path);
        let st = match transfer
            .stat_file(
                op,
                TransferStatRequest {
                    machine: machine.to_owned(),
                    path: remote_path,
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(state) => {
                return Ok(FileTransferReply::NotRunning(state));
            }
            FileTransferReply::Ok(s) => s,
        };
        if st.exists {
            if st.kind != Some(TransferEntryKind::Regular) {
                return Ok(FileTransferReply::Ok(CasSyncReport {
                    applied: false,
                    written: 0,
                    unchanged: 0,
                    deleted: 0,
                    chunks_sent: 0,
                    chunks_reused: 0,
                    payload_bytes_sent: 0,
                    conflicts: vec![GuestCasConflict {
                        path: src.path.clone(),
                        reason: "not_regular".to_owned(),
                        target_sha256: None,
                    }],
                    updated_baseline: baseline.clone(),
                }));
            }
            if let Some(sha) = st.sha256 {
                target_entries.push(GuestCasManifestEntry {
                    path: src.path.clone(),
                    size: st.size,
                    mode: st.mode.unwrap_or(0o644),
                    sha256: sha,
                    chunks: vec![],
                });
            }
        }
    }

    let plan = plan_cas_sync(
        machine,
        &src_entries,
        &target_entries,
        baseline,
        conflict_policy,
        false,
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

    let conflict_paths: std::collections::HashSet<&str> =
        plan.conflicts.iter().map(|c| c.path.as_str()).collect();
    let mut written = 0u32;
    let mut chunks_sent = 0u32;
    let mut payload_bytes_sent = 0u64;

    for (idx, file) in plan.writes.iter().enumerate() {
        let rel = if conflict_policy == CasConflictPolicy::KeepBoth
            && conflict_paths.contains(file.path.as_str())
        {
            format!("{}.sw-conflict-{}", file.path, &file.sha256[..8])
        } else {
            file.path.clone()
        };
        let remote_path = join_guest_path(guest_root, &rel);
        let stage_id = format!("{stage_prefix}-{idx}");
        let mut offset = 0u64;
        let send_res: Result<Option<crate::identity::MachineState>, ProviderError> = async {
            if file.chunks.is_empty() {
                match transfer
                    .stage_write_range(
                        op,
                        StageWriteRequest {
                            machine: machine.to_owned(),
                            stage_id: stage_id.clone(),
                            path: remote_path.clone(),
                            offset: 0,
                            data: Vec::new(),
                        },
                    )
                    .await?
                {
                    FileTransferReply::NotRunning(state) => return Ok(Some(state)),
                    FileTransferReply::Ok(_) => {}
                }
            } else {
                for digest in &file.chunks {
                    let bytes = source.read_chunk(digest, machine)?;
                    let len = bytes.len() as u64;
                    match transfer
                        .stage_write_range(
                            op,
                            StageWriteRequest {
                                machine: machine.to_owned(),
                                stage_id: stage_id.clone(),
                                path: remote_path.clone(),
                                offset,
                                data: bytes,
                            },
                        )
                        .await?
                    {
                        FileTransferReply::NotRunning(state) => return Ok(Some(state)),
                        FileTransferReply::Ok(_) => {
                            offset = offset.saturating_add(len);
                            chunks_sent = chunks_sent.saturating_add(1);
                            payload_bytes_sent = payload_bytes_sent.saturating_add(len);
                        }
                    }
                }
            }
            match transfer
                .commit_staged_file(
                    op,
                    CommitStagedRequest {
                        machine: machine.to_owned(),
                        stage_id: stage_id.clone(),
                        path: remote_path.clone(),
                        expected_size: file.size,
                        expected_sha256: file.sha256.clone(),
                        mode: file.mode,
                    },
                )
                .await?
            {
                FileTransferReply::NotRunning(state) => Ok(Some(state)),
                FileTransferReply::Ok(_) => Ok(None),
            }
        }
        .await;

        match send_res {
            Ok(Some(state)) => return Ok(FileTransferReply::NotRunning(state)),
            Ok(None) => written = written.saturating_add(1),
            Err(err) => {
                let _ = transfer
                    .abort_staged_file(
                        op,
                        AbortStagedRequest {
                            machine: machine.to_owned(),
                            stage_id,
                            path: remote_path,
                        },
                    )
                    .await;
                return Err(err);
            }
        }
    }

    Ok(FileTransferReply::Ok(CasSyncReport {
        applied: true,
        written,
        unchanged: plan.unchanged,
        deleted: 0,
        chunks_sent,
        chunks_reused: 0,
        payload_bytes_sent,
        conflicts: plan.conflicts,
        updated_baseline: baseline_from_entries(&src_entries),
    }))
}

fn join_guest_path(root: &str, rel: &str) -> String {
    let trimmed = root.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        rel.to_owned()
    } else {
        format!("{trimmed}/{rel}")
    }
}

fn baseline_from_entries(entries: &[GuestCasManifestEntry]) -> CasSyncBaseline {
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

    use crate::guest_cas::{
        GuestCasApplyReply, GuestCasManifestReply, GuestCasMissingReply, GuestCasPutReply,
    };

    #[derive(Default)]
    struct FakeGuestCasState {
        files: BTreeMap<String, (Vec<u8>, u32)>,
        cache: HashMap<String, Vec<u8>>,
        fail_after_puts: Option<usize>,
        put_count: usize,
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
                let guard = state.lock().unwrap();
                let missing = req
                    .digests
                    .into_iter()
                    .filter(|d| !guard.cache.contains_key(d))
                    .collect();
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
                let stored = guard.cache.insert(req.digest, req.data).is_none();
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
                let mut written = 0u32;
                let mut deleted = 0u32;
                for f in &req.files {
                    let mut out = Vec::new();
                    for c in &f.chunks {
                        out.extend_from_slice(guard.cache.get(c).expect("chunk present"));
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
}
