//! Universal `FileTransfer`-based fallback for 3-way incremental tree sync when a provider
//! does not expose [`crate::GuestCas`].

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::task::Poll;

const CAS_PUT_CONCURRENCY: usize = 12;
const STAT_FILE_CONCURRENCY: usize = 12;

/// Bounded concurrent `stat_file` fan-out clamped to `transfer.capabilities().max_parallel`
/// within `1..=12`, sorted by relative path for deterministic planning.
pub async fn stat_files_bounded(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    paths: Vec<String>,
) -> Result<FileTransferReply<Vec<(String, TransferStatReply)>>, ProviderError> {
    let limit = usize::from(transfer.capabilities().max_parallel).clamp(1, STAT_FILE_CONCURRENCY);
    match run_bounded_replies(paths, limit, |rel_path| {
        let remote_path = join_guest_path(guest_root, &rel_path);
        async move {
            match transfer
                .stat_file(
                    op,
                    TransferStatRequest {
                        machine: machine.to_owned(),
                        path: remote_path,
                    },
                )
                .await?
            {
                FileTransferReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
                FileTransferReply::Ok(st) => Ok(FileTransferReply::Ok((rel_path, st))),
            }
        }
    })
    .await?
    {
        FileTransferReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
        FileTransferReply::Ok(mut rows) => {
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(FileTransferReply::Ok(rows))
        }
    }
}

/// Zero-dependency bounded-concurrency future driver for runtime-free `sw-compute`.
/// Polls up to `limit` futures concurrently and short-circuits on the first `Err` or
/// `FileTransferReply::NotRunning`.
async fn run_bounded_replies<I, T, F>(
    items: I,
    limit: usize,
    mut make: impl FnMut(I::Item) -> F,
) -> Result<FileTransferReply<Vec<T>>, ProviderError>
where
    I: IntoIterator,
    F: Future<Output = Result<FileTransferReply<T>, ProviderError>>,
{
    let cap = limit.max(1);
    let mut iter = items.into_iter().fuse();
    let mut active: Vec<Pin<Box<F>>> = Vec::with_capacity(cap);
    let mut results = Vec::new();
    std::future::poll_fn(|cx| {
        loop {
            while active.len() < cap {
                let Some(item) = iter.next() else {
                    break;
                };
                active.push(Box::pin(make(item)));
            }
            if active.is_empty() {
                return Poll::Ready(Ok(FileTransferReply::Ok(std::mem::take(&mut results))));
            }
            let mut made_progress = false;
            let mut i = 0usize;
            while i < active.len() {
                match active[i].as_mut().poll(cx) {
                    Poll::Ready(Ok(FileTransferReply::Ok(value))) => {
                        active.swap_remove(i);
                        results.push(value);
                        made_progress = true;
                    }
                    Poll::Ready(Ok(FileTransferReply::NotRunning(state))) => {
                        active.clear();
                        return Poll::Ready(Ok(FileTransferReply::NotRunning(state)));
                    }
                    Poll::Ready(Err(err)) => {
                        active.clear();
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending => {
                        i += 1;
                    }
                }
            }
            if !made_progress {
                return Poll::Pending;
            }
        }
    })
    .await
}

use crate::cas_sync::{CasSyncReport, LocalTreeSource, baseline_from_entries};
use crate::cas_sync_plan::{CasSyncBaseline, plan_cas_sync};
use crate::error::{ProviderError, ProviderRefusal};
use crate::file_transfer::{
    AbortStagedRequest, CommitStagedRequest, FileTransfer, FileTransferReply, StageWriteRequest,
    TransferEntryKind, TransferStatReply, TransferStatRequest,
};
use crate::guest_cas::{
    CasConflictPolicy, GuestCasConflict, GuestCasManifestEntry, MAX_CAS_CHUNK_BYTES,
};
use crate::identity::Action;
use crate::traits::OperationContext;
use crate::transfer::reason as transfer_reason;

/// Universal fallback: runs the same 3-way incremental conflict-checked sync over any
/// [`FileTransfer`] adapter when the provider does not expose [`crate::GuestCas`].
#[allow(clippy::too_many_arguments)]
pub async fn sync_tree_via_file_transfer(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    local_root: &Path,
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    allow_delete: bool,
    stage_prefix: &str,
) -> Result<FileTransferReply<CasSyncReport>, ProviderError> {
    let caps = transfer.capabilities();
    let chunk_size = (caps.max_request_bytes as usize).clamp(4096, MAX_CAS_CHUNK_BYTES);
    let (source, src_entries) = LocalTreeSource::scan(local_root, machine, chunk_size)?;

    let mut stat_paths: std::collections::BTreeSet<String> =
        src_entries.iter().map(|e| e.path.clone()).collect();
    if allow_delete {
        for base_path in baseline.entries.keys() {
            stat_paths.insert(base_path.clone());
        }
    }

    let stat_targets: Vec<String> = stat_paths.into_iter().collect();
    let stat_replies =
        match stat_files_bounded(transfer, op, machine, guest_root, stat_targets).await? {
            FileTransferReply::NotRunning(state) => {
                return Ok(FileTransferReply::NotRunning(state));
            }
            FileTransferReply::Ok(rows) => rows,
        };

    let mut target_entries = Vec::new();
    for (rel_path, st) in stat_replies {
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
                        path: rel_path,
                        reason: "not_regular".to_owned(),
                        target_sha256: None,
                    }],
                    updated_baseline: baseline.clone(),
                }));
            }
            if let Some(sha) = st.sha256 {
                target_entries.push(GuestCasManifestEntry {
                    path: rel_path,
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
        allow_delete,
    )?;

    if !plan.deletes.is_empty() {
        return Err(ProviderRefusal::new(
            transfer_reason::SW_TRANSFER_UNSUPPORTED,
            format!(
                "FileTransfer fallback cannot execute {} verified deletion(s); use a GuestCas provider or omit allow_delete",
                plan.deletes.len()
            ),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into());
    }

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
            match choose_fallback_conflict_path(
                transfer,
                op,
                machine,
                guest_root,
                &file.path,
                &file.sha256,
            )
            .await?
            {
                FileTransferReply::NotRunning(state) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                FileTransferReply::Ok(None) => continue,
                FileTransferReply::Ok(Some(chosen)) => chosen,
            }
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

    // Preserve prior baseline entries for paths not deleted (when allow_delete == false).
    let mut updated_baseline = baseline.clone();
    let fresh = baseline_from_entries(&src_entries);
    for (k, v) in fresh.entries {
        updated_baseline.entries.insert(k, v);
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
        updated_baseline,
    }))
}

async fn choose_fallback_conflict_path(
    transfer: &dyn FileTransfer,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    path: &str,
    expected_sha256: &str,
) -> Result<FileTransferReply<Option<String>>, ProviderError> {
    let base = format!("{path}.sw-conflict-{}", &expected_sha256[..8]);
    for attempt in 0u32..100 {
        let candidate = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let remote = join_guest_path(guest_root, &candidate);
        match transfer
            .stat_file(
                op,
                TransferStatRequest {
                    machine: machine.to_owned(),
                    path: remote,
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(state) => {
                return Ok(FileTransferReply::NotRunning(state));
            }
            FileTransferReply::Ok(st) if !st.exists => {
                return Ok(FileTransferReply::Ok(Some(candidate)));
            }
            FileTransferReply::Ok(st)
                if st.kind == Some(TransferEntryKind::Regular)
                    && st.sha256.as_deref() == Some(expected_sha256) =>
            {
                return Ok(FileTransferReply::Ok(None));
            }
            FileTransferReply::Ok(_) => {}
        }
    }
    Err(ProviderRefusal::new(
        transfer_reason::SW_TRANSFER_PATH_UNSAFE,
        format!("{path}: no free conflict copy filename available"),
    )
    .action(Action::EXEC)
    .resource(machine)
    .into())
}

fn join_guest_path(root: &str, rel: &str) -> String {
    let trimmed = root.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        rel.to_owned()
    } else {
        format!("{trimmed}/{rel}")
    }
}

pub(crate) fn partition_apply_waves(
    writes: &[crate::guest_cas::GuestCasApplyFile],
    wave_bytes: u64,
    max_chunk_refs: usize,
) -> Vec<Vec<crate::guest_cas::GuestCasApplyFile>> {
    let mut waves = Vec::new();
    let mut cur = Vec::new();
    let mut cur_bytes = 0u64;
    let mut cur_refs = 0usize;
    for file in writes {
        let add_bytes = file.size;
        let file_refs = file.chunks.len().max(1);
        if !cur.is_empty()
            && (cur_bytes.saturating_add(add_bytes) > wave_bytes
                || cur_refs.saturating_add(file_refs) > max_chunk_refs)
        {
            waves.push(std::mem::take(&mut cur));
            cur_bytes = 0;
            cur_refs = 0;
        }
        cur_bytes = cur_bytes.saturating_add(add_bytes);
        cur_refs = cur_refs.saturating_add(file_refs);
        cur.push(file.clone());
    }
    if !cur.is_empty() {
        waves.push(cur);
    }
    waves
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn apply_cas_waves(
    cas: &dyn crate::guest_cas::GuestCas,
    op: &OperationContext,
    machine: &str,
    guest_root: &str,
    source: &LocalTreeSource,
    src_entries: &[GuestCasManifestEntry],
    baseline: &CasSyncBaseline,
    conflict_policy: CasConflictPolicy,
    plan_unchanged: u32,
    writes: Vec<crate::guest_cas::GuestCasApplyFile>,
    deletes: Vec<crate::guest_cas::GuestCasDeleteEntry>,
    wave_bytes: u64,
    max_chunk_refs: usize,
) -> Result<FileTransferReply<CasSyncReport>, ProviderError> {
    // H1 & M3: Preflight EVERY planned file BEFORE mutating anything or applying wave 1 so an
    // oversized file or oversized chunk-reference list never causes partial publication.
    for file in &writes {
        if file.size > wave_bytes {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!(
                    "{}: single file size {} exceeds guest CAS wave budget {wave_bytes}",
                    file.path, file.size
                ),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        if file.chunks.len() > max_chunk_refs {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!(
                    "{}: {} chunk references exceed per-call metadata bound {max_chunk_refs}; raise chunk_size",
                    file.path,
                    file.chunks.len()
                ),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
    }

    let waves = partition_apply_waves(&writes, wave_bytes, max_chunk_refs);
    let mut total_written = 0u32;
    let mut total_unchanged = plan_unchanged;
    let mut total_deleted = 0u32;
    let mut chunks_sent = 0u32;
    let mut chunks_reused = 0u32;
    let mut payload_bytes_sent = 0u64;
    let mut conflicts = Vec::new();
    let mut applied_all = true;

    for wave_files in waves {
        let mut needed = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for file in &wave_files {
            for c in &file.chunks {
                if seen.insert(c.clone()) {
                    needed.push(c.clone());
                }
            }
        }
        let mut missing_all = Vec::new();
        for page in needed.chunks(max_chunk_refs) {
            match cas
                .missing_chunks(
                    op,
                    crate::guest_cas::GuestCasMissingRequest {
                        machine: machine.to_owned(),
                        root: guest_root.to_owned(),
                        digests: page.to_vec(),
                    },
                )
                .await?
            {
                FileTransferReply::NotRunning(s) => return Ok(FileTransferReply::NotRunning(s)),
                FileTransferReply::Ok(m) => missing_all.extend(m.missing),
            }
        }
        chunks_reused =
            chunks_reused.saturating_add(needed.len().saturating_sub(missing_all.len()) as u32);
        let uploaded =
            match run_bounded_replies(missing_all, CAS_PUT_CONCURRENCY, |digest| async move {
                let data = source.read_chunk(&digest, machine)?;
                let len = data.len() as u64;
                match cas
                    .put_chunk(
                        op,
                        crate::guest_cas::GuestCasPutRequest {
                            machine: machine.to_owned(),
                            root: guest_root.to_owned(),
                            digest,
                            data,
                        },
                    )
                    .await?
                {
                    FileTransferReply::NotRunning(s) => Ok(FileTransferReply::NotRunning(s)),
                    FileTransferReply::Ok(_) => Ok(FileTransferReply::Ok(len)),
                }
            })
            .await?
            {
                FileTransferReply::NotRunning(s) => return Ok(FileTransferReply::NotRunning(s)),
                FileTransferReply::Ok(lengths) => lengths,
            };
        chunks_sent = chunks_sent.saturating_add(uploaded.len() as u32);
        for len in uploaded {
            payload_bytes_sent = payload_bytes_sent.saturating_add(len);
        }
        let applied = match cas
            .apply_tree(
                op,
                crate::guest_cas::GuestCasApplyRequest {
                    machine: machine.to_owned(),
                    root: guest_root.to_owned(),
                    files: wave_files,
                    deletes: Vec::new(),
                    conflict_policy,
                },
            )
            .await?
        {
            FileTransferReply::NotRunning(s) => return Ok(FileTransferReply::NotRunning(s)),
            FileTransferReply::Ok(a) => a,
        };
        total_written = total_written.saturating_add(applied.written);
        total_unchanged = total_unchanged.saturating_add(applied.unchanged);
        total_deleted = total_deleted.saturating_add(applied.deleted);
        conflicts.extend(applied.conflicts);
        if !applied.applied {
            applied_all = false;
            break;
        }
    }

    // M3: Paginate deletes independently of write waves so mixed plans never exceed metadata caps.
    if !deletes.is_empty() && applied_all {
        for page in deletes.chunks(max_chunk_refs) {
            let applied = match cas
                .apply_tree(
                    op,
                    crate::guest_cas::GuestCasApplyRequest {
                        machine: machine.to_owned(),
                        root: guest_root.to_owned(),
                        files: Vec::new(),
                        deletes: page.to_vec(),
                        conflict_policy,
                    },
                )
                .await?
            {
                FileTransferReply::NotRunning(s) => return Ok(FileTransferReply::NotRunning(s)),
                FileTransferReply::Ok(a) => a,
            };
            total_deleted = total_deleted.saturating_add(applied.deleted);
            conflicts.extend(applied.conflicts);
            if !applied.applied {
                applied_all = false;
                break;
            }
        }
    }

    let updated_baseline = if applied_all {
        baseline_from_entries(src_entries)
    } else {
        baseline.clone()
    };

    Ok(FileTransferReply::Ok(CasSyncReport {
        applied: applied_all,
        written: total_written,
        unchanged: total_unchanged,
        deleted: total_deleted,
        chunks_sent,
        chunks_reused,
        payload_bytes_sent,
        conflicts,
        updated_baseline,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

    use crate::file_transfer::{
        CommitStagedReply, DownloadRangeReply, DownloadRangeRequest, StageWriteReply,
        TransferFuture, TransferStatReply, sha256_hex,
    };
    use crate::transfer::TransferCapabilities;

    #[derive(Debug, Default)]
    struct MemFt {
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        staged: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    impl FileTransfer for MemFt {
        fn capabilities(&self) -> TransferCapabilities {
            TransferCapabilities::bounded_exec_baseline(4)
        }
        fn stat_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: TransferStatRequest,
        ) -> TransferFuture<'a, TransferStatReply> {
            let files = self.files.clone();
            Box::pin(async move {
                let guard = files.lock().unwrap();
                if let Some(data) = guard.get(&req.path) {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: true,
                        kind: Some(TransferEntryKind::Regular),
                        size: data.len() as u64,
                        mode: Some(0o644),
                        sha256: Some(sha256_hex(data)),
                    }))
                } else {
                    Ok(FileTransferReply::Ok(TransferStatReply {
                        exists: false,
                        kind: None,
                        size: 0,
                        mode: None,
                        sha256: None,
                    }))
                }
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
            let staged = self.staged.clone();
            Box::pin(async move {
                let mut g = staged.lock().unwrap();
                let entry = g.entry(req.stage_id).or_default();
                entry.extend_from_slice(&req.data);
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
            let files = self.files.clone();
            let staged = self.staged.clone();
            Box::pin(async move {
                let data = staged
                    .lock()
                    .unwrap()
                    .remove(&req.stage_id)
                    .unwrap_or_default();
                let sha = sha256_hex(&data);
                let size = data.len() as u64;
                files.lock().unwrap().insert(req.path, data);
                Ok(FileTransferReply::Ok(CommitStagedReply {
                    size,
                    sha256: sha,
                    mode: req.mode,
                }))
            })
        }
        fn abort_staged_file<'a>(
            &'a self,
            _op: &'a OperationContext,
            req: AbortStagedRequest,
        ) -> TransferFuture<'a, ()> {
            let staged = self.staged.clone();
            Box::pin(async move {
                staged.lock().unwrap().remove(&req.stage_id);
                Ok(FileTransferReply::Ok(()))
            })
        }
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("mock future should complete immediately"),
        }
    }

    fn dummy_op() -> OperationContext {
        let now: jiff::Timestamp = "2026-12-15T12:00:00Z".parse().unwrap();
        OperationContext::unleased(
            OperationId::from_parts(now, 1),
            DaemonIdentity::alone(DaemonId::from_parts(now, 1)),
            CapabilityName::new("workspace.sync.v1").unwrap(),
            None,
        )
    }

    #[test]
    fn fallback_refuses_requested_delete_and_preserves_edited_keep_both_copy() {
        let dir = std::env::temp_dir().join(format!("sw-cas-fb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("doc.txt"), b"incoming").unwrap();

        let ft = MemFt::default();
        ft.files
            .lock()
            .unwrap()
            .insert("work/gone.txt".into(), b"tracked".to_vec());
        let baseline = CasSyncBaseline {
            entries: BTreeMap::from([
                ("gone.txt".into(), sha256_hex(b"tracked")),
                ("doc.txt".into(), sha256_hex(b"orig")),
            ]),
        };
        let op = dummy_op();

        // H6: allow_delete = true with a removed tracked file must be refused explicitly
        let err = block_on(sync_tree_via_file_transfer(
            &ft,
            &op,
            "vm-1",
            "work",
            &dir,
            &baseline,
            CasConflictPolicy::Fail,
            true,
            "p",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("deletion"));
        assert!(ft.files.lock().unwrap().contains_key("work/gone.txt"));

        // H9: keep_both preserves an edited conflict copy and picks -1 suffix
        ft.files
            .lock()
            .unwrap()
            .insert("work/doc.txt".into(), b"target-edit".to_vec());
        let conflict_name = format!("work/doc.txt.sw-conflict-{}", &sha256_hex(b"incoming")[..8]);
        ft.files
            .lock()
            .unwrap()
            .insert(conflict_name.clone(), b"user-edited-conflict".to_vec());
        let FileTransferReply::Ok(res) = block_on(sync_tree_via_file_transfer(
            &ft,
            &op,
            "vm-1",
            "work",
            &dir,
            &baseline,
            CasConflictPolicy::KeepBoth,
            false,
            "p",
        ))
        .unwrap() else {
            panic!("expected Ok");
        };
        assert!(res.applied);
        assert_eq!(
            ft.files.lock().unwrap().get(&conflict_name).unwrap(),
            b"user-edited-conflict"
        );
        assert_eq!(
            ft.files
                .lock()
                .unwrap()
                .get(&format!("{conflict_name}-1"))
                .unwrap(),
            b"incoming"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
