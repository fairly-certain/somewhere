//! Universal `FileTransfer`-based fallback for 3-way incremental tree sync when a provider
//! does not expose [`crate::GuestCas`].

use std::path::Path;

use crate::cas_sync::{CasSyncReport, LocalTreeSource, baseline_from_entries};
use crate::cas_sync_plan::{CasSyncBaseline, plan_cas_sync};
use crate::error::ProviderError;
use crate::file_transfer::{
    AbortStagedRequest, CommitStagedRequest, FileTransfer, FileTransferReply, StageWriteRequest,
    TransferEntryKind, TransferStatRequest,
};
use crate::guest_cas::{
    CasConflictPolicy, GuestCasConflict, GuestCasManifestEntry, MAX_CAS_CHUNK_BYTES,
};
use crate::traits::OperationContext;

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
