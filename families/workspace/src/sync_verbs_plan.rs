//! Fallback `FileTransfer`-based dry-run planning for `workspace.sync.plan.v1`.

use std::collections::BTreeMap;

use sw_compute::{
    CasConflictPolicy, CasSyncBaseline, FileTransferReply, GuestCasManifestEntry, OperationContext,
    TransferEntryKind, plan_cas_sync, stat_files_bounded,
};

use super::{SyncConflictView, WorkspaceSyncPlanOutput, provider_err};
use crate::failure::WorkspaceFailure;

#[allow(clippy::too_many_arguments)]
pub(super) async fn plan_fallback_sync(
    ft: &dyn sw_compute::FileTransfer,
    op: &OperationContext,
    machine_label: &str,
    machine_name: &str,
    guest_root: String,
    src_entries: &[GuestCasManifestEntry],
    baseline: BTreeMap<String, String>,
    policy: CasConflictPolicy,
    allow_delete: bool,
) -> Result<WorkspaceSyncPlanOutput, WorkspaceFailure> {
    let mut stat_paths: std::collections::BTreeSet<String> =
        src_entries.iter().map(|e| e.path.clone()).collect();
    if allow_delete {
        for base_path in baseline.keys() {
            stat_paths.insert(base_path.clone());
        }
    }
    let stats = match stat_files_bounded(
        ft,
        op,
        machine_name,
        &guest_root,
        stat_paths.into_iter().collect(),
    )
    .await
    .map_err(provider_err)?
    {
        FileTransferReply::NotRunning(state) => {
            return Err(WorkspaceFailure::AtRest {
                machine: machine_label.to_owned(),
                state: state.word().to_owned(),
            });
        }
        FileTransferReply::Ok(rows) => rows,
    };
    let mut target_entries = Vec::new();
    for (rel_path, st) in stats {
        if st.exists {
            if st.kind != Some(TransferEntryKind::Regular) {
                return Ok(WorkspaceSyncPlanOutput {
                    machine: machine_label.to_owned(),
                    guest_root,
                    planned_writes: 0,
                    unchanged: 0,
                    planned_deletes: 0,
                    needed_chunks: 0,
                    total_source_bytes: src_entries.iter().map(|e| e.size).sum(),
                    planned_write_bytes: 0,
                    conflicts: vec![SyncConflictView {
                        path: rel_path,
                        reason: "not_regular".to_owned(),
                        target_sha256: None,
                    }],
                });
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
    let baseline = CasSyncBaseline { entries: baseline };
    let plan = plan_cas_sync(
        machine_name,
        src_entries,
        &target_entries,
        &baseline,
        policy,
        allow_delete,
    )
    .map_err(provider_err)?;
    Ok(WorkspaceSyncPlanOutput {
        machine: machine_label.to_owned(),
        guest_root,
        planned_writes: plan.writes.len(),
        unchanged: plan.unchanged,
        planned_deletes: plan.deletes.len(),
        needed_chunks: plan.needed_chunks.len(),
        total_source_bytes: plan.total_source_bytes,
        planned_write_bytes: plan.planned_write_bytes,
        conflicts: plan
            .conflicts
            .into_iter()
            .map(|c| SyncConflictView {
                path: c.path,
                reason: c.reason,
                target_sha256: c.target_sha256,
            })
            .collect(),
    })
}
