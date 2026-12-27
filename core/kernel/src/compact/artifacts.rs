//! Bounded retention pruning for settled `Retention::Full` artifacts and explicit offline
//! store reclamation (`Kernel::reclaim_store`).
//!
//! Safety invariants:
//! - Never `SELECT body` when scanning `artifacts` for retention pruning.
//! - Never delete artifacts carrying `derived_from` lineage (F33).
//! - Never delete artifacts belonging to open, unsettled, unreadable, interrupted,
//!   unanswered, pending-conclusion, lease-holding/borrowing, or `Retention::LatestOnly`
//!   operations, nor settled children/owned operations of live/unreadable ancestors.
//! - Never delete artifacts of proxied/carried operations (`delegation.proxy.is_some()`),
//!   undoable (reversible, not yet compensated) or unknown-capability operations, or
//!   explicit evidence-bearing operations (`decl.evidence == true`).
//! - Never delete artifacts referenced by `core.workspaces` committed steps.
//! - Never delete artifacts produced by operations feeding any registered `ViewDecl`
//!   (primary capability, `updates`, `dynamic.principal_capabilities`) or any
//!   `NotificationRule` capability source (`RuleSource::Capability`), nor artifacts of
//!   results whose inline output or referenced artifacts (`res.artifacts`,
//!   `output_artifact`, `_output_artifact`) carry any dynamic View pointer
//!   (`dynamic.rows`, `dynamic.subjects`), failing closed on malformed spill markers,
//!   unconvertible pointers, or SQL errors.

#[path = "artifacts_guard.rs"]
mod guard;
#[path = "artifacts_pointers.rs"]
mod pointers;
#[cfg(test)]
pub(super) use pointers::rfc6901_to_sqlite_path;

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use sw_store::{Full, ReclaimReport, StoreError, Txn};

use crate::KernelError;
use crate::id::{EvidenceId, OperationId};
use crate::kernel::Core;
use guard::{
    ActiveLeases, AncestorInfo, offline_operation_is_prunable, online_operation_is_prunable,
    view_protections, workspace_snapshot_refs_from_store,
};

/// Retention policy applied to eligible settled `Retention::Full` artifacts during compaction
/// and explicit [`crate::Kernel::reclaim_store`] passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactRetention {
    /// Delete eligible settled artifacts older than this age (`None` disables age pruning).
    pub max_age: Option<SignedDuration>,
    /// Cap total bytes of remaining eligible settled artifacts (`None` disables byte cap).
    pub max_bytes: Option<u64>,
    /// Max artifacts deleted in one compaction transaction (`0` = unlimited).
    pub batch_limit: usize,
}

impl Default for ArtifactRetention {
    fn default() -> Self {
        Self {
            max_age: Some(SignedDuration::from_hours(7 * 24)),
            max_bytes: Some(256 * 1024 * 1024),
            batch_limit: 2_048,
        }
    }
}

impl ArtifactRetention {
    /// Returns a copy with `batch_limit = 0` (no per-run cap).
    pub fn unlimited_batch(self) -> Self {
        Self {
            batch_limit: 0,
            ..self
        }
    }
}

/// Count and total payload bytes removed by [`prune_settled_artifacts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PrunedArtifacts {
    pub(crate) count: usize,
    pub(crate) bytes: u64,
}

/// Outcome of [`crate::Kernel::reclaim_store`] and [`reclaim_store_offline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StoreReclaim {
    pub artifacts_deleted: usize,
    pub artifact_bytes_deleted: u64,
    pub outbox_pruned: usize,
    #[serde(serialize_with = "serialize_reclaim_report")]
    pub reclaim: ReclaimReport,
}

fn serialize_reclaim_report<S>(report: &ReclaimReport, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    #[derive(Serialize)]
    struct ReclaimReportWire {
        auto_vacuum_before: i64,
        auto_vacuum_after: i64,
        bytes_before: u64,
        bytes_after: u64,
        freed_pages: u64,
    }
    ReclaimReportWire {
        auto_vacuum_before: report.auto_vacuum_before,
        auto_vacuum_after: report.auto_vacuum_after,
        bytes_before: report.bytes_before,
        bytes_after: report.bytes_after,
        freed_pages: report.freed_pages,
    }
    .serialize(serializer)
}

struct Candidate {
    art_ref: String,
    bytes: u64,
    retained_at: Timestamp,
}

/// Prunes eligible settled `Retention::Full` artifacts inside `tx` without ever loading
/// `artifacts.body`. Returns the deleted artifact count and sum of their `bytes`.
pub(crate) fn prune_settled_artifacts(
    core: &Core,
    tx: &Txn<'_, Full>,
    now: Timestamp,
    policy: ArtifactRetention,
) -> Result<PrunedArtifacts, StoreError> {
    if policy.max_age.is_none() && policy.max_bytes.is_none() {
        return Ok(PrunedArtifacts::default());
    }

    let protected_workspace_refs: BTreeSet<EvidenceId> = core.workspaces.snapshot_refs();
    let protections = view_protections(
        core.views.values().map(|folded| &folded.decl),
        core.router.as_ref().into_iter().flat_map(|r| r.rules()),
    );
    let leases = ActiveLeases::from_core(core);
    let mut ancestor_cache: BTreeMap<OperationId, Option<AncestorInfo>> = BTreeMap::new();

    prune_artifacts_with(tx, now, policy, &protected_workspace_refs, |tx, op_id| {
        online_operation_is_prunable(core, tx, op_id, &protections, &leases, &mut ancestor_cache)
    })
}

fn prune_artifacts_with(
    tx: &Txn<'_, Full>,
    now: Timestamp,
    policy: ArtifactRetention,
    protected_workspace_refs: &BTreeSet<EvidenceId>,
    mut is_op_prunable: impl FnMut(&Txn<'_, Full>, OperationId) -> Result<bool, StoreError>,
) -> Result<PrunedArtifacts, StoreError> {
    if policy.max_age.is_none() && policy.max_bytes.is_none() {
        return Ok(PrunedArtifacts::default());
    }

    // Metadata-only scan: never SELECT body.
    let rows: Vec<(String, String, i64, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT ref, operation, bytes, retained_at
                 FROM artifacts
                 WHERE derived_from IS NULL
                 ORDER BY retained_at ASC, ref ASC",
            )
            .map_err(StoreError::from)?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })
            .map_err(StoreError::from)?;
        mapped
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(StoreError::from)?
    };

    let mut eligibility_cache: BTreeMap<OperationId, bool> = BTreeMap::new();
    let mut eligible: Vec<Candidate> = Vec::new();

    for (art_ref, op_str, bytes_i64, retained_at_str) in rows {
        if art_ref
            .parse::<EvidenceId>()
            .is_ok_and(|ev| protected_workspace_refs.contains(&ev))
        {
            continue;
        }
        let Ok(op_id) = op_str.parse::<OperationId>() else {
            continue;
        };
        let Ok(bytes) = u64::try_from(bytes_i64) else {
            continue;
        };
        let Ok(retained_at) = retained_at_str.parse::<Timestamp>() else {
            continue;
        };
        let is_eligible = match eligibility_cache.get(&op_id) {
            Some(&cached) => cached,
            None => {
                let checked = is_op_prunable(tx, op_id)?;
                eligibility_cache.insert(op_id, checked);
                checked
            }
        };
        if is_eligible {
            eligible.push(Candidate {
                art_ref,
                bytes,
                retained_at,
            });
        }
    }

    // Re-sort on parsed Timestamp so offsets or fractional digits never distort oldest-first order.
    eligible.sort_by(|a, b| {
        a.retained_at
            .cmp(&b.retained_at)
            .then_with(|| a.art_ref.cmp(&b.art_ref))
    });

    let mut to_delete: Vec<(String, u64)> = Vec::new();
    let mut remaining: Vec<(String, u64)> = Vec::new();
    for cand in eligible {
        let expired = match policy.max_age {
            Some(max_age) if max_age >= SignedDuration::ZERO => {
                now.duration_since(cand.retained_at) >= max_age
            }
            Some(_) | None => false,
        };
        if expired {
            to_delete.push((cand.art_ref, cand.bytes));
        } else {
            remaining.push((cand.art_ref, cand.bytes));
        }
    }

    if let Some(max_bytes) = policy.max_bytes {
        let mut remaining_bytes: u64 = remaining
            .iter()
            .fold(0u64, |acc, (_, b)| acc.saturating_add(*b));
        for (art_ref, bytes) in remaining {
            if remaining_bytes <= max_bytes {
                break;
            }
            to_delete.push((art_ref, bytes));
            remaining_bytes = remaining_bytes.saturating_sub(bytes);
        }
    }

    if policy.batch_limit > 0 {
        to_delete.truncate(policy.batch_limit);
    }

    let mut pruned = PrunedArtifacts::default();
    if to_delete.is_empty() {
        return Ok(pruned);
    }

    let mut delete_stmt = tx
        .prepare("DELETE FROM artifacts WHERE ref = ?1 AND derived_from IS NULL")
        .map_err(StoreError::from)?;
    for (art_ref, bytes) in to_delete {
        let changed = delete_stmt.execute([&art_ref]).map_err(StoreError::from)?;
        if changed > 0 {
            pruned.count += changed;
            pruned.bytes = pruned.bytes.saturating_add(bytes);
        }
    }
    Ok(pruned)
}

/// Reclaims settled `Retention::Full` artifacts and excess outbox rows from an existing
/// store without opening a [`crate::Kernel`] or touching `epochs` / `entries`. Fails cleanly
/// if the store does not exist, is unreadable/newer, or is locked by a live daemon.
pub fn reclaim_store_offline(
    path: &std::path::Path,
    registry: &crate::Registry,
    views: &[crate::ViewDecl],
    notifications: &[crate::NotificationRule],
    now: Timestamp,
    policy: ArtifactRetention,
) -> Result<StoreReclaim, KernelError> {
    let mut store = sw_store::Store::open_existing(path, &crate::CATALOGUE)?;
    let bytes_before = store.disk_bytes();
    let protections = view_protections(views, notifications);
    let unlimited = policy.unlimited_batch();
    let outcome = store.full(|tx| {
        let pruned = if unlimited.max_age.is_none() && unlimited.max_bytes.is_none() {
            PrunedArtifacts::default()
        } else {
            let protected_workspace_refs = match workspace_snapshot_refs_from_store(tx)? {
                Ok(refs) => refs,
                Err(msg) => return Ok(Err(msg)),
            };
            let leases = ActiveLeases::from_store(tx)?;
            let mut ancestor_cache: BTreeMap<OperationId, Option<AncestorInfo>> = BTreeMap::new();
            prune_artifacts_with(
                tx,
                now,
                unlimited,
                &protected_workspace_refs,
                |tx, op_id| {
                    offline_operation_is_prunable(
                        tx,
                        op_id,
                        registry,
                        &protections,
                        &leases,
                        &mut ancestor_cache,
                    )
                },
            )?
        };
        let outbox_pruned = super::prune_outbox(tx, super::OUTBOX_RETAIN_ROWS)?;
        Ok(Ok((pruned, outbox_pruned)))
    })?;
    let (pruned, outbox_pruned) = outcome.map_err(KernelError::Corrupt)?;
    let mut reclaim = store.enable_incremental_vacuum()?;
    reclaim.bytes_before = bytes_before;
    Ok(StoreReclaim {
        artifacts_deleted: pruned.count,
        artifact_bytes_deleted: pruned.bytes,
        outbox_pruned,
        reclaim,
    })
}

impl crate::Kernel {
    /// Prunes eligible settled artifacts (ignoring `batch_limit`) and excess outbox rows in
    /// one durable transaction, then enables `auto_vacuum = INCREMENTAL` (migrating legacy
    /// `auto_vacuum = 0` stores via `VACUUM`) or drains all freelist pages and truncates the
    /// WAL.
    pub fn reclaim_store(
        &mut self,
        now: Timestamp,
        policy: ArtifactRetention,
    ) -> Result<StoreReclaim, KernelError> {
        let bytes_before = self.store.disk_bytes();
        let core = &self.core;
        let (pruned, outbox_pruned) = self.store.full(|tx| {
            let pruned = prune_settled_artifacts(core, tx, now, policy.unlimited_batch())?;
            let outbox_pruned = super::prune_outbox(tx, super::OUTBOX_RETAIN_ROWS)?;
            Ok((pruned, outbox_pruned))
        })?;
        let mut reclaim = self.store.enable_incremental_vacuum()?;
        reclaim.bytes_before = bytes_before;
        Ok(StoreReclaim {
            artifacts_deleted: pruned.count,
            artifact_bytes_deleted: pruned.bytes,
            outbox_pruned,
            reclaim,
        })
    }
}
