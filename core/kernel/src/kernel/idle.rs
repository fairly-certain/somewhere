//! Conservative idle pre-flight check and unified per-Operation action classifier for
//! `Kernel::step`.

use std::collections::BTreeSet;

use super::{Core, kernel_owned, last_begun};
use crate::id::OperationId;
use crate::operation::Operation;
use crate::schedule::ReadAt;
use jiff::Timestamp;

/// Unified classification shared by `step_definitely_idle` and `step` so the two cannot
/// disagree on whether a live Operation needs work on this step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Owner,
    Transfer,
    Own,
    DelegationOrCancel,
    AskExpire,
    CompositeCheck,
    Dispatch,
}

/// Classifies one live Operation for `step` and `step_definitely_idle`.
/// Returns `None` only when `step` is guaranteed to skip `record` without appending or
/// starting anything.
pub(super) fn actionable(
    core: &Core,
    op: OperationId,
    record: &Operation,
    now: Timestamp,
) -> Option<Action> {
    if record.settled() || core.running.contains_key(&op) {
        return None;
    }
    if kernel_owned(core, record) {
        if crate::owner::is_owner(record) {
            return crate::owner::released_now(record).then_some(Action::Owner);
        }
        if crate::restore::is_transfer(record) {
            return Some(Action::Transfer);
        }
        return matches!(ReadAt::of(record), Some(ReadAt::Due | ReadAt::Concluded))
            .then_some(Action::Own);
    }
    if record.capability.as_str() == crate::delegation::GRANT
        || record.delegation.is_some()
        || record.cancel_requested
    {
        return Some(Action::DelegationOrCancel);
    }
    let Some(waiting) = &record.waiting else {
        return core.decl_for(record).map(|_| Action::Dispatch);
    };
    if waiting.ask.is_some() {
        return core
            .wake
            .ask_deadline(op)
            .is_some_and(|d| d <= now)
            .then_some(Action::AskExpire);
    }
    if waiting.interaction.is_some() {
        return None;
    }
    let decl = core.decl_for(record)?;
    if record.result.is_none()
        && decl.run.is_none()
        && core.registry.get(&record.capability).is_some()
        && !crate::generations::Standing::of(&core.registry, record).runnable()
    {
        return None;
    }
    (decl.composite.is_some() && record.result.is_none() && last_begun(core, op).is_none())
        .then_some(Action::CompositeCheck)
}

/// Conservative pre-flight check: returns `true` only when `step(core, tx, now)` is
/// guaranteed to append nothing and start nothing, allowing `Kernel::step` to skip opening a
/// `BEGIN IMMEDIATE` write transaction.
pub(super) fn step_definitely_idle(core: &Core, now: Timestamp) -> bool {
    if !matches!(core.authority, crate::restore::Authority::Exclusive)
        || core.is_giving_way()
        || core.wake.due(now).next().is_some()
        || core.wake.has_pending()
        || core.leases.next_fence_wake().is_some_and(|w| w <= now)
        || !core.follow_ups.is_empty()
        || !core.compactions_due.is_empty()
    {
        return false;
    }
    // Build pending set once only when non-empty, avoiding an O(N*P) nested scan.
    let pending_ops: Option<BTreeSet<OperationId>> =
        (!core.pending.is_empty()).then(|| core.pending.iter().map(|(_, e)| e.operation).collect());
    for op in core.records.live_ops() {
        if pending_ops.as_ref().is_some_and(|p| p.contains(&op)) {
            continue;
        }
        let Some(record) = core.records.get(&op) else {
            continue;
        };
        if actionable(core, op, record, now).is_some() {
            return false;
        }
    }
    true
}

pub(super) fn rollback_core(
    core: &mut Core,
    store: &sw_store::Store,
) -> Result<(), sw_store::StoreError> {
    core.pending.clear();
    core.pending_pruned_keys.clear();
    core.pending_verified.clear();
    for (_, decision_id) in core.pending_decisions.drain(..) {
        core.decision_policy.remove(&decision_id);
    }
    core.pending_ephemeral_results.clear();
    for op_id in core.pending_ephemeral_arguments.drain(..) {
        core.ephemeral_arguments.remove(&op_id);
    }
    store.with_reader(|conn| {
        core.leases = crate::lease::LeaseTable::load(conn)?;
        core.buckets = crate::bucket::Buckets::load(conn)?;
        Ok(())
    })
}

pub(super) fn apply_compacted_deletes(
    core: &mut Core,
    deleted: Vec<(crate::id::OperationId, Vec<crate::cursor::Seq>)>,
) {
    // Memory drops what a compaction deleted before it takes the resnapshot, so
    // it folds the journal the store holds (F197).
    for (operation, seqs) in deleted {
        if let Some(journal) = core.records.journal_mut(&operation) {
            let removed: std::collections::BTreeSet<crate::cursor::Seq> =
                seqs.into_iter().collect();
            journal.retain(|e| !removed.contains(&e.seq));
            crate::compact::shrink_journal(journal);
        }
    }
}

/// Incremental tracker of Operation IDs already touched in `core.pending` during one step.
pub(super) struct PendingOps {
    ops: BTreeSet<OperationId>,
    seen: usize,
}

impl PendingOps {
    pub(super) fn new(core: &Core) -> Self {
        Self {
            ops: core.pending.iter().map(|(_, e)| e.operation).collect(),
            seen: core.pending.len(),
        }
    }

    pub(super) fn contains(&mut self, core: &Core, op: OperationId) -> bool {
        if core.pending.len() > self.seen {
            self.ops.extend(
                core.pending
                    .iter()
                    .skip(self.seen)
                    .map(|(_, e)| e.operation),
            );
            self.seen = core.pending.len();
        }
        self.ops.contains(&op)
    }
}

/// Per-commit memoised reader for retained artifact bodies (`HashMap<EvidenceId, Option<Value>>`).
pub(super) struct ArtifactMemo<'a> {
    store: &'a sw_store::Store,
    memo: std::cell::RefCell<
        std::collections::HashMap<crate::id::EvidenceId, Option<serde_json::Value>>,
    >,
}

impl<'a> ArtifactMemo<'a> {
    pub(super) fn new(store: &'a sw_store::Store) -> Self {
        Self {
            store,
            memo: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }

    pub(super) fn get(&self, reference: crate::id::EvidenceId) -> Option<serde_json::Value> {
        if let Some(cached) = self.memo.borrow().get(&reference) {
            return cached.clone();
        }
        let loaded = self
            .store
            .with_reader(|conn| Ok(crate::log::LogReader::artifact_conn(conn, reference)))
            .ok()
            .flatten();
        self.memo.borrow_mut().insert(reference, loaded.clone());
        loaded
    }
}
