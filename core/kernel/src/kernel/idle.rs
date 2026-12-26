//! Conservative idle pre-flight check for `Kernel::step`.

use super::{Core, kernel_owned, last_begun};
use crate::schedule::ReadAt;
use jiff::Timestamp;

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
    for (&op, record) in &core.records {
        if record.settled()
            || core.running.contains_key(&op)
            || core.pending.iter().any(|(_, e)| e.operation == op)
        {
            continue;
        }
        if kernel_owned(core, record) {
            if crate::owner::is_owner(record) {
                if crate::owner::released_now(record) {
                    return false;
                }
                continue;
            }
            if crate::restore::is_transfer(record)
                || matches!(ReadAt::of(record), Some(ReadAt::Due | ReadAt::Concluded))
            {
                return false;
            }
            continue;
        }
        if record.capability.as_str() == crate::delegation::GRANT
            || record.delegation.is_some()
            || record.cancel_requested
        {
            return false;
        }
        let Some(waiting) = &record.waiting else {
            return false;
        };
        if waiting.ask.is_some() {
            // `step()` skips `step_composite` for asks and interactions, calls `ask::expire`
            // (a no-op unless `deadline <= now`), and continues immediately.
            if core.wake.ask_deadline(op).is_some_and(|d| d <= now) {
                return false;
            }
            continue;
        }
        if waiting.interaction.is_some() {
            // Interaction deadlines are indexed as `WaitSubject::Time(deadline)` in `WakeIndex`;
            // while `waiting.interaction` is set and no wake is due, `step()` does nothing.
            continue;
        }
        if core.decl_for(record).is_some_and(|d| d.composite.is_some())
            && record.result.is_none()
            && last_begun(core, op).is_none()
        {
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
        if let Some(journal) = core.journals.get_mut(&operation) {
            let removed: std::collections::BTreeSet<crate::cursor::Seq> =
                seqs.into_iter().collect();
            journal.retain(|e| !removed.contains(&e.seq));
            crate::compact::shrink_journal(journal);
        }
    }
}
