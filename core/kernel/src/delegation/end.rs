//! Ending a delegated run's live Operations when its grant expires or is revoked, and
//! ordering steps so an ended grant settles before its run's Operations can begin again.

use jiff::Timestamp;

use crate::entry::{Admitted, Body, NewEntry};
use crate::error::Code;
use crate::id::OperationId;
use crate::kernel::{Abort, Core};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::principal::IntentKey;
use crate::reason;
use crate::state::{EffectClass, TerminalKind};

use super::{GRANT, GrantAt, by_decision};

/// Every Operation ID in `core`, grants first so an expiring grant ends its run's
/// Operations before the same step can start them.
pub(crate) fn step_order(core: &Core) -> Vec<OperationId> {
    let mut ids: Vec<OperationId> = core
        .records
        .iter()
        .filter(|(_, r)| !r.settled())
        .map(|(id, _)| *id)
        .collect();
    ids.sort_by_key(|id| {
        core.records
            .get(id)
            .is_none_or(|r| r.capability.as_str() != GRANT)
    });
    ids
}

/// Whether `record` belongs to a delegation whose live grant has already expired or been
/// revoked at `now`, so the step waits for that grant to settle rather than begin new work.
pub(super) fn ending(core: &Core, record: &Operation, now: Timestamp) -> bool {
    let Some(delegation) = &record.delegation else {
        return false;
    };
    if record.cancel_requested
        || (record.result.is_some() && !crate::schedule::recurs(record))
        || core.must_reconcile(record)
    {
        return false;
    }
    by_decision(core, delegation.granted_by, now).is_ok_and(|g| {
        let ended = match g.at {
            GrantAt::Expired { .. } | GrantAt::Revoked { .. } => true,
            GrantAt::Granted | GrantAt::Active { .. } | GrantAt::Exhausted { .. } => false,
        };
        ended
            && core
                .records
                .get(&g.operation)
                .is_some_and(|op| !op.settled())
    })
}

/// Whether `id` has an effect currently running in a worker or begun earlier in this step.
pub(super) fn is_in_flight(core: &Core, id: OperationId) -> bool {
    core.running.contains_key(&id) || core.began_pending(id)
}

/// Ends one live non-recurring Operation of an ended run: an in-flight or reconciling
/// Operation is marked cancel-requested and interrupted when interruptible so it ends when
/// its effect answers; an interrupted non-replayable write ends unknown; everything else is
/// abandoned at once.
pub(super) fn end_live(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    key: &IntentKey,
    consequence: &str,
    now: Timestamp,
) -> Result<(), Abort> {
    if is_in_flight(core, record.id) || core.must_reconcile(record) {
        let cancelled = Conclusion::failed(
            TerminalKind::Cancelled,
            Code::Failed,
            reason::SW_CANCELLED,
            consequence.to_owned(),
        );
        for child in core.live_children(record) {
            core.abort(tx, child, &cancelled, None, now)?;
        }
        if !record.cancel_requested {
            let entry = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Cancel { key: key.clone() }),
            )?;
            core.append(tx, vec![entry])?;
        }
        core.interrupt(record);
        return Ok(());
    }
    if record.effect == EffectClass::NonReplayable
        && record.effect_open
        && core.interrupted.contains(&record.id)
    {
        if !record.cancel_requested {
            let entry = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Cancel { key: key.clone() }),
            )?;
            core.append(tx, vec![entry])?;
        }
        let cancelled = Conclusion::failed(
            TerminalKind::Cancelled,
            Code::Failed,
            reason::SW_CANCELLED,
            consequence.to_owned(),
        );
        return core.abort(tx, record.id, &cancelled, Some(key), now);
    }
    crate::undo::abandoned(core, tx, record, key.clone(), consequence.to_owned(), now)
}
