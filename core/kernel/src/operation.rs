//! The Operation record as a fold of its entries (fixtures decision 29): nothing on the
//! record exists outside its journal, so the record is a pure function of it.

mod admit;
mod types;

use admit::admit;
pub(crate) use types::EffectStart;
pub use types::{Acquisition, Operation, Pending, Progress, SubjectState, Waiting};

use crate::attempt::RestartCount;
use crate::entry::{Admitted, Body, Entry, EntryKind, EntryRef, ResultRecorded, Unreadable};
use crate::reason;
use crate::state::{Live, OperationState, Terminal, TerminalKind};

pub(super) fn order(entry: &Entry, detail: impl Into<String>) -> Unreadable {
    Unreadable {
        seq: Some(entry.seq),
        operation: Some(entry.operation),
        reason: reason::SW_JOURNAL_ORDER,
        detail: detail.into(),
    }
}

/// The record of one Operation from its entries in log order. Entries out of the journal's
/// order make the Operation unreadable, never misread.
pub fn fold(entries: &[Entry]) -> Result<Operation, Unreadable> {
    fold_with_state(entries).map(|(op, _)| op)
}

/// [`fold`], returning the [`EffectStart`] state alongside the record so subsequent entries
/// fold incrementally without re-folding the full journal (F202).
pub(crate) fn fold_with_state(entries: &[Entry]) -> Result<(Operation, EffectStart), Unreadable> {
    fold_each(entries, |_, _| {})
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestartJumpMode {
    /// Strict authority fold: no restart gap without a preceding `Resnapshot` boundary.
    Strict,
    /// Replica live-folding before a newer `Resnapshot` arrives: allows monotonic forward
    /// jumps on `latest_only` journals after the last seen resnapshot.
    PostResnapshotOnly,
    /// Replica fallback pruning after a new `Resnapshot` was appended to an unpruned journal:
    /// allows monotonic forward jumps across stale pre-resnapshot begins on `latest_only`.
    AnyLatestOnly,
}

/// Folds a replicated open journal in log order while a `latest_only` Operation may still be
/// waiting for a later compaction `Resnapshot` frame: allows strictly monotonic forward
/// restart jumps (`restart >= op.restarts`) after the last seen resnapshot on `latest_only`
/// journals so `Result` entries fold at their true log sequence instead of being deferred past
/// newer entries. Decreasing restarts and `Retention::Full` jumps are still rejected.
pub(crate) fn fold_for_replica(entries: &[Entry]) -> Result<Operation, Unreadable> {
    fold_each_inner(entries, |_, _| {}, RestartJumpMode::PostResnapshotOnly).map(|(op, _)| op)
}

/// [`fold`], showing `before` the record as it stands before each entry after the first two:
/// what a check of a step reads, such as whether a begin follows a woken wait.
pub(crate) fn fold_each(
    entries: &[Entry],
    before: impl FnMut(&Operation, &Entry),
) -> Result<(Operation, EffectStart), Unreadable> {
    fold_each_inner(entries, before, RestartJumpMode::Strict)
}

/// [`fold_each`] allowing monotonic forward restart jumps across stale pre-resnapshot begins
/// on `latest_only` journals during replica fallback pruning before those begins are removed.
pub(crate) fn fold_each_for_replica(
    entries: &[Entry],
    before: impl FnMut(&Operation, &Entry),
) -> Result<(Operation, EffectStart), Unreadable> {
    fold_each_inner(entries, before, RestartJumpMode::AnyLatestOnly)
}

fn fold_each_inner(
    entries: &[Entry],
    mut before: impl FnMut(&Operation, &Entry),
    restart_jump_mode: RestartJumpMode,
) -> Result<(Operation, EffectStart), Unreadable> {
    let mut iter = entries.iter();
    let (Some(first), Some(second)) = (iter.next(), iter.next()) else {
        return Err(Unreadable {
            seq: entries.first().map(|e| e.seq),
            operation: entries.first().map(|e| e.operation),
            reason: reason::SW_JOURNAL_ORDER,
            detail: "an Operation starts with accepted and intent".into(),
        });
    };
    let (Body::Accepted(accepted), Body::Intent(intent)) = (&first.body, &second.body) else {
        return Err(order(first, "an Operation starts with accepted and intent"));
    };
    if second.operation != first.operation {
        return Err(order(second, "an entry of another Operation"));
    }
    let mut op = Operation {
        id: first.operation,
        principal: accepted.principal.clone(),
        delegation: accepted.delegation.clone(),
        key: accepted.key.clone(),
        parent: intent.parent,
        capability: accepted.capability.clone(),
        payload_digest: accepted.payload_digest,
        context: accepted.context.clone(),
        effect: intent.effect,
        arguments: intent.arguments.clone(),
        pinned: accepted.pinned.clone(),
        decisions: vec![accepted.decision],
        state: OperationState::Live(Live::Accepted),
        cancel_requested: false,
        waiting: None,
        restarts: RestartCount::ZERO,
        run_restarts: RestartCount::ZERO,
        restart_limit: intent.restart_limit.unwrap_or_default(),
        children: Vec::new(),
        leases: intent.leases.clone(),
        borrowed_leases: accepted.borrowed_leases.clone(),
        compensation: None,
        retention: intent.retention,
        expires: intent.expires,
        background: intent.background,
        progress: None,
        pending: Vec::new(),
        result: None,
        receipts: Vec::new(),
        published: Vec::new(),
        runs: 0,
        changes: 0,
        result_seq: None,
        previous: None,
        accepted_at: first.at,
        cursor: second.seq,
        last: EntryRef {
            seq: second.seq,
            kind: EntryKind::Intent,
        },
        last_seq: second.seq.max(first.seq),
        effect_open: false,
        awaiting: false,
        notes: 0,
        interaction: None,
        attempts: 0,
        schedule: intent
            .schedule
            .clone()
            .map(crate::schedule::ScheduleState::new),
        acquisition: Acquisition::Taken,
        owner: intent.owner,
        reopened: None,
        cause: accepted
            .cause_cursor
            .map(|cause_cursor| crate::CausalLineage {
                cause_cursor,
                hops: accepted.hops.unwrap_or(1),
            }),
        entry_count: 2,
    };
    // A resnapshot is the base the fold starts from in place of the entries it replaced.
    // Record it as a ceiling for the first surviving pre-resnapshot begin without seeding
    // `op.restarts` early, so strict monotonicity is enforced between surviving begins and
    // `run_restarts` stays exact.
    let resnapshot_base = entries.iter().rev().find_map(|e| {
        if let Body::Resnapshot(base) = &e.body {
            Some((e.seq, base.restarts))
        } else {
            None
        }
    });
    let mut begun = EffectStart::Not;
    let mut seen_restart_anchor = false;
    let pre_resnapshot = resnapshot_base;
    for entry in iter {
        before(&op, entry);
        fold_step_with_base(
            &mut op,
            entry,
            &mut begun,
            &mut seen_restart_anchor,
            pre_resnapshot,
            restart_jump_mode,
        )?;
    }
    Ok((op, begun))
}

/// Folds one entry onto an already-folded record incrementally.
pub(crate) fn fold_step(
    op: &mut Operation,
    entry: &Entry,
    begun: &mut EffectStart,
) -> Result<(), Unreadable> {
    let mut seen_restart_anchor = *begun != EffectStart::Not;
    fold_step_with_base(
        op,
        entry,
        begun,
        &mut seen_restart_anchor,
        None,
        RestartJumpMode::Strict,
    )
}

fn fold_step_with_base(
    op: &mut Operation,
    entry: &Entry,
    begun: &mut EffectStart,
    seen_restart_anchor: &mut bool,
    pre_resnapshot: Option<(crate::cursor::Seq, RestartCount)>,
    restart_jump_mode: RestartJumpMode,
) -> Result<(), Unreadable> {
    apply(
        op,
        entry,
        begun,
        seen_restart_anchor,
        pre_resnapshot,
        restart_jump_mode,
    )?;
    op.entry_count = op.entry_count.saturating_add(1);
    op.last = EntryRef {
        seq: entry.seq,
        kind: entry.kind(),
    };
    op.last_seq = op.last_seq.max(entry.seq);
    Ok(())
}

/// Folds one entry after the first two.
fn apply(
    op: &mut Operation,
    entry: &Entry,
    begun: &mut EffectStart,
    seen_restart_anchor: &mut bool,
    pre_resnapshot: Option<(crate::cursor::Seq, RestartCount)>,
    restart_jump_mode: RestartJumpMode,
) -> Result<(), Unreadable> {
    if entry.operation != op.id {
        return Err(order(entry, "an entry of another Operation"));
    }
    if entry.seq <= op.last.seq {
        return Err(order(entry, "entries out of sequence"));
    }
    let settled = op.settled();
    match &entry.body {
        Body::Accepted(_) | Body::Intent(_) => {
            return Err(order(entry, "a second accepted or intent entry"));
        }
        Body::Admitted(Admitted::Reopen { resolution, owner }) => {
            // `outcome_unknown --reopen--> accepted`: the one way back from a settled
            // state, a person's resolution on the owner (crate::owner).
            if !settled || !op.outcome_unknown() || op.owner != Some(*owner) {
                return Err(order(
                    entry,
                    "a reopen of an Operation its owner does not hold unknown",
                ));
            }
            op.state = OperationState::Live(Live::Accepted);
            op.result = None;
            op.result_seq = None;
            op.waiting = None;
            op.effect_open = false;
            op.awaiting = false;
            op.acquisition = Acquisition::Lapsed;
            op.reopened = Some(*resolution);
        }
        Body::Admitted(admitted) => {
            // A person's release of the Lease an unknown with no owner kept (F192) is
            // recorded on the settled Operation itself.
            let after_settle = matches!(
                admitted,
                Admitted::Undo { .. }
                    | Admitted::Event { .. }
                    | Admitted::Child { .. }
                    | Admitted::Resolve { .. }
            );
            if settled && !after_settle {
                return Err(order(entry, "an admitted entry after settlement"));
            }
            if matches!(admitted, Admitted::Resume { .. }) && *begun == EffectStart::Not {
                *begun = EffectStart::Resumed;
            }
            admit(op, entry, admitted, seen_restart_anchor)?;
        }
        Body::EffectBegun(begun_entry) => {
            if settled || op.result.is_some() && op.retention.is_full() {
                return Err(order(entry, "an effect begun after the result"));
            }
            // A resume after process loss counts one up; a recurring read's next run keeps
            // the count, since a read is not a restart.
            let restart = begun_entry.restart.get();
            // A composite's first effect begins at the count its resumes reached. Before a
            // resnapshot that stands in for later compacted runs (such as unchanged polls
            // that restarted after the kept result), the first surviving begin may sit at
            // or below the resnapshot's restart count; every subsequent surviving begin is
            // checked strictly against the preceding restart count.
            let is_first_pre_snap = !*seen_restart_anchor
                && pre_resnapshot.is_some_and(|(snap_seq, _)| entry.seq < snap_seq);
            let allows_jump = op.retention == crate::state::Retention::LatestOnly
                && match restart_jump_mode {
                    RestartJumpMode::Strict => false,
                    RestartJumpMode::PostResnapshotOnly => {
                        pre_resnapshot.is_none_or(|(snap_seq, _)| entry.seq > snap_seq)
                    }
                    RestartJumpMode::AnyLatestOnly => true,
                };
            let expected = if is_first_pre_snap && let Some((_, snap_restarts)) = pre_resnapshot {
                0..=snap_restarts.get()
            } else if allows_jump {
                op.restarts.get()..=u32::MAX
            } else if *begun == EffectStart::Begun {
                op.restarts.get()..=op.restarts.get() + 1
            } else {
                op.restarts.get()..=op.restarts.get()
            };
            if !expected.contains(&restart) {
                return Err(order(entry, "an effect begun with the wrong restart count"));
            }
            *begun = EffectStart::Begun;
            if is_first_pre_snap {
                op.restarts = begun_entry.restart;
            } else {
                if begun_entry.restart > op.restarts {
                    op.run_restarts = RestartCount::new(op.run_restarts.get() + 1);
                }
                op.restarts = begun_entry.restart;
            }
            *seen_restart_anchor = true;
            op.reopened = None;
            op.effect_open = true;
            op.awaiting = false;
            op.waiting = None;
            op.state = OperationState::Live(Live::Running);
            // A read that waited in line for a token has had it, and it begins after every
            // trigger so far.
            if let Some(schedule) = &mut op.schedule {
                schedule.queued_since = None;
                schedule.cycle.begin_read(op.result.is_some());
            }
        }
        Body::Receipt(receipt) => {
            // A lookup's answer about a resumed write asks about an effect the original may
            // have begun; any other receipt answers an effect this journal began.
            let answers = match *begun {
                EffectStart::Begun => true,
                EffectStart::Resumed => receipt.disposition.is_some(),
                EffectStart::Not => false,
            };
            if settled || !answers {
                return Err(order(entry, "a receipt before any effect began"));
            }
            op.effect_open = false;
            op.reopened = None;
            // A lookup's answer settles what became of the run a handler's wait closed: what
            // follows is the answer's to decide, never a wake that runs the effect (F199).
            if receipt.disposition.is_some() {
                op.awaiting = false;
            }
            op.receipts.push(receipt.clone());
        }
        Body::Result(result) => {
            if settled || op.result.is_some() && op.retention.is_full() {
                return Err(order(entry, "a second result"));
            }
            op.effect_open = false;
            op.awaiting = false;
            op.run_restarts = RestartCount::ZERO;
            op.runs += 1;
            if let (Some(current), Some(at)) = (&op.result, op.result_seq)
                && !same_read(current, result)
            {
                op.changes += 1;
                op.previous = Some(at);
            }
            op.result = Some(result.clone());
            op.result_seq = Some(entry.seq);
            if let Some(schedule) = &mut op.schedule {
                schedule.cycle = crate::schedule::ReadCycle::Unscheduled;
                if result.state == TerminalKind::Succeeded {
                    schedule.consecutive_failures = 0;
                    schedule.last_failure_reason = None;
                    schedule.last_failure_at = None;
                } else if matches!(
                    result.state,
                    TerminalKind::Failed | TerminalKind::Faulted | TerminalKind::OutcomeUnknown
                ) {
                    schedule.consecutive_failures = schedule.consecutive_failures.saturating_add(1);
                    schedule.last_failure_reason = result.error.as_ref().map(|e| e.reason.clone());
                    schedule.last_failure_at = Some(entry.at);
                }
            }
            // A recurring read keeps the Operation live; any other result ends it.
            if op.retention.is_full()
                || !crate::schedule::read_outcome(result.state, result.error.as_ref())
            {
                op.waiting = None;
                op.state = OperationState::Live(Live::Completing);
            }
        }
        Body::Published(published) => {
            if settled || op.result.is_none() {
                return Err(order(entry, "published before a result"));
            }
            op.published.clone_from(&published.views);
        }
        Body::Settled(_) => {
            let Some(result) = &op.result else {
                return Err(order(entry, "settled without a result"));
            };
            if settled {
                return Err(order(entry, "settled twice"));
            }
            op.state = OperationState::Settled(terminal(result));
            op.waiting = None;
            op.leases.clear();
            op.borrowed_leases.clear();
        }
        Body::Note(_) => op.notes += 1,
        Body::Resnapshot(base) => {
            op.restarts = op.restarts.max(base.restarts);
            *begun = EffectStart::Begun;
            *seen_restart_anchor = true;
            if let Some(retained) = &base.retained {
                op.runs = retained.runs;
                op.changes = retained.changes;
                op.previous = retained.previous;
            }
        }
    }
    Ok(())
}

/// Whether two results are the same read: the same state, summary, output and error.
pub(crate) fn same_read(a: &ResultRecorded, b: &ResultRecorded) -> bool {
    a.state == b.state && a.summary == b.summary && a.output == b.output && a.error == b.error
}

/// The terminal state a result names.
fn terminal(result: &ResultRecorded) -> Terminal {
    let reason = || {
        result
            .error
            .as_ref()
            .map_or(reason::SW_EFFECT_FAILED, |e| e.reason.clone())
    };
    match result.state {
        TerminalKind::Succeeded => Terminal::Succeeded,
        TerminalKind::Failed => Terminal::Failed(reason()),
        TerminalKind::Cancelled => Terminal::Cancelled,
        TerminalKind::Faulted => Terminal::Faulted(reason()),
        TerminalKind::OutcomeUnknown => Terminal::OutcomeUnknown,
    }
}

#[cfg(test)]
mod tests;
