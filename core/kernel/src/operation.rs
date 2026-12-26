//! The Operation record as a fold of its entries (fixtures decision 29): nothing on the
//! record exists outside its journal, so the record is a pure function of it.

mod types;

pub(crate) use types::EffectStart;
pub use types::{Acquisition, Operation, Pending, Progress, SubjectState, Waiting};

use crate::attempt::RestartCount;
use crate::entry::{Admitted, Body, Entry, EntryKind, EntryRef, ResultRecorded, Unreadable};
use crate::interaction::{InteractionEvent, InteractionState};
use crate::reason;
use crate::state::{Live, OperationState, Terminal, TerminalKind, WaitSubject};

fn order(entry: &Entry, detail: impl Into<String>) -> Unreadable {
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

/// Folds a replicated open journal in log order while a `latest_only` Operation may still be
/// waiting for a later compaction `Resnapshot` frame: allows strictly monotonic forward
/// restart jumps (`restart >= op.restarts`) after the last seen resnapshot on `latest_only`
/// journals so `Result` entries fold at their true log sequence instead of being deferred past
/// newer entries. Decreasing restarts and `Retention::Full` jumps are still rejected.
pub(crate) fn fold_for_replica(entries: &[Entry]) -> Result<Operation, Unreadable> {
    fold_each_inner(entries, |_, _| {}, true).map(|(op, _)| op)
}

/// [`fold`], showing `before` the record as it stands before each entry after the first two:
/// what a check of a step reads, such as whether a begin follows a woken wait.
pub(crate) fn fold_each(
    entries: &[Entry],
    before: impl FnMut(&Operation, &Entry),
) -> Result<(Operation, EffectStart), Unreadable> {
    fold_each_inner(entries, before, false)
}

fn fold_each_inner(
    entries: &[Entry],
    mut before: impl FnMut(&Operation, &Entry),
    allow_compacted_restart_jump: bool,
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
            allow_compacted_restart_jump,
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
    fold_step_with_base(op, entry, begun, &mut seen_restart_anchor, None, false)
}

fn fold_step_with_base(
    op: &mut Operation,
    entry: &Entry,
    begun: &mut EffectStart,
    seen_restart_anchor: &mut bool,
    pre_resnapshot: Option<(crate::cursor::Seq, RestartCount)>,
    allow_compacted_restart_jump: bool,
) -> Result<(), Unreadable> {
    apply(
        op,
        entry,
        begun,
        seen_restart_anchor,
        pre_resnapshot,
        allow_compacted_restart_jump,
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
    allow_compacted_restart_jump: bool,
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
            let expected = if is_first_pre_snap && let Some((_, snap_restarts)) = pre_resnapshot {
                0..=snap_restarts.get()
            } else if allow_compacted_restart_jump
                && op.retention == crate::state::Retention::LatestOnly
                && pre_resnapshot.is_none_or(|(snap_seq, _)| entry.seq > snap_seq)
            {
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

/// Folds an admitted entry.
fn admit(
    op: &mut Operation,
    entry: &Entry,
    admitted: &Admitted,
    seen_restart_anchor: &mut bool,
) -> Result<(), Unreadable> {
    match admitted {
        Admitted::Wait {
            subjects,
            policy,
            until,
            ask,
            interaction,
            deadline,
            purpose,
        } => {
            if let Some(WaitSubject::LeaseReleased(lease)) = subjects.first() {
                op.acquisition = Acquisition::Waiting(*lease);
            } else if purpose.as_deref() == Some(crate::pipeline::BORROWER_WAIT_PURPOSE)
                && let Some(WaitSubject::OperationSettled(sib)) = subjects.first()
            {
                op.acquisition = Acquisition::WaitingBorrower(*sib);
            }
            let attempt = subjects.iter().find_map(|s| {
                if let WaitSubject::Attempt(_, n) = s {
                    Some(*n)
                } else {
                    None
                }
            });
            if let Some(n) = attempt {
                op.attempts = op.attempts.max(n.get());
            }
            match (interaction, attempt, deadline) {
                (Some(raised), Some(attempt), Some(deadline)) => {
                    InteractionState::apply(
                        &mut op.interaction,
                        InteractionEvent::Raise {
                            raised,
                            attempt,
                            at: entry.at,
                            deadline: *deadline,
                        },
                    );
                    // The run waits on a person: its effect is not open while it waits.
                    op.effect_open = false;
                }
                (Some(_), _, _) => {
                    return Err(order(
                        entry,
                        "an interaction's wait names its attempt and deadline",
                    ));
                }
                (None, _, _) => {
                    InteractionState::apply(&mut op.interaction, InteractionEvent::Close);
                    // A wait the running handler asked for closes its run; the wake runs
                    // the effect again.
                    if op.effect_open {
                        op.awaiting = true;
                        op.effect_open = false;
                    }
                }
            }
            op.waiting = Some(Waiting {
                subjects: subjects
                    .iter()
                    .map(|s| SubjectState {
                        subject: s.clone(),
                        satisfied: false,
                        failed: false,
                    })
                    .collect(),
                policy: *policy,
                until: *until,
                purpose: purpose.clone(),
                ask: ask.clone(),
                interaction: interaction.clone(),
                deadline: *deadline,
                since: entry.at,
            });
            op.state = OperationState::Live(Live::Waiting);
        }
        Admitted::Event { subject, failed } => {
            if let (Acquisition::Waiting(on), WaitSubject::LeaseReleased(released)) =
                (op.acquisition, subject)
                && on == *released
            {
                op.acquisition = Acquisition::Released(on);
            }
            if let (Acquisition::WaitingBorrower(on), WaitSubject::OperationSettled(settled)) =
                (op.acquisition, subject)
                && on == *settled
            {
                op.acquisition = Acquisition::BorrowerSettled(on);
            }
            if let WaitSubject::Time(at) = subject
                && op
                    .waiting
                    .as_ref()
                    .is_some_and(|w| w.subjects.iter().any(|s| &s.subject == subject))
            {
                InteractionState::apply(&mut op.interaction, InteractionEvent::Wake(*at));
            }
            wake(op, subject, *failed);
        }
        Admitted::Answer {
            subject,
            pinned,
            leases,
            borrowed_leases,
            owner,
            ..
        } => {
            if let Some(pinned) = pinned {
                op.pinned = (**pinned).clone();
            }
            op.leases.extend(leases.iter().copied());
            op.borrowed_leases.extend(borrowed_leases.iter().copied());
            if owner.is_some() {
                op.owner = *owner;
            }
            if let WaitSubject::Attempt(_, n) = subject {
                InteractionState::apply(&mut op.interaction, InteractionEvent::Answer(*n));
            }
            wake(op, subject, false);
        }
        Admitted::Cancel { .. } => op.cancel_requested = true,
        Admitted::Steer {
            key,
            arguments,
            applied,
        }
        | Admitted::Queue {
            key,
            arguments,
            applied,
        } => {
            let queue = matches!(admitted, Admitted::Queue { .. });
            match applied {
                None => op.pending.push(Pending {
                    key: key.clone(),
                    queue,
                    arguments: arguments.clone(),
                }),
                Some(_) => {
                    let before = op.pending.len();
                    op.pending.retain(|p| &p.key != key);
                    if op.pending.len() == before {
                        return Err(order(entry, "a steer applied that was never admitted"));
                    }
                    op.arguments = arguments.clone();
                }
            }
        }
        Admitted::Undo { compensation, .. } => {
            if compensation.is_some() {
                op.compensation = *compensation;
            }
        }
        Admitted::Abandon { .. } | Admitted::GiveWay { .. } => {}
        Admitted::Progress {
            stage,
            completed,
            total,
        } => {
            op.progress = Some(Progress {
                stage: stage.clone(),
                completed: *completed,
                total: *total,
            });
        }
        Admitted::Child { child } => match op.children.iter_mut().find(|c| c.key == child.key) {
            Some(known) => *known = child.clone(),
            None => op.children.push(child.clone()),
        },
        Admitted::Acquire {
            leases,
            borrowed_leases,
            owner,
        } => {
            op.leases.extend(leases.iter().copied());
            op.borrowed_leases.extend(borrowed_leases.iter().copied());
            op.acquisition = Acquisition::Taken;
            if owner.is_some() {
                op.owner = *owner;
            }
        }
        // A resolution is evidence on the owner; the event entry beside it wakes it, or the
        // reopen entry beside it reopens the Operation it names.
        Admitted::Resolve { .. } => {}
        // An establishment is evidence on the transfer; the event entry beside it wakes it.
        Admitted::Establish { .. } => {}
        // Folded before settlement is checked, in `apply`.
        Admitted::Reopen { .. } => {}
        Admitted::Repin { pinned, .. } => op.pinned = (**pinned).clone(),
        Admitted::Resume { restart } => {
            if *restart > op.restarts {
                op.run_restarts = RestartCount::new(op.run_restarts.get() + 1);
            }
            op.restarts = op.restarts.max(*restart);
            *seen_restart_anchor = true;
        }
        Admitted::NextRead {
            at,
            cause,
            delayed_seconds,
        } => {
            if !crate::schedule::fold_next_read(op, entry.at, *at, *cause, *delayed_seconds) {
                return Err(order(entry, "a next read of an Operation with no schedule"));
            }
        }
        Admitted::Trigger { subject, .. } => {
            // A trigger while a read is in flight marks it: the next read is due once it
            // concludes (crate::schedule::ReadAt::ReadingTriggered).
            if op.effect_open
                && let Some(schedule) = &mut op.schedule
            {
                schedule.cycle = crate::schedule::ReadCycle::TriggeredDuringRead;
            }
            wake(op, subject, false);
        }
        // A grant's record of what its run read and registered changes nothing the record
        // shows: the grant's own fold reads them (crate::delegation).
        Admitted::Read { .. } | Admitted::Register { .. } => {}
        // What a proxy record ran changes nothing its record shows (crate::proxy).
        Admitted::Proxied { .. } => {}
        // A step moves its workspace's Generation, which the kernel's workspace fold
        // reads (crate::workspace); the record shows it in the result.
        Admitted::Step { .. } => {}
    }
    Ok(())
}

/// Marks `subject` satisfied; a wait whose policy is then satisfied ends.
fn wake(op: &mut Operation, subject: &WaitSubject, failed: bool) {
    let Some(waiting) = &mut op.waiting else {
        return;
    };
    for state in waiting
        .subjects
        .iter_mut()
        .filter(|s| &s.subject == subject)
    {
        state.satisfied = true;
        state.failed |= failed;
    }
    if waiting.woken() && !op.state.is_settled() {
        // A wait on a person woken continues the run that raised it.
        if waiting.interaction.is_some() {
            op.effect_open = true;
        }
        op.waiting = None;
        op.state = OperationState::Live(Live::Running);
    }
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
mod tests {
    use super::*;
    use crate::attempt::RestartLimit;
    use crate::cursor::Seq;
    use crate::state::EffectClass;

    const JOURNAL: &str = include_str!(
        "../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
    );

    fn journal() -> Vec<Entry> {
        JOURNAL
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn the_fixture_journal_folds_into_a_succeeded_start() {
        let op = fold(&journal()).unwrap();
        assert_eq!(op.capability.as_str(), "machine.start.v1");
        assert_eq!(op.state, OperationState::Settled(Terminal::Succeeded));
        assert_eq!(op.effect, EffectClass::ReconcilableWrite);
        assert_eq!(op.pinned.resource, Some(14));
        assert_eq!(op.restarts, RestartCount::ZERO);
        assert_eq!(op.restart_limit, RestartLimit::default());
        assert!(op.leases.is_empty(), "settled releases every Lease");
        assert_eq!(op.cursor, Seq::new(4183));
        assert_eq!(op.published, ["machines", "operation"]);
        assert_eq!(op.result.as_ref().unwrap().summary, "int-9313 is running.");
        assert_eq!(op.receipts.len(), 1);
        assert_eq!(op.last.kind, EntryKind::Settled);
    }

    #[test]
    fn every_prefix_of_the_journal_folds_to_its_live_state() {
        let entries = journal();
        let states: Vec<&str> = (2..=entries.len())
            .map(|n| fold(&entries[..n]).unwrap().state.as_str())
            .collect();
        assert_eq!(
            states,
            [
                "accepted",
                "running",
                "running",
                "completing",
                "completing",
                "succeeded"
            ]
        );
    }

    #[test]
    fn entries_out_of_order_are_unreadable() {
        let entries = journal();
        let mut swapped = entries.clone();
        swapped.swap(0, 1);
        assert!(fold(&swapped).is_err());
        let skip_begun: Vec<Entry> = entries
            .iter()
            .filter(|e| e.kind() != EntryKind::EffectBegun)
            .cloned()
            .collect();
        let error = fold(&skip_begun).unwrap_err();
        assert_eq!(error.reason, reason::SW_JOURNAL_ORDER);
        let mut twice = entries.clone();
        let mut again = entries[6].clone();
        again.seq = Seq::new(5000);
        twice.push(again);
        assert!(fold(&twice).is_err(), "settled twice");
        assert!(fold(&entries[..1]).is_err());
    }
}
