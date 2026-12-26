use super::{Acquisition, Operation, Pending, Progress, SubjectState, Waiting, order};
use crate::attempt::RestartCount;
use crate::entry::{Admitted, Entry, Unreadable};
use crate::interaction::{InteractionEvent, InteractionState};
use crate::state::{Live, OperationState, WaitSubject};

/// Folds an admitted entry.
pub(super) fn admit(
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
