//! Whether the kernel's world is at rest: what a step at an instant owes, read without
//! appending it ([`Kernel::owed`]), and what else keeps the world from rest
//! ([`Kernel::restless`]). Test support: a class law observes a family's world before and
//! after a run, and a world in which the kernel still owes a move changes between the two on
//! its own. Built only for tests and with the `faults` feature, which forged never enables.
//!
//! Operation records alone cannot say whether the kernel owes a move: a waiter whose subject
//! happened looks the same as one whose subject has not, until the step that tells it. So
//! rest asks the wake index and the Lease table what a step would wake, and asks the records
//! only what no wake covers: an Operation that runs or is ready to.

use std::collections::BTreeSet;
use std::fmt;

use jiff::Timestamp;

use crate::id::OperationId;
use crate::kernel::Kernel;
use crate::operation::{Acquisition, Operation};
use crate::principal::CapabilityName;
use crate::restore::Authority;
use crate::state::{OperationState, WaitSubject};
use crate::wake::Wake;

impl Kernel {
    /// The wakes a step at `now` owes, read without appending them: each due `time:`
    /// subject, each subject that happened and whose waiter has not been told, and each
    /// fence the Lease expiry sweep would record, as the event its holder is told; none
    /// while a restored daemon awaits its establishment, which wakes nothing. They are the
    /// entries [`Kernel::step`] appends first, chosen by the same reads. The step's order
    /// among them is its own and no part of this answer, so it is a set. It reads and never
    /// writes.
    pub fn owed(&self, now: Timestamp) -> BTreeSet<Wake> {
        if self.transferring() {
            return BTreeSet::new();
        }
        let fences = self.core.leases.due_fences(now).map(|l| Wake {
            operation: l.holder,
            subject: WaitSubject::LeaseFenced(l.id),
            failed: false,
        });
        self.core
            .wake
            .due(now)
            .chain(self.core.wake.pending())
            .chain(fences)
            .collect()
    }

    /// What keeps the world from rest at `now`, over every Operation the kernel holds, its
    /// own included; empty when it is at rest. A restored daemon awaiting its establishment
    /// writes nothing until a person establishes it, so nothing moves, but a world frozen so
    /// is no world a law may observe: it is [`Restless::AwaitingEstablishment`]. It reads and
    /// never writes.
    pub fn restless(&self, now: Timestamp) -> Vec<Restless> {
        if self.transferring() {
            return vec![Restless::AwaitingEstablishment];
        }
        let ops: Vec<&Operation> = self.core.records.values().collect();
        restless(&ops, &self.owed(now), now)
    }

    fn transferring(&self) -> bool {
        matches!(self.core.authority, Authority::Transferring { .. })
    }
}

/// Why a world is not at rest: one thing the kernel or an Operation still has to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Restless {
    /// A restored daemon awaits its establishment: it writes nothing until a person
    /// establishes it.
    AwaitingEstablishment,
    /// The kernel owes this wake at now: a due time, a subject that happened and whose
    /// waiter is untold, or a Lease fence.
    Owed(Wake),
    /// Neither settled nor waiting: it runs, is ready to run, or is settling.
    Moving {
        operation: OperationId,
        capability: CapabilityName,
        state: OperationState,
    },
    /// Its wait woke, or the Lease it waited on came free: its handler runs next.
    Woken {
        operation: OperationId,
        capability: CapabilityName,
    },
    /// The deadline of the ask or interaction it waits on passed: the step expires it.
    Deadline {
        operation: OperationId,
        capability: CapabilityName,
        at: Timestamp,
    },
    /// Its wait names an Operation the world does not hold yet, such as a child a composite
    /// waits on before the child is accepted.
    Unheld {
        operation: OperationId,
        subject: WaitSubject,
    },
}

impl fmt::Display for Restless {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Restless::AwaitingEstablishment => {
                write!(f, "a restored daemon awaits a person's establishment")
            }
            Restless::Owed(w) => write!(
                f,
                "the kernel owes {} a wake on {}{}",
                w.operation,
                w.subject,
                if w.failed { " (failed)" } else { "" }
            ),
            Restless::Moving {
                operation,
                capability,
                state,
            } => write!(f, "{operation} ({capability}) is {state:?} with no wait"),
            Restless::Woken {
                operation,
                capability,
            } => write!(f, "{operation} ({capability}) was woken and runs next"),
            Restless::Deadline {
                operation,
                capability,
                at,
            } => write!(
                f,
                "{operation} ({capability}) waits on an ask whose deadline {at} passed"
            ),
            Restless::Unheld { operation, subject } => write!(
                f,
                "{operation} waits on {subject}, an Operation the world does not hold"
            ),
        }
    }
}

/// What keeps the world of `ops` from rest at `now`, given the wakes the kernel `owed` at
/// that now; empty when it is at rest. At rest, the kernel owes no wake, and every Operation
/// settled or waits: its wait has not woken, it is not ready to take a Lease it waited on,
/// no deadline it waits under passed, and every Operation its wait names is in `ops`. A
/// subject already met under an `all_settled` wait is no move: the wait has not woken, and
/// the kernel was told of it.
fn restless(ops: &[&Operation], owed: &BTreeSet<Wake>, now: Timestamp) -> Vec<Restless> {
    let held = |id: &OperationId| ops.iter().any(|o| o.id == *id);
    let mut out: Vec<Restless> = owed.iter().cloned().map(Restless::Owed).collect();
    for op in ops.iter().filter(|op| !op.settled()) {
        let capability = op.capability.clone();
        let Some(wait) = op.waiting.as_ref() else {
            out.push(Restless::Moving {
                operation: op.id,
                capability,
                state: op.state.clone(),
            });
            continue;
        };
        if wait.woken()
            || matches!(
                op.acquisition,
                Acquisition::Released(_) | Acquisition::Lapsed
            )
        {
            out.push(Restless::Woken {
                operation: op.id,
                capability,
            });
            continue;
        }
        let asked = wait
            .ask
            .as_ref()
            .and_then(|a| a.get("deadline")?.as_str()?.parse::<Timestamp>().ok());
        if let Some(at) = [asked, wait.deadline]
            .into_iter()
            .flatten()
            .find(|at| *at <= now)
        {
            out.push(Restless::Deadline {
                operation: op.id,
                capability,
                at,
            });
            continue;
        }
        for s in &wait.subjects {
            if let WaitSubject::OperationSettled(id)
            | WaitSubject::OperationRead(id)
            | WaitSubject::OperationTrigger(id) = &s.subject
                && !held(id)
            {
                out.push(Restless::Unheld {
                    operation: op.id,
                    subject: s.subject.clone(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::{AttemptNo, Entry, SubjectState, Terminal, WaitPolicy, Waiting, WakeIndex, fold};

    const PARENT: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM1";
    const OTHER: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM2";
    const THIRD: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM4";
    const LEASE: &str = "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5";

    fn at(text: &str) -> Timestamp {
        text.parse().expect("an instant")
    }

    fn now() -> Timestamp {
        at("2026-11-08T10:00:00Z")
    }

    /// What [`restless`] finds in `ops` given `owed`, at [`now`].
    fn left(ops: &[Operation], owed: &[Wake]) -> Vec<Restless> {
        let refs: Vec<&Operation> = ops.iter().collect();
        restless(&refs, &owed.iter().cloned().collect(), now())
    }

    fn rests(ops: &[Operation], owed: &[Wake]) -> bool {
        left(ops, owed).is_empty()
    }

    fn id(text: &str) -> OperationId {
        text.parse().expect("an id")
    }

    fn entry(op: &str, seq: u64, kind: &str, members: Value) -> Entry {
        let mut value =
            json!({"seq": seq, "operation": op, "kind": kind, "at": "2026-11-08T09:00:00Z"});
        if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
            out.extend(add.clone());
        }
        Entry::from_json(value).expect("an entry")
    }

    fn accepted_entries(op: &str) -> Vec<Entry> {
        let digest = format!("sha256:{}", "0".repeat(64));
        vec![
            entry(
                op,
                1,
                "accepted",
                json!({"decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3", "principal": "dmn_01M6FYH37WM416B4G08RYAJBBG",
                       "key": "read", "capability": "inventory.observe.v1", "payload_digest": digest}),
            ),
            entry(
                op,
                2,
                "intent",
                json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
            ),
        ]
    }

    /// An Operation the kernel folded from its acceptance alone: accepted, not settled, with
    /// no wait.
    fn accepted(op: &str) -> Operation {
        fold(&accepted_entries(op)).expect("a fold")
    }

    fn settled(op: &str) -> Operation {
        let mut o = accepted(op);
        o.state = OperationState::Settled(Terminal::Succeeded);
        o
    }

    fn wait_entry(op: &str, seq: u64, subject: &WaitSubject) -> Entry {
        entry(
            op,
            seq,
            "admitted",
            json!({"intent": "wait", "subjects": [{"subject": subject.to_string()}], "policy": "any"}),
        )
    }

    fn subject(subject: WaitSubject) -> SubjectState {
        SubjectState {
            subject,
            satisfied: false,
            failed: false,
        }
    }

    fn waiting(
        op: &str,
        awaiting: bool,
        policy: WaitPolicy,
        subjects: Vec<SubjectState>,
    ) -> Operation {
        let mut o = accepted(op);
        o.awaiting = awaiting;
        o.waiting = Some(Waiting {
            subjects,
            policy,
            until: None,
            ask: None,
            interaction: None,
            deadline: None,
            since: at("2026-11-08T09:00:00Z"),
            purpose: None,
        });
        o
    }

    fn on(op: &str, s: WaitSubject) -> Operation {
        waiting(op, true, WaitPolicy::Any, vec![subject(s)])
    }

    #[test]
    fn a_settled_world_is_at_rest() {
        assert!(rests(&[settled(PARENT)], &[]));
    }

    #[test]
    fn an_operation_with_no_wait_is_not_at_rest_whatever_awaiting_says() {
        let mut op = accepted(PARENT);
        assert!(!rests(&[op.clone()], &[]));
        op.awaiting = true;
        let found = left(&[op], &[]);
        assert!(matches!(found[..], [Restless::Moving { .. }]), "{found:?}");
    }

    /// A recurring read between reads: its run closed, so `awaiting` is false, and it waits
    /// on its next time and on its own trigger, neither of which has happened.
    #[test]
    fn a_recurring_reads_schedule_wait_is_at_rest_with_its_run_closed() {
        let read = waiting(
            PARENT,
            false,
            WaitPolicy::Any,
            vec![
                subject(WaitSubject::Time(at("2026-11-08T10:05:00Z"))),
                subject(WaitSubject::OperationTrigger(id(PARENT))),
            ],
        );
        assert!(rests(&[read], &[]));
    }

    /// The same wait once its time is due: the kernel's index owes the wake, though the
    /// record reads as it did.
    #[test]
    fn a_wait_on_a_time_that_is_due_is_owed_by_the_kernel() {
        let time = WaitSubject::Time(at("2026-11-08T10:00:00Z"));
        let index = WakeIndex::fold(&[wait_entry(PARENT, 3, &time)]);
        let read = on(PARENT, time);
        let owed: Vec<Wake> = index.due(now()).collect();
        assert_eq!(owed.len(), 1);
        assert!(!rests(std::slice::from_ref(&read), &owed));
        let before: Vec<Wake> = index.due(at("2026-11-08T09:59:59Z")).collect();
        assert!(rests(&[read], &before));
    }

    /// The holder settled releasing the Lease; the kernel owes the waiter a wake, delivered
    /// on its next step. (Review: rest said rest.)
    #[test]
    fn a_lease_released_wake_the_kernel_owes_is_not_rest() {
        let subject = WaitSubject::LeaseReleased(LEASE.parse().expect("a lease"));
        let index = WakeIndex::fold(&[
            wait_entry(PARENT, 3, &subject),
            entry(OTHER, 4, "settled", json!({"leases_released": [LEASE]})),
        ]);
        let owed = index.pending();
        assert_eq!(owed.len(), 1, "the kernel owes a wake");
        let ops = [on(PARENT, subject), settled(OTHER)];
        assert!(!rests(&ops, &owed));
        assert!(rests(&ops, &[]), "the records alone cannot tell");
    }

    /// A recurring read recorded a result and waits on its next time; its waiter on
    /// `operation:<read>:read` has a wake owed. (Review: rest said rest.)
    #[test]
    fn an_operation_read_wake_the_kernel_owes_is_not_rest() {
        let subject = WaitSubject::OperationRead(id(OTHER));
        let index = WakeIndex::fold(&[
            wait_entry(PARENT, 3, &subject),
            entry(OTHER, 4, "result", json!({"state": "succeeded"})),
        ]);
        let owed = index.pending();
        assert_eq!(owed.len(), 1, "the kernel owes a wake");
        let ops = [
            on(PARENT, subject),
            on(OTHER, WaitSubject::Time(at("2026-11-08T10:05:00Z"))),
        ];
        let found = left(&ops, &owed);
        assert!(matches!(found[..], [Restless::Owed(_)]), "{found:?}");
    }

    /// A composite waits `all_settled` on two children: one settled and was told, the other
    /// waits on a future time. Nothing can move until that time. (Review: rest never came.)
    #[test]
    fn an_all_settled_wait_told_of_one_child_and_waiting_on_another_is_at_rest() {
        let mut parent = waiting(
            PARENT,
            true,
            WaitPolicy::AllSettled,
            vec![
                subject(WaitSubject::OperationSettled(id(OTHER))),
                subject(WaitSubject::OperationSettled(id(THIRD))),
            ],
        );
        let wait = parent.waiting.as_mut().expect("a wait");
        wait.subjects[0].satisfied = true;
        assert!(!wait.woken());
        let ops = [
            parent,
            settled(OTHER),
            on(THIRD, WaitSubject::Time(at("2026-11-08T11:00:00Z"))),
        ];
        assert!(rests(&ops, &[]));
    }

    #[test]
    fn a_woken_wait_is_not_at_rest() {
        let mut op = on(PARENT, WaitSubject::OperationSettled(id(OTHER)));
        op.waiting.as_mut().expect("a wait").subjects[0].satisfied = true;
        let found = left(&[op, settled(OTHER)], &[]);
        assert!(matches!(found[..], [Restless::Woken { .. }]), "{found:?}");
    }

    #[test]
    fn a_waiter_whose_lease_came_free_is_not_at_rest() {
        let mut op = on(PARENT, WaitSubject::Time(at("2026-11-08T11:00:00Z")));
        op.acquisition = Acquisition::Released(LEASE.parse().expect("a lease"));
        assert!(!rests(&[op], &[]));
    }

    #[test]
    fn an_ask_past_its_deadline_is_not_at_rest() {
        let mut op = on(PARENT, WaitSubject::Attempt(id(PARENT), AttemptNo::FIRST));
        op.waiting.as_mut().expect("a wait").ask =
            Some(json!({"deadline": "2026-11-08T09:30:00Z"}));
        let found = left(&[op.clone()], &[]);
        assert!(
            matches!(found[..], [Restless::Deadline { .. }]),
            "{found:?}"
        );
        op.waiting.as_mut().expect("a wait").ask =
            Some(json!({"deadline": "2026-11-08T10:30:00Z"}));
        assert!(rests(&[op], &[]));
    }

    #[test]
    fn a_world_waiting_on_a_child_it_does_not_hold_yet_is_not_at_rest() {
        let parent = waiting(
            PARENT,
            false,
            WaitPolicy::FailFast,
            vec![subject(WaitSubject::OperationSettled(id(OTHER)))],
        );
        let found = left(std::slice::from_ref(&parent), &[]);
        assert!(matches!(found[..], [Restless::Unheld { .. }]), "{found:?}");
        let child = on(OTHER, WaitSubject::Time(at("2026-11-08T11:00:00Z")));
        assert!(rests(&[parent, child], &[]));
    }

    /// The panic names each thing that kept the world from rest.
    #[test]
    fn what_keeps_a_world_from_rest_reads_as_its_operation_and_subject() {
        let wake = Wake {
            operation: id(PARENT),
            subject: WaitSubject::OperationRead(id(OTHER)),
            failed: false,
        };
        assert_eq!(
            Restless::Owed(wake).to_string(),
            format!("the kernel owes {PARENT} a wake on operation:{OTHER}:read")
        );
    }

    /// The kinds the kernel never owes: an event addressed to one waiter tells that waiter
    /// alone, so another waiter on the same subject is owed nothing and the subject never
    /// counts as happened. Only a due time, a fence, and a settlement, a released Lease or a
    /// read's result that happened (`WakeIndex::pending`) are ever owed, which is why a step
    /// may append the others after the owed wakes (support::checked_step in the kernel's
    /// tests holds it to exactly that).
    #[test]
    fn an_event_told_to_one_waiter_is_owed_to_no_other() {
        for subject in [
            "event:pipeline/7"
                .parse::<WaitSubject>()
                .expect("a subject"),
            "resource:apple/int-9:released".parse().expect("a subject"),
            WaitSubject::OperationTrigger(id(THIRD)),
            WaitSubject::Attempt(id(THIRD), AttemptNo::FIRST),
        ] {
            let event = entry(
                PARENT,
                4,
                "admitted",
                json!({"intent": "event", "subject": subject.to_string()}),
            );
            let index = WakeIndex::fold(&[
                wait_entry(PARENT, 2, &subject),
                wait_entry(OTHER, 3, &subject),
                event,
            ]);
            assert!(
                index.pending().is_empty(),
                "{subject}: {:?}",
                index.pending()
            );
            assert_eq!(index.happened(&subject), None, "{subject}");
        }
    }
}
