//! The reference model: what the kernel promises a client about its Operations, as a plain
//! in-memory state machine with no store and no ids. Where it and the kernel disagree, one
//! of them is wrong.
//!
//! It is not all independent of the kernel, so agreement is not always independent
//! confirmation. Promises taken from the design documents
//! (docs/proposals/forge/core-platform/):
//!
//! - The Intent key rules: kernel.md, "Same parent, same key, same payload".
//! - Recovery by effect class: kernel.md's effect class table. A read and an idempotent
//!   write run again; a reconcilable write is looked up, and completed settles, absent with
//!   proof runs again, unknown ends `outcome_unknown` with the resource owned; a
//!   non-replayable write is never run again and ends unknown.
//! - The restart limit and how the losses around a lookup count: kernel.md, "Restarts are
//!   counted against `restart_limit`" (a lookup lost at the limit ends faulted with its
//!   outcome unknown and its resource owned; one lost in its last run is looked up once
//!   first). The `restarts` and `lost_lookup` fields count what that paragraph counts.
//! - Cancel: kernel.md, "Cancellation", and rust-workspace.md, "Operation Intents": a
//!   cancel during an effect is recorded and the effect finishes, its result standing.
//! - The Lease: exclusive, released at settlement, and kept while the outcome is unknown
//!   (durability/checkpoint.md:83; durability/design.md:31 and :47-48), as
//!   `OperationFlow.tla`'s `UnknownKeepsLease` keeps it. A read's or an idempotent write's
//!   lost answer is not unknown in this sense: it may run again, and releases (F192).
//!
//! The kernel's own rules restated, which no document states and the model learnt from the
//! kernel: the result arrives and settles in one call, so no `completing` state is seen; a
//! proven absence past the restart limit ends faulted with the code `restart-limit`; a
//! cancel taken while a lookup is out waits for its answer and, on a proven absence, ends
//! the write cancelled; an interrupted read or idempotent write that need not be looked up
//! is cancelled at once, where an interrupted non-replayable write ends unknown, cancel or
//! no cancel, as `OperationFlow.tla` allows it nothing else after `LoseWorker`; the result codes (a cancel's `failed`, an interrupted or lost non-replayable or
//! idempotent write's `failed` with the code `outcome-unknown`, which the documents call
//! ending unknown); and the refusal codes.
//!
//! Each transition has a name, and [`TRANSITIONS`] lists them all, so a test can show that
//! the generated sequences reach every one.

use std::collections::{BTreeMap, BTreeSet};

use sw_kernel::Code;

use super::divergence::{Divergence, KNOWN_DIVERGENCES};
use super::system::{holder, machine};
use super::{Cap, Ended, Outcome, Seen, Snapshot, Submit};

/// How many times an interrupted effect may run again before the next loss ends it: every
/// capability of the model lowers the default to one, as `spec/OperationFlow.tla`'s
/// `RetryBound` does.
pub(super) const RESTART_LIMIT: u8 = 1;

/// Every transition the model can take, by name.
pub(super) const TRANSITIONS: &[&str] = &[
    "submit: accepted",
    "submit: the same key and payload is the same Operation",
    "submit: the same key with another payload conflicts",
    "submit: the machine's Lease is held",
    "step: an accepted effect begins",
    "step: a proven absence runs again",
    "step: a proven absence past the restart limit faults",
    "step: a proven absence ends a cancelled write",
    "step: a lost answer is looked up",
    "step: an interrupted cancelled effect ends cancelled",
    "step: an interrupted effect runs again",
    "step: an interrupted effect faults at the restart limit",
    "step: an interrupted write is looked up",
    "step: a write lost in a lookup at the restart limit faults unknown",
    "step: an interrupted non-replayable effect ends unknown",
    "answer: a run succeeds",
    "answer: a run fails",
    "answer: a reconcilable write's answer is lost",
    "answer: another write's or read's answer is lost",
    "answer: a lookup finds the effect",
    "answer: a lookup proves it absent",
    "answer: a lookup cannot say",
    "cancel: a settled Operation refuses",
    "cancel: an accepted Operation ends cancelled",
    "cancel: an interrupted effect that need not be looked up ends cancelled",
    "cancel: an interrupted non-replayable effect ends unknown",
    "cancel: a proven absence ends cancelled",
    "cancel: taken, the effect finishes first",
    "kill: a run in flight is interrupted",
    "kill: a run in flight happened and is interrupted",
    "kill: a lookup in flight is interrupted",
    "kill: a lost answer stays to be looked up",
    "resolve: a person releases the Lease an unknown kept",
    "resolve: nothing kept, refused",
];

/// Where one Operation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Accepted, its effect not begun.
    Accepted,
    /// Its run is with a worker.
    Running,
    /// Its lookup is with a worker.
    LookingUp,
    /// Its effect's answer was lost: the next step looks it up.
    Lost,
    /// A lookup proved the effect absent: the next step runs it again.
    Absent,
    /// A kill took its worker: the next step recovers it by its effect class.
    Interrupted,
    Settled,
}

#[derive(Debug, Clone)]
struct Op {
    cap: Cap,
    machine: u8,
    phase: Phase,
    result: Option<Ended>,
    cancel: bool,
    /// Times a kill took its effect's worker.
    restarts: u32,
    /// The last kill took a lookup, not a run.
    lost_lookup: bool,
    /// Times its effect happened at the provider.
    performed: u32,
    /// The transition that settled it.
    settled_by: Option<&'static str>,
    /// A person released the Lease its unknown outcome kept.
    resolved: bool,
}

const CANCELLED: Ended = Ended {
    state: "cancelled",
    code: Some(Code::Failed),
};

impl Op {
    /// Whether the Operation ended with its outcome unknown, so it keeps the machine: in
    /// `outcome_unknown`, or in any other terminal state with the code `outcome-unknown`,
    /// except a read's or an idempotent write's lost answer, which may run again (F192).
    fn unknown(&self) -> bool {
        let unrepeatable = matches!(self.cap, Cap::Start | Cap::Notify);
        self.result.is_some_and(|r| {
            r.state == "outcome_unknown" || unrepeatable && r.code == Some(Code::OutcomeUnknown)
        })
    }

    /// The known divergence that recognises this Operation, if one is in force.
    fn divergence(&self, divergences: &[&'static Divergence]) -> Option<&'static str> {
        let settled_by = self.settled_by?;
        divergences
            .iter()
            .find(|d| (d.recognises)(self.cap, settled_by))
            .map(|d| d.name)
    }

    /// Records the transition that settled it, the first time it settles.
    fn note(&mut self, transition: &'static str) {
        if self.phase == Phase::Settled && self.settled_by.is_none() {
            self.settled_by = Some(transition);
        }
    }

    /// The documents' promise: a write holds the machine's Lease until it settles, and
    /// after it while its outcome is unknown, until a person resolves it
    /// (durability/checkpoint.md:83; durability/design.md:31 and :47-48;
    /// `OperationFlow.tla`'s `UnknownKeepsLease`), except where a known divergence records
    /// that the kernel does not.
    fn holds_lease(&self, divergences: &[&'static Divergence]) -> bool {
        let kept = self.unknown() && !self.resolved && self.divergence(divergences).is_none();
        self.cap.leased() && (self.phase != Phase::Settled || kept)
    }

    fn state(&self) -> &'static str {
        match self.phase {
            Phase::Accepted => "accepted",
            Phase::Running
            | Phase::LookingUp
            | Phase::Lost
            | Phase::Absent
            | Phase::Interrupted => "running",
            Phase::Settled => self.result.map_or("settled without a result", |r| r.state),
        }
    }

    fn settle(&mut self, state: &'static str, code: Option<Code>) {
        self.result = Some(Ended { state, code });
        self.phase = Phase::Settled;
    }
}

/// The model's whole state, the known divergences it follows, and the transitions it took.
#[derive(Debug, Clone)]
pub(super) struct Model {
    ops: BTreeMap<u8, Op>,
    divergences: Vec<&'static Divergence>,
    pub(super) taken: BTreeSet<&'static str>,
}

impl Default for Model {
    fn default() -> Self {
        Model::following(KNOWN_DIVERGENCES.iter().collect())
    }
}

impl Model {
    /// A model that follows the kernel only where one of `divergences` recognises a case.
    pub(super) fn following(divergences: Vec<&'static Divergence>) -> Self {
        Model {
            ops: BTreeMap::new(),
            divergences,
            taken: BTreeSet::new(),
        }
    }

    /// The known divergences a case of this run has met.
    pub(super) fn met(&self) -> BTreeSet<&'static str> {
        self.ops
            .values()
            .filter(|op| op.cap.leased() && op.unknown())
            .filter_map(|op| op.divergence(&self.divergences))
            .collect()
    }

    fn took(&mut self, transition: &'static str) {
        assert!(TRANSITIONS.contains(&transition), "{transition} is listed");
        self.taken.insert(transition);
    }

    pub(super) fn submit(&mut self, cap: Cap, k: u8, m: u8) -> Submit {
        if let Some(op) = self.ops.get(&k) {
            let same = op.cap == cap && op.machine == m;
            return if same {
                self.took("submit: the same key and payload is the same Operation");
                Submit::Existing(Some(k))
            } else {
                self.took("submit: the same key with another payload conflicts");
                Submit::Refused(Code::IntentConflict)
            };
        }
        let held = self
            .ops
            .values()
            .any(|op| op.machine == m && op.holds_lease(&self.divergences));
        if cap.leased() && held {
            self.took("submit: the machine's Lease is held");
            return Submit::Refused(Code::LeaseHeld);
        }
        self.took("submit: accepted");
        let op = Op {
            cap,
            machine: m,
            phase: Phase::Accepted,
            result: None,
            cancel: false,
            restarts: 0,
            lost_lookup: false,
            performed: 0,
            settled_by: None,
            resolved: false,
        };
        self.ops.insert(k, op);
        Submit::Accepted
    }

    /// The daemon's loop until idle.
    pub(super) fn step(&mut self) {
        let mut taken = Vec::new();
        for op in self.ops.values_mut() {
            let transition = match (op.phase, op.cap) {
                (Phase::Accepted, _) => {
                    op.phase = Phase::Running;
                    "step: an accepted effect begins"
                }
                (Phase::Absent, _) if op.cancel => {
                    op.result = Some(CANCELLED);
                    op.phase = Phase::Settled;
                    "step: a proven absence ends a cancelled write"
                }
                (Phase::Absent, _) if op.restarts > u32::from(RESTART_LIMIT) => {
                    op.settle("faulted", Some(Code::RestartLimit));
                    "step: a proven absence past the restart limit faults"
                }
                (Phase::Absent, _) => {
                    op.phase = Phase::Running;
                    "step: a proven absence runs again"
                }
                (Phase::Lost, _) => {
                    op.phase = Phase::LookingUp;
                    "step: a lost answer is looked up"
                }
                // A cancel taken while the effect ran is honoured once its worker is gone,
                // unless the effect must be looked up first, or may have happened and is
                // never run again: a non-replayable write ends unknown, cancel or no cancel
                // (`OperationFlow.tla`: after `LoseWorker` only `UnknownOutcome`; F192).
                (Phase::Interrupted, Cap::Read | Cap::Create) if op.cancel => {
                    op.result = Some(CANCELLED);
                    op.phase = Phase::Settled;
                    "step: an interrupted cancelled effect ends cancelled"
                }
                (Phase::Interrupted, Cap::Read | Cap::Create)
                    if op.restarts > u32::from(RESTART_LIMIT) =>
                {
                    op.settle("faulted", Some(Code::RestartLimit));
                    "step: an interrupted effect faults at the restart limit"
                }
                (Phase::Interrupted, Cap::Read | Cap::Create) => {
                    op.phase = Phase::Running;
                    "step: an interrupted effect runs again"
                }
                // Past the limit, a write lost in its run is looked up once more, and one lost
                // in its lookup is never looked up again.
                (Phase::Interrupted, Cap::Start)
                    if op.lost_lookup && op.restarts > u32::from(RESTART_LIMIT) =>
                {
                    op.settle("faulted", Some(Code::OutcomeUnknown));
                    "step: a write lost in a lookup at the restart limit faults unknown"
                }
                (Phase::Interrupted, Cap::Start) => {
                    op.phase = Phase::LookingUp;
                    "step: an interrupted write is looked up"
                }
                (Phase::Interrupted, Cap::Notify) => {
                    op.settle("failed", Some(Code::OutcomeUnknown));
                    "step: an interrupted non-replayable effect ends unknown"
                }
                (Phase::Running | Phase::LookingUp | Phase::Settled, _) => continue,
            };
            op.note(transition);
            taken.push(transition);
        }
        for transition in taken {
            self.took(transition);
        }
    }

    /// The worker of `k`'s effect returns with the provider's `outcome`.
    pub(super) fn answer(&mut self, k: u8, outcome: Outcome) {
        let Some(op) = self.ops.get_mut(&k) else {
            return;
        };
        let transition = match (op.phase, outcome) {
            (Phase::Running, Outcome::Succeed) => {
                op.performed += 1;
                op.settle("succeeded", None);
                "answer: a run succeeds"
            }
            (Phase::Running, Outcome::Fail) => {
                op.settle("failed", Some(Code::Failed));
                "answer: a run fails"
            }
            (Phase::Running, Outcome::Lose) if op.cap == Cap::Start => {
                op.performed += 1;
                op.phase = Phase::Lost;
                "answer: a reconcilable write's answer is lost"
            }
            (Phase::Running, Outcome::Lose) => {
                op.performed += 1;
                op.settle("failed", Some(Code::OutcomeUnknown));
                "answer: another write's or read's answer is lost"
            }
            (Phase::LookingUp, Outcome::Succeed) if op.performed > 0 => {
                op.settle("succeeded", None);
                "answer: a lookup finds the effect"
            }
            (Phase::LookingUp, Outcome::Succeed) => {
                op.phase = Phase::Absent;
                "answer: a lookup proves it absent"
            }
            (Phase::LookingUp, Outcome::Fail | Outcome::Lose) => {
                op.settle("outcome_unknown", Some(Code::OutcomeUnknown));
                "answer: a lookup cannot say"
            }
            (
                Phase::Accepted | Phase::Lost | Phase::Absent | Phase::Interrupted | Phase::Settled,
                _,
            ) => return,
        };
        op.note(transition);
        self.took(transition);
    }

    /// The person cancels `k`'s Operation.
    pub(super) fn cancel(&mut self, k: u8) -> Option<Result<(), Code>> {
        let op = self.ops.get_mut(&k)?;
        let (transition, answer) = match (op.phase, op.cap) {
            (Phase::Settled, _) => ("cancel: a settled Operation refuses", Err(Code::Failed)),
            (Phase::Accepted, _) => {
                op.cancel = true;
                op.result = Some(CANCELLED);
                op.phase = Phase::Settled;
                ("cancel: an accepted Operation ends cancelled", Ok(()))
            }
            (Phase::Interrupted, Cap::Read | Cap::Create) => {
                op.cancel = true;
                op.result = Some(CANCELLED);
                op.phase = Phase::Settled;
                (
                    "cancel: an interrupted effect that need not be looked up ends cancelled",
                    Ok(()),
                )
            }
            // A cancel is no proof that an effect stopped (durability design, section 2):
            // the interrupted non-replayable write ends unknown and keeps the machine.
            (Phase::Interrupted, Cap::Notify) => {
                op.cancel = true;
                op.settle("failed", Some(Code::OutcomeUnknown));
                (
                    "cancel: an interrupted non-replayable effect ends unknown",
                    Ok(()),
                )
            }
            (Phase::Absent, _) => {
                op.cancel = true;
                op.result = Some(CANCELLED);
                op.phase = Phase::Settled;
                ("cancel: a proven absence ends cancelled", Ok(()))
            }
            (Phase::Running | Phase::LookingUp | Phase::Lost | Phase::Interrupted, _) => {
                op.cancel = true;
                ("cancel: taken, the effect finishes first", Ok(()))
            }
        };
        op.note(transition);
        self.took(transition);
        Some(answer)
    }

    /// A person releases, with evidence of absence, the Lease `k`'s unknown outcome kept
    /// (F192): only a settled Operation whose outcome is unknown keeps one, until then.
    pub(super) fn resolve(&mut self, k: u8) -> Option<Result<(), Code>> {
        let op = self.ops.get_mut(&k)?;
        let kept = op.phase == Phase::Settled && op.cap.leased() && op.unknown() && !op.resolved;
        let (transition, answer) = if kept {
            op.resolved = true;
            (
                "resolve: a person releases the Lease an unknown kept",
                Ok(()),
            )
        } else {
            ("resolve: nothing kept, refused", Err(Code::Failed))
        };
        self.took(transition);
        Some(answer)
    }

    /// The daemon dies and starts again. With `ran`, every run in flight happened.
    pub(super) fn kill(&mut self, ran: bool) {
        let mut taken = Vec::new();
        for op in self.ops.values_mut() {
            let transition = match op.phase {
                Phase::Running if ran => {
                    op.performed += 1;
                    "kill: a run in flight happened and is interrupted"
                }
                Phase::Running => "kill: a run in flight is interrupted",
                Phase::LookingUp => "kill: a lookup in flight is interrupted",
                // Its effect is still open, so the restart looks it up as it would have.
                Phase::Lost => "kill: a lost answer stays to be looked up",
                // A proven absence is recorded, and no effect is open until the next run.
                Phase::Accepted | Phase::Absent | Phase::Interrupted | Phase::Settled => {
                    continue;
                }
            };
            op.restarts += 1;
            op.lost_lookup = op.phase == Phase::LookingUp;
            op.phase = Phase::Interrupted;
            taken.push(transition);
        }
        for transition in taken {
            self.took(transition);
        }
    }

    /// What the model says a client sees.
    pub(super) fn snapshot(&self) -> Snapshot {
        let operations = self
            .ops
            .iter()
            .map(|(k, op)| {
                let seen = Seen {
                    state: op.state(),
                    result: op.result,
                    performed: op.performed,
                };
                (*k, seen)
            })
            .collect();
        let leases = self
            .ops
            .iter()
            .filter(|(_, op)| op.holds_lease(&self.divergences))
            .map(|(k, op)| (machine(op.machine), holder(*k)))
            .collect();
        let in_flight = self
            .ops
            .iter()
            .filter_map(|(k, op)| match op.phase {
                Phase::Running => Some((*k, false)),
                Phase::LookingUp => Some((*k, true)),
                Phase::Accepted
                | Phase::Lost
                | Phase::Absent
                | Phase::Interrupted
                | Phase::Settled => None,
            })
            .collect();
        Snapshot {
            operations,
            leases,
            in_flight,
        }
    }
}
