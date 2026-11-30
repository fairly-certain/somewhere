//! Operation record and fold state types (re-exported by `crate::operation`).

use jiff::Timestamp;
use serde_json::Value;
use sw_digest::{Digest, Payload};

use crate::attempt::{RestartCount, RestartLimit};
use crate::context::ContextId;
use crate::cursor::Seq;
use crate::entry::{ChildRef, EntryRef, ReceiptRecorded, ResultRecorded};
use crate::generation::Generations;
use crate::id::{DecisionId, LeaseId, OperationId};
use crate::interaction::Interaction;
use crate::interaction::InteractionState;
use crate::principal::{CapabilityName, Delegation, IntentKey, Principal};
use crate::state::{EffectClass, OperationState, Retention, WaitPolicy, WaitSubject};

/// One subject of a wait and whether it has happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectState {
    pub subject: WaitSubject,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): one subject enum: Pending, Satisfied, Failed
    pub satisfied: bool,
    /// It settled as a failure, which wakes a `fail_fast` wait.
    pub failed: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one subject enum: Pending, Satisfied, Failed
}

/// What a waiting Operation waits on.
#[derive(Debug, Clone, PartialEq)]
pub struct Waiting {
    pub subjects: Vec<SubjectState>,
    pub policy: WaitPolicy,
    /// The earliest `time:` subject, for display. Never a timer.
    pub until: Option<Timestamp>,
    /// The ask a wait on a Decision's attempt waits for, as the Decision raised it.
    pub ask: Option<Value>,
    /// The interaction a handler raised, which the wait's attempt answers.
    pub interaction: Option<Interaction>,
    /// The open attempt's deadline, for an interaction.
    pub deadline: Option<Timestamp>,
    /// When the wait was recorded.
    pub since: Timestamp,
    /// Why the handler waits on its first subject.
    pub purpose: Option<String>,
}

impl Waiting {
    /// Whether the policy is satisfied over the subjects.
    pub fn woken(&self) -> bool {
        let any = self.subjects.iter().any(|s| s.satisfied);
        let all = self.subjects.iter().all(|s| s.satisfied);
        match self.policy {
            WaitPolicy::Any => any,
            WaitPolicy::AllSettled => all,
            WaitPolicy::FailFast => all || self.subjects.iter().any(|s| s.failed),
        }
    }
}

/// A progress report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Progress {
    pub stage: String,
    pub completed: u32,
    pub total: u32,
}

/// A steer or queue admitted and not yet applied.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub key: IntentKey,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a steer or a queue, two kinds and no third
    pub queue: bool,
    pub arguments: Value,
}

/// Where an Operation stands in taking the Leases it declares: a waiter's side of a Lease's
/// lifecycle. `Taken` holds every Lease it declares, or declares none. A held resource whose
/// declaration waits records the Operation `Waiting` on the holder's release, with no Lease
/// of its own; the release's event makes it `Released`, and the next step takes its Leases
/// in an `acquire` entry (back to `Taken`) or waits again on whoever holds the resource now.
///
/// `Lapsed` is an Operation a person's resolution reopened after it ended unknown: its
/// Leases went when it settled, and its next step takes them again as `Released` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquisition {
    Taken,
    Waiting(LeaseId),
    Released(LeaseId),
    WaitingBorrower(OperationId),
    BorrowerSettled(OperationId),
    Lapsed,
}

/// The Operation record.
#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    pub id: OperationId,
    pub principal: Principal,
    pub delegation: Option<Delegation>,
    pub key: IntentKey,
    pub parent: Option<OperationId>,
    pub capability: CapabilityName,
    pub payload_digest: Digest<Payload>,
    /// The Context this Operation runs in (`"default"` for legacy stores and default Intents).
    pub context: ContextId,
    pub effect: EffectClass,
    pub arguments: Value,
    pub pinned: Generations,
    pub decisions: Vec<DecisionId>,
    pub state: OperationState,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): a Cancelling stage of the Operation state
    pub cancel_requested: bool,
    pub waiting: Option<Waiting>,
    pub restarts: RestartCount,
    /// Restarts accumulated during the current run (resets to zero after every `Result` on a
    /// recurring read so eternal schedules fault only on consecutive interrupted reads, not
    /// cumulative lifetime daemon restarts).
    pub(crate) run_restarts: RestartCount,
    pub restart_limit: RestartLimit,
    pub children: Vec<ChildRef>,
    /// The Leases this Operation holds now.
    pub leases: Vec<LeaseId>,
    /// Unfenced ancestor Leases borrowed by this Operation; never released when it settles.
    pub borrowed_leases: Vec<LeaseId>,
    pub compensation: Option<OperationId>,
    pub retention: Retention,
    pub expires: Option<Timestamp>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): fixed when the intent is accepted
    pub background: bool,
    pub progress: Option<Progress>,
    pub pending: Vec<Pending>,
    pub result: Option<ResultRecorded>,
    pub receipts: Vec<ReceiptRecorded>,
    pub published: Vec<String>,
    /// Results recorded: more than one only for a `latest_only` recurring read.
    pub runs: u64,
    /// Results that differed from the one before them.
    pub changes: u64,
    /// The result entry holding the current result.
    pub result_seq: Option<Seq>,
    /// The result entry holding the previous distinct result.
    pub previous: Option<Seq>,
    pub accepted_at: Timestamp,
    /// The `intent` entry's position: acceptance is one write.
    pub cursor: Seq,
    /// The newest entry folded.
    pub last: EntryRef,
    /// Highest journal sequence number folded into this Operation (`Seq::ZERO` before folding).
    pub last_seq: Seq,
    /// Whether an effect began and no receipt or result followed it yet. A wait on a
    /// person closes the run, and its wake opens it again: the handler continues.
    pub effect_open: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one run enum: Closed, EffectOpen, Awaiting
    /// The handler answered that it waits on a subject, such as the next read of a
    /// recurring Operation: its run closed, and once the wait wakes the effect runs again.
    /// A lookup's answer after it clears it: the answer decides what runs next (F199).
    pub awaiting: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one run enum: Closed, EffectOpen, Awaiting
    pub notes: u32,
    /// The latest interaction a handler raised and what became of it.
    pub interaction: Option<InteractionState>,
    /// The highest attempt the Operation has waited on, an ask's included, so every
    /// attempt has its own key.
    pub attempts: u32,
    /// A recurring Operation's schedule, and when it reads next.
    pub schedule: Option<crate::schedule::ScheduleState>,
    /// Where the Operation stands in taking the Leases it declares.
    pub acquisition: Acquisition,
    /// The owner Operation it acts under through a sub-Lease, once it took its Leases
    /// (ownership design, decision 1). The ownership ledger is the fold of owners with the
    /// Operations that name them.
    pub owner: Option<OperationId>,
    /// The resolution that reopened it after it ended unknown, until its next run or lookup
    /// answers (crate::owner::Resolution): what its next step begins.
    pub reopened: Option<crate::owner::Resolution>,
    /// Optional causal lineage recorded when an automated trigger submitted this Operation.
    pub cause: Option<crate::CausalLineage>,
    /// Number of journal entries folded into this Operation record.
    pub entry_count: u32,
}

impl Operation {
    /// Whether the Operation has settled.
    pub fn settled(&self) -> bool {
        self.state.is_settled()
    }

    /// Whether its result says its outcome is unknown, by its effect class
    /// ([`ResultRecorded::outcome_unknown_of`]).
    pub fn outcome_unknown(&self) -> bool {
        self.result
            .as_ref()
            .is_some_and(|r| r.outcome_unknown_of(self.effect))
    }

    /// Deterministic `fault_signature` for a failed, faulted, or `outcome_unknown` Operation,
    /// computed canonically over `(capability, reason, stage, resource_generation)`.
    pub fn fault_signature(&self) -> Option<String> {
        let is_fault = self.outcome_unknown()
            || self.result.as_ref().is_some_and(|r| {
                matches!(
                    r.state,
                    crate::state::TerminalKind::Failed
                        | crate::state::TerminalKind::Faulted
                        | crate::state::TerminalKind::OutcomeUnknown
                )
            });
        if !is_fault {
            return None;
        }
        let fallback = if self.outcome_unknown() {
            crate::reason::SW_OUTCOME_UNKNOWN
        } else {
            crate::reason::SW_EFFECT_FAILED
        };
        let reason = self
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map_or(&fallback, |e| &e.reason);
        let stage = self
            .progress
            .as_ref()
            .map(|p| p.stage.as_str())
            .or_else(|| {
                self.result
                    .as_ref()
                    .and_then(|r| r.last_entry.map(|e| e.kind.as_str()))
            })
            .unwrap_or_else(|| self.state.as_str());
        Some(crate::fault_signature(
            &self.capability,
            reason,
            stage,
            self.pinned.resource,
        ))
    }
}

/// Whether an Operation's effect has begun, as the fold reads its journal. The transitions:
///
/// - `Not` until one of the entries below.
/// - `Not` to `Resumed` when a `resume` is admitted before any effect began. A restored
///   copy's write may have begun in the original after the backup, so its establishment
///   resumes it, and a lookup's answer may follow with no `effect_begun` before it.
/// - Any state to `Begun` at an `effect_begun`, or from a resnapshot's base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectStart {
    Not,
    Resumed,
    Begun,
}
