//! The ten kernel invariants, by the names `cli/internal/kernel/invariants.go` gives them,
//! and the ownership design's three durability invariants. The runner checks
//! all thirteen on every daemon after every step and at rest, whatever a file lists. They
//! read each daemon through its kernel's read-only views and its store, and the invariants
//! about effects read the fake provider's truth ledger, never the kernel's receipts alone.
//!
//! The kernel declares all thirteen ([`sw_kernel::invariant`]) and holds the predicate of
//! each that reads only its own state; [`sw_kernel::invariant::check_all`] runs them. The
//! three of scope `World`, which read the truth ledger or the driver's lost workers, are
//! checked here, behind [`world`]'s exhaustive match.
//!
//! - `one_operation_per`: no two accepted Operations share a parent (or a root principal),
//!   a key and a payload digest.
//! - `intent_entry_before_effect_begun` and `result_entry_before_published`, per journal.
//! - `no_effect_begun_after`: at most restart limit + 1 `effect_begun` entries in one run,
//!   not counting a begin under the same restart count after a handler's wait closed the run.
//! - `exclusive_lease_single_holder`: one holder per resource, and no settled Operation
//!   holds a Lease, except the resource Leases an `outcome_unknown` keeps (fixtures
//!   decision 31: an unknown outcome retains its resource).
//! - `every_wait_subject_indexed`: every unsatisfied subject of a waiting Operation has a
//!   wake index row.
//! - `view_coverage_never_folds`: no keyed-latest View reports an unavailable source
//!   complete, so empty, unavailable, stale and incomplete stay four facts.
//! - `provider_effects_equal_receipts`: for a write, the ledger's effects equal the
//!   receipts that record one, or exceed them by one while it is in flight or when its
//!   result names its last `effect_begun`. A read's receipt records what was read, not an
//!   effect, so reads are not counted.
//! - `compaction_preserves_records`: every journal opens with accepted and intent, a
//!   resnapshot's base is consistent with what the journal keeps, and every View equals
//!   the View rebuilt from the log.
//! - `effects_in_flight_hold_busy_claims`: every effect in flight holds its Operation's
//!   busy claim, unfenced, at the fence it presents, and its Operation has not settled;
//!   and no worker the driver lost still presents a busy claim that is current. The world
//!   also checks this when the kernel hands it a resumed run, since a crash loop can begin
//!   and end within one step, and reports what it saw with the next check.
//! - `no_second_effect_without_absence` (durability/ownership-and-reconciliation.md): the
//!   provider's truth ledger holds at most one more effect for an Operation than the
//!   Operation's receipts that record a proven absence: disposition `absent` with the
//!   provider revision it rests on in the receipt's `observation`. The proof is read from
//!   the journal, not from the kernel's types, and an `absent` receipt without one fails
//!   the check whatever the ledger holds.
//!
//! - `accepted_work_has_one_owner` (O4): every Operation that names an owner names an owner
//!   Operation; every Operation whose capability declares an owned Lease and that took its
//!   Leases names one; no two unsettled owners name one resource, and no owner names it by
//!   another spelling than the daemon's Views do (F44); every unsettled owner holds
//!   its resource's Lease in owner mode; and every sub-Lease is under a Lease an owner holds.
//! - `unknown_retains_ownership` (O4): every owned Operation that ended with its outcome
//!   unknown has its owner still unsettled and holding the resource, unless a person's
//!   `kernel.resource.resolve.v1` on the owner recorded the evidence for its release.

use std::fmt;

use sw_kernel::faults::{Faults, OnBreach, Planted};
use sw_kernel::invariant::{Breach, Read, check_all};
use sw_kernel::{
    Admitted, Body, DispositionKind, EffectClass, EntryKind, Kernel, OperationId, ResourceKind,
    ViewRequest,
};

use crate::world::{Node, VIEWS};
use sw_provider_fake::{EffectFilter, TruthLedger};

/// The thirteen invariants, as the kernel declares them.
pub use sw_kernel::invariant::Invariant;

/// What a problem breaks: one of the thirteen invariants, or a statechart model's rule
/// ([`crate::statechart`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Invariant(Invariant),
    Rule(crate::statechart::Rule),
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Check::Invariant(i) => f.write_str(i.name()),
            Check::Rule(r) => write!(f, "{r}"),
        }
    }
}

/// One invariant or rule that does not hold on one daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub check: Check,
    pub daemon: String,
    pub detail: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.daemon, self.check, self.detail)
    }
}

impl From<crate::statechart::Violation> for Problem {
    fn from(v: crate::statechart::Violation) -> Self {
        let mut detail = String::new();
        if let Some(op) = v.operation {
            detail.push_str(&format!("{op}"));
        }
        if let Some(seq) = v.seq {
            detail.push_str(&format!(" at entry {seq}"));
        }
        if !detail.is_empty() {
            detail.push_str(": ");
        }
        detail.push_str(&v.detail);
        Problem {
            check: Check::Rule(v.rule),
            daemon: v.daemon,
            detail,
        }
    }
}

/// Every invariant on every daemon whose kernel is open, with what the world saw since
/// the last check.
pub fn check(nodes: &mut [Node], now: jiff::Timestamp) -> Vec<Problem> {
    let mut problems = Vec::new();
    for node in nodes {
        problems.append(&mut node.observed);
        // What a kernel with a bug planted kept at its commits since the last check
        // (sw_kernel::faults::OnBreach::Report), under the invariant's name.
        let kept = node.kernel.as_mut().map(Kernel::take_breaches);
        for breach in kept.into_iter().flatten() {
            problems.push(Problem {
                check: Check::Invariant(breach.invariant),
                daemon: node.alias.clone(),
                detail: format!("at a commit: {}", breach.detail),
            });
        }
        if let Some(kernel) = &node.kernel {
            problems.extend(check_daemon(node, kernel, now));
        }
    }
    problems
}

/// The faults of a kernel the world opens with `planted`. A debug kernel panics at a commit
/// that breaks a `Commit` invariant, unless a bug is planted: a planted bug may break one at
/// the transaction it plants, and its run reads the breach from its report at rest, as it did
/// before the kernel checked at commit.
pub(crate) fn planted(planted: Planted) -> Faults {
    Faults {
        planted,
        on_breach: if planted == Planted::default() {
            OnBreach::Panic
        } else {
            OnBreach::Report
        },
        ..Faults::default()
    }
}

struct Checker<'a> {
    daemon: &'a str,
    problems: Vec<Problem>,
}

impl Checker<'_> {
    fn fail(&mut self, invariant: Invariant, detail: impl Into<String>) {
        self.problems.push(Problem {
            check: Check::Invariant(invariant),
            daemon: self.daemon.to_owned(),
            detail: detail.into(),
        });
    }

    fn breach(&mut self, breach: Breach) {
        self.fail(breach.invariant, breach.detail);
    }
}

/// What a `World` predicate reads: the kernel's read of the daemon at rest, the daemon's
/// node and the truth ledger of its providers.
struct WorldRead<'a> {
    read: &'a Read<'a>,
    node: &'a Node,
    kernel: &'a Kernel,
    ledger: &'a TruthLedger,
}

/// The predicate of each invariant of scope `World`, which the kernel names and does not
/// hold; `None` for every other invariant, whose predicate the kernel holds. The match names
/// every invariant, so a new one is placed here before it compiles.
fn world(invariant: Invariant) -> Option<fn(&WorldRead<'_>, &mut Checker<'_>)> {
    match invariant {
        Invariant::ProviderEffectsEqualReceipts => Some(provider_effects_equal_receipts),
        Invariant::EffectsInFlightHoldBusyClaims => Some(busy_rule),
        Invariant::NoSecondEffectWithoutAbsence => Some(no_second_effect_without_absence),
        Invariant::OneOperationPer
        | Invariant::IntentEntryBeforeEffectBegun
        | Invariant::ResultEntryBeforePublished
        | Invariant::NoEffectBegunAfter
        | Invariant::ExclusiveLeaseSingleHolder
        | Invariant::EveryWaitSubjectIndexed
        | Invariant::ViewCoverageNeverFolds
        | Invariant::CompactionPreservesRecords
        | Invariant::AcceptedWorkHasOneOwner
        | Invariant::UnknownRetainsOwnership
        | Invariant::IdentityNeverChanges
        | Invariant::SettledIsFinal
        | Invariant::RestartsNeverFall
        | Invariant::PinnedGenerationsNeverFall
        | Invariant::CancelIsNeverWithdrawn
        | Invariant::LeasesLeaveOnlyAtSettle
        | Invariant::ReceiptsOnlyGrow
        | Invariant::EntriesFoldInOrder
        | Invariant::ResultChangesOnlyByResultOrReopen
        | Invariant::OwnerChangesOnlyAtAReacquire
        | Invariant::AnEndedAttemptNeverReopens => None,
    }
}

fn check_daemon(node: &Node, kernel: &Kernel, now: jiff::Timestamp) -> Vec<Problem> {
    let mut c = Checker {
        daemon: &node.alias,
        problems: Vec::new(),
    };
    // A setup's own folds are read when the daemon folds them.
    let optional = [crate::namespace::READS, crate::namespace::VIEW];
    let folded = optional.into_iter().filter(|v| {
        kernel
            .view(
                ViewRequest {
                    view: (*v).to_owned(),
                    ..ViewRequest::default()
                },
                now,
            )
            .is_ok()
    });
    let views = VIEWS
        .iter()
        .copied()
        .chain(folded)
        .map(str::to_owned)
        .collect();
    let read = match Read::at_rest(kernel, now, views) {
        Ok(read) => read,
        Err(breach) => {
            c.breach(breach);
            return c.problems;
        }
    };
    for breach in check_all(&read) {
        c.breach(breach);
    }
    let ledger = node.ledger();
    let world_read = WorldRead {
        read: &read,
        node,
        kernel,
        ledger: &ledger,
    };
    for invariant in Invariant::ALL.iter().copied() {
        if let Some(predicate) = world(invariant) {
            predicate(&world_read, &mut c);
        }
    }
    c.problems
}

/// `provider_effects_equal_receipts`: each Operation against the ledger, and no effect the
/// ledger holds for an Operation no journal holds.
fn provider_effects_equal_receipts(w: &WorldRead<'_>, c: &mut Checker<'_>) {
    for id in w.read.operations() {
        effects_rule(c, w.read, *id, w.ledger);
    }
    for effect in w.ledger.effects() {
        if !w.read.holds(effect.attempt.operation) {
            c.fail(
                Invariant::ProviderEffectsEqualReceipts,
                format!(
                    "the provider performed {} for {}, which no journal holds",
                    effect.action, effect.attempt.operation
                ),
            );
        }
    }
}

/// `no_second_effect_without_absence`: each Operation against the ledger.
fn no_second_effect_without_absence(w: &WorldRead<'_>, c: &mut Checker<'_>) {
    for id in w.read.operations() {
        absence_rule(c, w.read, *id, w.ledger);
    }
}

/// `provider_effects_equal_receipts` for one Operation against the ledger.
fn effects_rule(c: &mut Checker<'_>, read: &Read<'_>, id: OperationId, ledger: &TruthLedger) {
    let Some(Ok(record)) = read.folded(id) else {
        return;
    };
    if record.effect == EffectClass::RepeatableRead {
        return;
    }
    let effects = ledger.count(&EffectFilter {
        operation: Some(id),
        action: None,
    });
    // A reconciliation's pending, absent or unknown answer records an observation, not an
    // effect.
    let receipts = record
        .receipts
        .iter()
        .filter(|r| matches!(r.disposition, None | Some(DispositionKind::Completed)))
        .count();
    let unknown_last = record
        .result
        .as_ref()
        .and_then(|r| r.last_entry)
        .is_some_and(|e| e.kind == EntryKind::EffectBegun);
    let within = effects >= receipts && effects <= receipts + 1;
    let detail = match (record.settled(), unknown_last) {
        (true, true) if !within => Some("ended after its last effect_begun with"),
        (true, false) if effects != receipts => Some("settled with"),
        (false, _) if !within => Some("in flight with"),
        _ => None,
    };
    if let Some(detail) = detail {
        c.fail(
            Invariant::ProviderEffectsEqualReceipts,
            format!(
                "{id} ({}) {detail} {effects} provider effects and {receipts} receipts",
                record.capability
            ),
        );
    }
}

/// `no_second_effect_without_absence` for one Operation against the ledger: whatever
/// kills, restarts and retries happened, the provider performed an Operation's effect again
/// only after a proven absence of the one before.
fn absence_rule(c: &mut Checker<'_>, read: &Read<'_>, id: OperationId, ledger: &TruthLedger) {
    let Some(Ok(record)) = read.folded(id) else {
        return;
    };
    let effects = ledger.count(&EffectFilter {
        operation: Some(id),
        action: None,
    });
    let unproven = record
        .receipts
        .iter()
        .filter(|r| r.disposition == Some(DispositionKind::Absent) && !r.proves_absence())
        .count();
    if unproven > 0 {
        c.fail(
            Invariant::NoSecondEffectWithoutAbsence,
            format!(
                "{id} ({}): {unproven} absent receipts name no provider revision",
                record.capability
            ),
        );
    }
    // A person's retry under the original attempt names their evidence that the effect
    // did not happen, recorded on the owner, and counts as one proven absence.
    let retries = read
        .journal(id)
        .iter()
        .filter(|e| {
            matches!(
                e.body,
                Body::Admitted(Admitted::Reopen {
                    resolution: sw_kernel::Resolution::RetryUnderOriginalAttempt,
                    ..
                })
            )
        })
        .count();
    let absences = record
        .receipts
        .iter()
        .filter(|r| r.proves_absence())
        .count()
        + retries;
    if effects > absences + 1 {
        c.fail(
            Invariant::NoSecondEffectWithoutAbsence,
            format!(
                "{id} ({}): the provider performed {effects} effects after {absences} proven absences",
                record.capability
            ),
        );
    }
}

/// `effects_in_flight_hold_busy_claims`.
fn busy_rule(w: &WorldRead<'_>, c: &mut Checker<'_>) {
    let (node, kernel) = (w.node, w.kernel);
    let current = |op: OperationId| {
        kernel
            .leases()
            .holder(ResourceKind::Busy, &op.to_string())
            .filter(|l| !l.fenced)
            .map(|l| l.fence)
    };
    let mut in_flight = Vec::new();
    for request in kernel.in_flight() {
        let op = request.attempt.operation;
        in_flight.push(request.attempt);
        match current(op) {
            None => c.fail(
                Invariant::EffectsInFlightHoldBusyClaims,
                format!("{op} runs without its busy claim"),
            ),
            Some(fence) if fence != request.attempt.fence => c.fail(
                Invariant::EffectsInFlightHoldBusyClaims,
                format!(
                    "{op} runs at fence {}; its busy claim is at fence {fence}",
                    request.attempt.fence
                ),
            ),
            Some(_) => {}
        }
        if kernel.operation(op).is_some_and(|r| r.settled()) {
            c.fail(
                Invariant::EffectsInFlightHoldBusyClaims,
                format!("settled Operation {op} still has a run in flight"),
            );
        }
    }
    // A worker whose run the kernel no longer has in flight, lost or abandoned, must not
    // present a busy claim that is still current: its Operation's next run would share it.
    for worker in node
        .lost
        .iter()
        .chain(node.workers.iter().map(|w| &w.request))
    {
        let op = worker.attempt.operation;
        if in_flight.contains(&worker.attempt) {
            continue;
        }
        if current(op) == Some(worker.attempt.fence) {
            c.fail(
                Invariant::EffectsInFlightHoldBusyClaims,
                format!(
                    "a worker the kernel lost for {op} still presents the current busy claim at fence {}",
                    worker.attempt.fence
                ),
            );
        }
    }
}

#[cfg(test)]
mod planted;

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel::invariant::Scope;

    /// The scenario holds a predicate for exactly the invariants the kernel scopes to the
    /// world, and the kernel holds one for every other.
    #[test]
    fn the_world_holds_the_predicates_the_kernel_does_not() {
        for invariant in Invariant::ALL.iter().copied() {
            assert_eq!(
                world(invariant).is_some(),
                invariant.scope() == Scope::World,
                "{}",
                invariant.name()
            );
        }
    }
}
