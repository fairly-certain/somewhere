//! The thirteen invariants, declared once (development-loop-plan.md, "Phase 6: the invariant
//! standard"): the ten of `cli/internal/kernel/invariants.go` and the ownership design's three
//! durability invariants, by the names reports print.
//!
//! [`invariants!`] gives each its name, its [`Scope`] and its predicate. The predicate is
//! matched exhaustively from the scope, so an invariant of scope `Commit` or `Rest` without a
//! check, or of scope `World` with one, does not compile.
//!
//! - **Commit** reads the kernel's own state over the Operations one transaction touched, and
//!   is cheap enough to run after every commit. A debug build runs these in
//!   `Kernel::transact` after its absorb loop and panics with `invariant <name>: <detail>`; a
//!   kernel built with the `faults` feature and [`OnBreach::Report`](crate::faults::OnBreach)
//!   keeps the breach for [`Kernel::breaches`] in place of the panic. A release build has no
//!   check: the call is compiled only under `debug_assertions`.
//! - **Rest** reads the whole store, or the Views at an instant, which a commit does not have.
//!   [`check_all`] runs them, with the `Commit` invariants over every Operation, wherever a
//!   caller holds the kernel at rest: the scenario runner's every boundary and step.
//! - **World** needs the scenario's truth ledger or its driver's workers. The kernel names it
//!   and holds no predicate; `forge-scenario` holds one behind its own exhaustive match.
//! - **Step** is an action property over an Operation's record before an entry, the entry
//!   and the record after: what one transition may change. These are listed apart, in
//!   [`Invariant::STEPS`], so [`Invariant::ALL`] stays the thirteen invariants of a state.
//!   A debug build checks each step a committed transaction takes, as `Kernel::transact`
//!   absorbs it, and breaches as the `Commit` invariants do; opening a store checks no step.
//!   [`check_step`] runs them over any one step.
//!
//! Each predicate is the scenario runner's predicate moved, with its logic and its detail text
//! unchanged. Where one of the runner's functions checked several invariants in one pass, each
//! invariant's part is its own predicate here, reading the same entries in the same order.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;

use crate::cursor::Seq;
use crate::entry::{Entry, Unreadable};
use crate::id::OperationId;
use crate::kernel::Kernel;
use crate::operation::{Operation, fold};

mod journal;
mod ownership;
mod state;
mod step;

use journal::{
    compaction_preserves_records, intent_entry_before_effect_begun, no_effect_begun_after,
    one_operation_per, result_entry_before_published,
};
use ownership::{accepted_work_has_one_owner, unknown_retains_ownership};
use state::{every_wait_subject_indexed, exclusive_lease_single_holder, view_coverage_never_folds};
use step::{
    Step, an_ended_attempt_never_reopens, cancel_is_never_withdrawn, entries_fold_in_order,
    identity_never_changes, leases_leave_only_at_settle, owner_changes_only_at_a_reacquire,
    pinned_generations_never_fall, receipts_only_grow, restarts_never_fall,
    result_changes_only_by_result_or_reopen, settled_is_final,
};

/// Where an invariant is checked, by what its predicate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// The kernel's own state over the Operations a transaction touched: checked after every
    /// commit in a debug build, and by [`check_all`].
    Commit,
    /// The whole store, or the Views at an instant: checked by [`check_all`].
    Rest,
    /// The scenario's truth ledger: checked by `forge-scenario` alone.
    World,
    /// An action property over the state before, the entry and the state after.
    Step,
}

/// A kernel predicate: it reads `read` and adds each breach of its invariant to `out`.
type Predicate = fn(&Read<'_>, &mut Out<'_>);

/// An action property's predicate: it reads one step and adds each breach to `out`.
type StepPredicate = fn(&Step<'_>, &mut Out<'_>);

/// The invariants of a state, each with its scope, then after `@steps` the action
/// properties, each of scope `Step` and each with its step predicate: the syntax has no
/// place for a step without one.
macro_rules! invariants {
    (
        $($(#[$doc:meta])* $variant:ident = $name:literal, $scope:ident $(=> $check:path)?;)+
        @steps
        $($(#[$step_doc:meta])* $step:ident = $step_name:literal => $step_check:path;)+
    ) => {
        /// One of the invariants or action properties, by the name reports print.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Invariant {
            $($(#[$doc])* $variant,)+
            $($(#[$step_doc])* $step,)+
        }

        impl Invariant {
            /// Every invariant of a state: the Go list's ten in its order, then the durability
            /// three.
            pub const ALL: &'static [Invariant] = &[$(Invariant::$variant,)+];

            /// Every action property, each of scope `Step`.
            pub const STEPS: &'static [Invariant] = &[$(Invariant::$step,)+];

            /// The invariant's name, as reports and tests print it.
            pub fn name(self) -> &'static str {
                match self {
                    $(Invariant::$variant => $name,)+
                    $(Invariant::$step => $step_name,)+
                }
            }

            /// Where the invariant is checked.
            pub fn scope(self) -> Scope {
                match self {
                    $(Invariant::$variant => Scope::$scope,)+
                    $(Invariant::$step => Scope::Step,)+
                }
            }

            /// The kernel's predicate, which every invariant of scope `Commit` or `Rest` has
            /// and no other has.
            fn predicate(self) -> Option<Predicate> {
                match self {
                    $(Invariant::$variant => invariants!(@predicate $scope $($check)?),)+
                    $(Invariant::$step => None,)+
                }
            }

            /// The step predicate, which every action property has and no other has.
            fn step_predicate(self) -> Option<StepPredicate> {
                match self {
                    $(Invariant::$variant => None,)+
                    $(Invariant::$step => Some($step_check as StepPredicate),)+
                }
            }
        }
    };
    (@predicate Commit $check:path) => { Some($check as Predicate) };
    (@predicate Rest $check:path) => { Some($check as Predicate) };
    (@predicate World) => { None };
}

invariants! {
    /// No two accepted Operations share a parent (or a root principal), a key and a payload
    /// digest. Rest: it holds each journal's identity against every other journal's.
    OneOperationPer = "one_operation_per", Rest => one_operation_per;
    /// No `effect_begun` before its journal's intent entry, and every entry of the log is
    /// readable. Commit: it reads only the touched journals.
    IntentEntryBeforeEffectBegun = "intent_entry_before_effect_begun", Commit => intent_entry_before_effect_begun;
    /// No `published` before its journal's result entry. Commit: it reads only the touched
    /// journals.
    ResultEntryBeforePublished = "result_entry_before_published", Commit => result_entry_before_published;
    /// At most restart limit + 1 `effect_begun` entries in one run, not counting a begin under
    /// the same restart count after a handler's wait closed the run (F198). Commit: it reads
    /// only the touched journals.
    NoEffectBegunAfter = "no_effect_begun_after", Commit => no_effect_begun_after;
    /// One holder per resource, and no settled Operation holds a Lease, except the resource
    /// Leases an `outcome_unknown` keeps (fixtures decision 31). Commit: it reads the Lease
    /// table and the records in memory.
    ExclusiveLeaseSingleHolder = "exclusive_lease_single_holder", Commit => exclusive_lease_single_holder;
    /// Every unsatisfied subject of a waiting Operation has a wake index row. Commit: it reads
    /// the wake index and the touched records in memory.
    EveryWaitSubjectIndexed = "every_wait_subject_indexed", Commit => every_wait_subject_indexed;
    /// No keyed-latest View reports an unavailable source complete. Rest: it reads the Views
    /// at an instant, which a commit does not have.
    ViewCoverageNeverFolds = "view_coverage_never_folds", Rest => view_coverage_never_folds;
    /// For a write, the provider's effects equal the receipts that record one. World: it
    /// reads the provider's truth ledger.
    ProviderEffectsEqualReceipts = "provider_effects_equal_receipts", World;
    /// Every journal opens with accepted and intent, a resnapshot's base is consistent with
    /// what the journal keeps, and every View equals the View rebuilt from the log. Rest: it
    /// rebuilds every View from the whole log.
    CompactionPreservesRecords = "compaction_preserves_records", Rest => compaction_preserves_records;
    /// Every effect in flight holds its Operation's busy claim, and no worker the driver lost
    /// presents a current one. World: it reads the driver's lost workers.
    EffectsInFlightHoldBusyClaims = "effects_in_flight_hold_busy_claims", World;
    /// The provider performed an Operation's effect again only after a proven absence. World:
    /// it reads the provider's truth ledger.
    NoSecondEffectWithoutAbsence = "no_second_effect_without_absence", World;
    /// Every owned Operation names one owner that holds its resource, and the ownership View
    /// names each live owner (O4). Rest: it reads the ownership View at an instant.
    AcceptedWorkHasOneOwner = "accepted_work_has_one_owner", Rest => accepted_work_has_one_owner;
    /// An owned Operation that ended unknown keeps its owner holding the resource until a
    /// person resolves it, and the ownership View lists it (O4). Rest: it reads the ownership
    /// View at an instant.
    UnknownRetainsOwnership = "unknown_retains_ownership", Rest => unknown_retains_ownership;
    @steps
    /// What names the Operation and what it was asked never change: its id, principal,
    /// delegation, key, parent, capability, payload digest, effect class, acceptance instant
    /// and intent position. OperationFlow leaves `effect` unchanged in every action.
    IdentityNeverChanges = "identity_never_changes" => identity_never_changes;
    /// A settled Operation keeps its terminal state, except that a reopen returns one that
    /// ended `outcome_unknown` to `accepted`. OperationFlow's `Done` only stutters once
    /// settled; the reopen is the kernel's own (crate::owner).
    SettledIsFinal = "settled_is_final" => settled_is_final;
    /// The restart count never falls, and one step raises it by one at most.
    /// OperationFlow's `RecoverReplayable` is the one action that changes `restarts`, by one.
    RestartsNeverFall = "restarts_never_fall" => restarts_never_fall;
    /// The registry and daemon epoch Generations pinned never fall. The configuration,
    /// contract, resource and run registry ones are left out: an honest restart can move
    /// them back.
    PinnedGenerationsNeverFall = "pinned_generations_never_fall" => pinned_generations_never_fall;
    /// A requested cancel is never withdrawn. OperationFlow's cancel actions set `cancel` and
    /// no action clears it.
    CancelIsNeverWithdrawn = "cancel_is_never_withdrawn" => cancel_is_never_withdrawn;
    /// A held Lease leaves the record only at its `settled` entry. OperationFlow's `Settle` is
    /// the one action that clears `lease`.
    LeasesLeaveOnlyAtSettle = "leases_leave_only_at_settle" => leases_leave_only_at_settle;
    /// A recorded receipt is never changed or removed, and only a `receipt` entry adds one.
    ReceiptsOnlyGrow = "receipts_only_grow" => receipts_only_grow;
    /// A step folds its entry after the newest one before it, and the record names it the
    /// newest.
    EntriesFoldInOrder = "entries_fold_in_order" => entries_fold_in_order;
    /// The recorded result changes only to a `result` entry's own, or is cleared by a
    /// reopen. OperationFlow assigns `result` only in its result actions.
    ResultChangesOnlyByResultOrReopen = "result_changes_only_by_result_or_reopen" => result_changes_only_by_result_or_reopen;
    /// Once an Operation names the owner it acts under, it names another only at an
    /// `acquire` after a wait on a release or a reopen, and never none.
    OwnerChangesOnlyAtAReacquire = "owner_changes_only_at_a_reacquire" => owner_changes_only_at_a_reacquire;
    /// An interaction's attempt that was answered, expired or closed never opens again, and
    /// an answered one stays answered: only another attempt starts open.
    AnEndedAttemptNeverReopens = "an_ended_attempt_never_reopens" => an_ended_attempt_never_reopens;
}

/// One invariant that does not hold, with what breaks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breach {
    pub invariant: Invariant,
    pub detail: String,
}

impl fmt::Display for Breach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invariant {}: {}", self.invariant.name(), self.detail)
    }
}

/// What a rest check reads beside the kernel: the instant and the keyed-latest Views to read
/// at it.
#[derive(Debug, Clone)]
struct AtRest {
    now: Timestamp,
    views: Vec<String>,
}

/// What the predicates read: the kernel, and the journals of the Operations they check, each
/// folded once.
#[derive(Debug)]
pub struct Read<'a> {
    kernel: &'a Kernel,
    journals: Cow<'a, BTreeMap<OperationId, Vec<Entry>>>,
    folds: BTreeMap<OperationId, Result<Operation, Unreadable>>,
    /// The Operations checked, in the order the log first names them.
    order: Vec<OperationId>,
    /// The entries the log holds that this build cannot read, by position.
    unreadable: Vec<(Seq, Unreadable)>,
    rest: Option<AtRest>,
    /// Whether every Operation is read, at rest, or only those a transaction touched.
    whole: bool,
}

impl<'a> Read<'a> {
    /// The whole store, as the log holds it, at `now`, with the keyed-latest `views` to read
    /// for `view_coverage_never_folds`. A log that cannot be read is a breach of
    /// `compaction_preserves_records`, and nothing else is checked.
    pub fn at_rest(kernel: &'a Kernel, now: Timestamp, views: Vec<String>) -> Result<Self, Breach> {
        let logged = kernel
            .reader()
            .and_then(|r| r.after(Seq::ZERO, usize::MAX))
            .map_err(|e| Breach {
                invariant: Invariant::CompactionPreservesRecords,
                detail: format!("the log cannot be read: {e}"),
            })?;
        let mut journals: BTreeMap<OperationId, Vec<Entry>> = BTreeMap::new();
        let mut order = Vec::new();
        let mut unreadable = Vec::new();
        for l in logged {
            match l.entry {
                Ok(entry) => {
                    let journal = journals.entry(entry.operation).or_default();
                    if journal.is_empty() {
                        order.push(entry.operation);
                    }
                    journal.push(entry);
                }
                Err(e) => unreadable.push((l.cursor.seq, e)),
            }
        }
        Ok(Self::new(
            kernel,
            Cow::Owned(journals),
            order,
            unreadable,
            Some(AtRest { now, views }),
        ))
    }

    /// The Operations one transaction touched, read from the journals the kernel holds. A
    /// predicate judges only them, so a breach an earlier commit left on another Operation
    /// stops neither an open nor an unrelated commit; the rest check reads it. Each touched
    /// journal is read whole: no more than the fold that absorbing an entry already makes.
    #[cfg(debug_assertions)]
    fn at_commit(kernel: &'a Kernel, touched: Vec<OperationId>) -> Self {
        let all_in_memory = touched
            .iter()
            .all(|id| kernel.core.journals.contains_key(id));
        let journals = if all_in_memory {
            Cow::Borrowed(&kernel.core.journals)
        } else {
            let mut owned = BTreeMap::new();
            for &id in &touched {
                let entries = kernel.core.journal_of(id);
                if !entries.is_empty() {
                    owned.insert(id, entries.to_vec());
                }
            }
            Cow::Owned(owned)
        };
        Self::new(kernel, journals, touched, Vec::new(), None)
    }

    fn new(
        kernel: &'a Kernel,
        journals: Cow<'a, BTreeMap<OperationId, Vec<Entry>>>,
        order: Vec<OperationId>,
        unreadable: Vec<(Seq, Unreadable)>,
        rest: Option<AtRest>,
    ) -> Self {
        let folds = order
            .iter()
            .filter_map(|id| Some((*id, fold(journals.get(id)?))))
            .collect();
        Read {
            kernel,
            journals,
            folds,
            order,
            unreadable,
            whole: rest.is_some(),
            rest,
        }
    }

    /// The Operations read, in the order the log first names them.
    pub fn operations(&self) -> &[OperationId] {
        &self.order
    }

    /// One Operation's journal as read.
    pub fn journal(&self, id: OperationId) -> &[Entry] {
        self.journals.get(&id).map_or(&[], Vec::as_slice)
    }

    /// Whether the read holds a journal of `id`.
    pub fn holds(&self, id: OperationId) -> bool {
        self.journals.contains_key(&id)
    }

    /// One Operation's journal folded, or why it cannot be.
    pub fn folded(&self, id: OperationId) -> Option<&Result<Operation, Unreadable>> {
        self.folds.get(&id)
    }

    /// Each Operation read, with its journal and its fold.
    fn each(
        &self,
    ) -> impl Iterator<Item = (OperationId, &[Entry], &Result<Operation, Unreadable>)> {
        self.order
            .iter()
            .filter_map(|id| Some((*id, self.journals.get(id)?.as_slice(), self.folds.get(id)?)))
    }
}

/// Where a predicate adds the breaches of its invariant.
struct Out<'o> {
    invariant: Invariant,
    breaches: &'o mut Vec<Breach>,
}

impl Out<'_> {
    fn fail(&mut self, detail: impl Into<String>) {
        self.breaches.push(Breach {
            invariant: self.invariant,
            detail: detail.into(),
        });
    }
}

/// Every invariant of scope `Commit` or `Rest` over `read`, in [`Invariant::ALL`]'s order.
pub fn check_all(read: &Read<'_>) -> Vec<Breach> {
    check(read, |scope| matches!(scope, Scope::Commit | Scope::Rest))
}

fn check(read: &Read<'_>, scoped: impl Fn(Scope) -> bool) -> Vec<Breach> {
    let mut breaches = Vec::new();
    for invariant in Invariant::ALL.iter().copied().filter(|i| scoped(i.scope())) {
        if let Some(predicate) = invariant.predicate() {
            predicate(
                read,
                &mut Out {
                    invariant,
                    breaches: &mut breaches,
                },
            );
        }
    }
    breaches
}

/// Every action property over one step of one Operation: its record `before` an entry, the
/// `entry`, and its record `after`, in [`Invariant::STEPS`]' order. A debug kernel runs it
/// on each step a committed transaction takes.
pub fn check_step(before: &Operation, entry: &Entry, after: &Operation) -> Vec<Breach> {
    let step = Step {
        before,
        entry,
        after,
    };
    let mut breaches = Vec::new();
    for invariant in Invariant::STEPS.iter().copied() {
        if let Some(predicate) = invariant.step_predicate() {
            predicate(
                &step,
                &mut Out {
                    invariant,
                    breaches: &mut breaches,
                },
            );
        }
    }
    breaches
}

/// Panics with `invariant <name>: <detail>`, a line for each breach, when there is one.
#[cfg(any(debug_assertions, test))]
fn panic_on(breaches: &[Breach]) {
    if !breaches.is_empty() {
        let lines: Vec<String> = breaches.iter().map(ToString::to_string).collect();
        panic!("{}", lines.join("\n"));
    }
}

/// The `Commit` invariants over the Operations one transaction touched, each named once, in
/// the order the transaction first names them.
#[cfg(debug_assertions)]
pub(crate) fn at_commit(kernel: &Kernel, touched: &[OperationId]) -> Vec<Breach> {
    let mut order = Vec::new();
    for id in touched {
        if !order.contains(id) {
            order.push(*id);
        }
    }
    check(&Read::at_commit(kernel, order), |scope| {
        scope == Scope::Commit
    })
}

impl Kernel {
    /// Runs the `Commit` invariants over the Operations a committed transaction touched,
    /// after the breaches of the action properties its `steps` took, and panics with
    /// `invariant <name>: <detail>`, a line for each breach, or keeps every breach under
    /// [`OnBreach::Report`](crate::faults::OnBreach::Report). Only a debug build has it.
    #[cfg(debug_assertions)]
    pub(crate) fn commit_checked(&mut self, steps: Steps) {
        let mut breaches = steps.breaches;
        breaches.extend(at_commit(self, &steps.touched));
        #[cfg(feature = "faults")]
        if self.core.config.faults.on_breach == crate::faults::OnBreach::Report {
            let kept = &mut self.core.breaches;
            for breach in breaches {
                if !kept.seen.contains(&breach) {
                    kept.seen.push(breach);
                }
            }
            return;
        }
        panic_on(&breaches);
    }

    /// The distinct breaches of a `Commit` invariant or an action property this kernel kept
    /// under [`OnBreach::Report`](crate::faults::OnBreach::Report), in the order first seen. A
    /// release build checks nothing and keeps none.
    #[cfg(feature = "faults")]
    pub fn breaches(&self) -> &[Breach] {
        &self.core.breaches.seen
    }

    /// The kept breaches not taken before, in the order first seen. A breach seen again is
    /// not kept again, so each is taken once.
    #[cfg(feature = "faults")]
    pub fn take_breaches(&mut self) -> Vec<Breach> {
        let kept = &mut self.core.breaches;
        let taken = kept.seen.get(kept.taken..).unwrap_or_default().to_vec();
        kept.taken = kept.seen.len();
        taken
    }
}

/// The steps one committed transaction takes as the kernel absorbs it, entry by entry: the
/// Operations it touched, and the breaches of the action properties so far. Only a debug
/// build has it.
#[cfg(debug_assertions)]
pub(crate) struct Steps {
    touched: Vec<OperationId>,
    /// The record before the entry being absorbed, a copy, with the entry.
    taking: Option<(Operation, Entry)>,
    breaches: Vec<Breach>,
}

#[cfg(debug_assertions)]
impl Steps {
    pub(crate) fn new(committed: &[(crate::cursor::Cursor, Entry)]) -> Self {
        Steps {
            touched: committed.iter().map(|(_, e)| e.operation).collect(),
            taking: None,
            breaches: Vec::new(),
        }
    }

    /// Copies the record `entry`'s Operation holds before the kernel absorbs it. A step from
    /// no readable record is not checked: the Operation's first two entries make it, and
    /// the `Commit` invariants judge an unreadable journal.
    pub(crate) fn before(&mut self, core: &crate::kernel::Core, entry: &Entry) {
        self.taking = core
            .operation_of(entry.operation)
            .map(|before| (before.clone(), entry.clone()));
    }

    /// Checks the step the kernel just absorbed, to the record it holds now, if any.
    pub(crate) fn after(&mut self, core: &crate::kernel::Core) {
        if let Some((before, entry)) = self.taking.take()
            && let Some(after) = core.records.get(&entry.operation)
        {
            self.breaches.extend(check_step(&before, &entry, after));
        }
    }
}

/// The distinct breaches a kernel kept under `OnBreach::Report`, and how many were taken.
#[cfg(feature = "faults")]
#[derive(Debug, Default)]
pub(crate) struct Kept {
    seen: Vec<Breach>,
    taken: usize,
}
