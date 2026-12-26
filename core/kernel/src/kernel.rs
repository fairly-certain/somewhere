//! The kernel's interface to its driver (rust-workspace.md, "The kernel's interface to its
//! driver"): open, submit, deliver, effect_done, step, next_wake and view. One thread owns
//! the [`Kernel`]: it is `Send` but not `Sync`. Time and IDs are arguments, so the scenario
//! runner's manual clock and `forged`'s system clock drive the same code.
//!
//! Every call that writes runs in one `Txn<Full>`. The kernel's memory, the folded records,
//! the key index, the wake index and the tail, takes a committed entry only after its
//! transaction commits; a refusal rolls the whole transaction back, and the Lease table and
//! the buckets, which change inside it, are read again from the store.

mod composite_drive;
mod delivery;
mod idle;
mod queries;
mod submit_batch;
#[cfg(test)]
mod submit_batch_tests;

pub(crate) use submit_batch::submit;

use composite_drive::{CompositeStep, dispatch_planned, live_composite, reattach, step_composite};
pub(crate) use composite_drive::{PlanStep, dispatch_children, plan_step};
pub(crate) use delivery::operation_intents_layer;
use delivery::{decide_delivery, deliver, delivered};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_digest::{Digest, Fold, Policy as PolicyKind};
use sw_store::{Full, Opening, Store, StoreError, Txn};

use crate::attempt::Attempt;
use crate::attempt::RestartCount;
use crate::bucket::{Buckets, Rate};
use crate::catalogue::CATALOGUE;
use crate::context::ContextId;
use crate::cursor::{Cursor, Epoch, Seq};
use crate::effect::{EffectDone, EffectOutcome, EffectRequest};
use crate::entry::{
    Admitted, Body, DispositionKind, Entry, EntryKind, EntryRef, NewEntry, ObservedAttempt,
};
use crate::error::{Code, KernelError, Refusal};
use crate::fold::{Budget, Coverage, CoverageStatus, Freshness, KeyedLatest, ViewPage, cut};
use crate::id::{DaemonId, DecisionId, Id, IdSource, OperationId, Prefix};
use crate::intent::{Intent, OperationIntent, Scope};
use crate::lease::{LeaseTable, Mode};
use crate::lifetime;
use crate::log::{LogReader, LogWriter, Tail, int};
use crate::operation::{Operation, fold};
use crate::pipeline::{self, Begin, Conclusion, Reconciled, Running, recovery};
use crate::policy::{Ask, Decision, ModuleFacts, Policy, Question};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::Registry;
use crate::resource::Resources;
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};

/// Supplies facts to a question at Decide. A module supplies facts only; it cannot replace
/// the evaluation.
pub trait FactSource: Send {
    fn facts(&self, question: &Question) -> Option<ModuleFacts>;
}

/// A principal's admission budget: a bucket per principal, so an agent's Intents never
/// starve a person's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdmissionBudget {
    pub capacity: u32,
    pub refill: Rate,
}

pub use sw_kernel_types::{Completeness, ViewDecl, ViewRequest, ViewUpdate};

/// What the kernel is configured with beside its registry and policy.
pub struct KernelConfig {
    pub build: String,
    pub protocol: BTreeMap<String, String>,
    /// How long a busy claim lasts before it is renewed. Expiry never fences it.
    pub busy_ttl: SignedDuration,
    pub admission: Option<AdmissionBudget>,
    /// The in-memory tail's length.
    pub tail: usize,
    pub views: Vec<ViewDecl>,
    /// Owning bundle ID for bundle-registered `FoldSpec` Views (`view_name -> bundle_id`).
    pub bundle_views: BTreeMap<String, String>,
    pub facts: Vec<Box<dyn FactSource>>,
    /// The configuration Generation the composition root read, pinned on every Operation.
    pub configuration: Option<u64>,
    /// The contract version the transport serves, pinned on every Operation.
    pub contract: Option<u32>,
    /// Which of the kernel's own recurring Operations, the heartbeat and the compaction,
    /// the daemon runs. None by default.
    pub own: crate::own::OwnSchedules,
    /// The notification rules the one router folds into the `notifications` View. None
    /// makes no such View.
    pub notifications: Vec<crate::notify::NotificationRule>,
    /// Owning bundle ID for bundle-registered notification rules (`rule_id -> bundle_id`).
    pub bundle_notifications: BTreeMap<String, String>,
    /// The compiled folds a client reads as Views, such as a family's evidence packet.
    pub packets: Vec<crate::packet::PacketDecl>,
    /// Runs a delegated run's own capabilities. None refuses every registration.
    pub run_host: Option<std::sync::Arc<dyn crate::delegation::RunHost>>,
    /// The bundles this daemon can load besides its registry, which its lifecycle
    /// Operations start. None runs no bundle.
    pub bundles: Option<std::sync::Arc<dyn crate::bundle::BundleSource>>,
    /// The built-in bundle's digest, which an Operation of a registered capability pins.
    pub builtin: Option<crate::bundle::Builtin>,
    /// Each reason's persistence, the kernel's and those the composition adds: whether a
    /// recurring read that fails with it reads again (crate::schedule).
    pub classes: crate::reason::Classes,
    /// The Views the composition serves beside the kernel's own, such as the transport's
    /// `daemon`. The refusal of a read that names no View lists them with the kernel's, so it
    /// names only Views a read can reach; none when nothing serves the kernel but itself.
    pub served_beside: Vec<String>,
    /// What measures the store's volume against its floor. Below the floor a new Intent is
    /// refused `SW_STORE_HEADROOM` and a recurring read waits, while accepted work
    /// settles (sw_store::Headroom). None measures nothing.
    pub headroom: Option<sw_store::Gauge>,
    /// Optional cap on unpinned settled Operation records kept in memory (defaults to 256).
    pub settled_limit: Option<usize>,
    /// Optional pre-redacted flight recorder attached to failed / `outcome_unknown` Operations.
    pub flight_recorder: Option<std::sync::Arc<dyn crate::FlightRecorderSource>>,
    /// The sweep's hook and planted bugs.
    #[cfg(feature = "faults")]
    pub faults: crate::faults::Faults,
}

impl std::fmt::Debug for KernelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelConfig")
            .field("build", &self.build)
            .field("admission", &self.admission)
            .field("views", &self.views)
            .finish_non_exhaustive()
    }
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            build: "dev".into(),
            protocol: BTreeMap::new(),
            busy_ttl: SignedDuration::from_mins(5),
            admission: None,
            tail: 512,
            views: Vec::new(),
            bundle_views: BTreeMap::new(),
            facts: Vec::new(),
            configuration: None,
            contract: None,
            own: crate::own::OwnSchedules::default(),
            notifications: Vec::new(),
            bundle_notifications: BTreeMap::new(),
            packets: Vec::new(),
            run_host: None,
            bundles: None,
            builtin: None,
            classes: crate::reason::Classes::default(),
            served_beside: Vec::new(),
            headroom: None,
            settled_limit: None,
            flight_recorder: None,
            #[cfg(feature = "faults")]
            faults: crate::faults::Faults::default(),
        }
    }
}

/// What a submission or a delivery answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Submitted {
    /// A new Operation, recorded.
    Accepted {
        operation: OperationId,
        cursor: Option<Cursor>,
    },
    /// The key already names this Operation with the same payload.
    Existing { operation: OperationId },
    /// Recorded waiting on a person's reply.
    Asked {
        operation: OperationId,
        ask: Box<Ask>,
    },
    /// An Intent admitted into an existing Operation.
    Delivered { operation: OperationId },
}

impl Submitted {
    /// The Operation the answer names.
    pub fn operation(&self) -> OperationId {
        match self {
            Submitted::Accepted { operation, .. }
            | Submitted::Existing { operation }
            | Submitted::Asked { operation, .. }
            | Submitted::Delivered { operation } => *operation,
        }
    }
}

/// What one step did: the effects to run and the entries it appended.
#[derive(Debug, Default)]
pub struct Step {
    pub effects: Vec<EffectRequest>,
    /// Effects in flight a cancel stops: the driver drops each one's future and reports it
    /// lost, and the Operation ends cancelled. Only an interruptible capability's.
    pub interrupts: Vec<Attempt>,
    pub published: Vec<(Cursor, Entry)>,
    /// The daemon gave way: its lifetime settled and the driver exits.
    pub exit: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a one-step instruction to the driver
    /// The `time:` wakes this step fired late, after the daemon was down or the host
    /// slept: each fired once (crate::wake::Due).
    pub overdue: Vec<crate::wake::Overdue>,
}

/// What the store held when the kernel opened it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// A new or renamed-aside store: a new daemon identity, epoch 1.
    EmptyStore,
    Existing,
    /// The store was unreadable to this build and was renamed aside.
    Replaced {
        aside: PathBuf,
    },
    /// A copy of another daemon's store, opened by [`Kernel::restore`] as a new
    /// incarnation: a new daemon identity at the next epoch, writing nothing until a person
    /// establishes its exclusive ownership (crate::restore).
    Restored {
        from: DaemonId,
    },
}

/// What opening found and did.
#[derive(Debug, Clone, PartialEq)]
pub struct Recovery {
    pub opened: Opened,
    pub daemon: DaemonId,
    pub epoch: Epoch,
    /// This epoch's lifetime Operation.
    pub lifetime: OperationId,
    /// Earlier epochs' lifetimes the crash left live, now ended `failed`.
    pub lost: Vec<OperationId>,
    /// Operations whose effect the process loss interrupted, recovered by effect class
    /// on the next steps.
    pub interrupted: Vec<(OperationId, EffectClass)>,
    /// The kernel's own long-lived Operations re-pinned to this epoch.
    pub repinned: Vec<OperationId>,
    /// The children live composites recorded again, found by key, at this epoch.
    pub reattached: Vec<OperationId>,
    /// The daemon's own Operations in flight this build cannot run, abandoned as the epoch
    /// began.
    pub abandoned: Vec<OperationId>,
    /// Where the store's volume stood against its floor as the epoch began.
    pub headroom: sw_store::Headroom,
    /// The restore's transfer while it waits on a person's establishment: the daemon
    /// writes nothing until it settles (crate::restore).
    pub transfer: Option<OperationId>,
}

/// Why a transaction stopped: an answer, which rolls it back, or the store's failure.
#[derive(Debug)]
pub(crate) enum Abort {
    Refused(Box<Refusal>),
    Store(StoreError),
}

impl From<StoreError> for Abort {
    fn from(e: StoreError) -> Self {
        Abort::Store(e)
    }
}

impl From<rusqlite::Error> for Abort {
    fn from(e: rusqlite::Error) -> Self {
        Abort::Store(StoreError::Statement(e))
    }
}

impl From<crate::entry::TooLarge> for Abort {
    fn from(e: crate::entry::TooLarge) -> Self {
        Abort::Refused(Box::new(Refusal::new(
            Code::Failed,
            reason::SW_ENTRY_TOO_LARGE,
            e.to_string(),
        )))
    }
}

impl From<Refusal> for Abort {
    fn from(r: Refusal) -> Self {
        Abort::Refused(Box::new(r))
    }
}

/// The kernel's state beside its store.
pub(crate) struct Core {
    pub(crate) daemon: DaemonId,
    pub(crate) epoch: Epoch,
    pub(crate) writer: LogWriter,
    pub(crate) registry: Registry,
    pub(crate) policy: Policy,
    pub(crate) ids: Box<dyn IdSource>,
    pub(crate) config: KernelConfig,
    pub(crate) facts: Vec<Box<dyn FactSource>>,
    pub(crate) journals: BTreeMap<OperationId, Vec<Entry>>,
    pub(crate) records: BTreeMap<OperationId, Operation>,
    pub(crate) unreadable: BTreeMap<OperationId, crate::entry::Unreadable>,
    pub(crate) keys: BTreeMap<(Scope, IntentKey), OperationId>,
    pub(crate) retention: crate::retention::RetentionState,
    pub(crate) wake: crate::wake::WakeIndex,
    pub(crate) leases: LeaseTable,
    /// Each workspace's committed steps, folded from the log (crate::workspace).
    pub(crate) workspaces: crate::workspace::Workspaces,
    pub(crate) buckets: Buckets,
    pub(crate) tail: Tail,
    pub(crate) resources: Resources,
    pub(crate) decision_policy: BTreeMap<DecisionId, Digest<PolicyKind>>,
    pub(crate) running: BTreeMap<OperationId, Running>,
    pub(crate) interrupted: BTreeSet<OperationId>,
    /// Reconcilable writes whose run answered that its outcome is unknown: the effect may
    /// have happened and its answer was lost. The next step looks the attempt up. Memory
    /// only: after a process loss the open effect is interrupted, which looks it up too.
    pub(crate) unanswered: BTreeSet<OperationId>,
    /// Composites whose scheduling a process or worker loss lost, until each resumes.
    pub(crate) lost: BTreeSet<OperationId>,
    /// Effects in flight a cancel stops, for the next step to hand the driver.
    pub(crate) interrupts: Vec<Attempt>,
    pub(crate) lifetime: OperationId,
    pub(crate) lifetime_state: Lifetime,
    /// Where the store's volume stood at this step: a recurring read does not begin while
    /// it is low.
    pub(crate) headroom: sw_store::Headroom,
    /// The kernel's statements about Operation Intents.
    pub(crate) operation_intents: crate::policy::Layer,
    /// The kernel's statement about saved approvals.
    pub(crate) approvals: crate::policy::Layer,
    /// One-time codes answers delivered, each held for its attempt until the woken handler
    /// takes it. Never journaled: a process loss loses them.
    pub(crate) answers:
        BTreeMap<OperationId, (crate::attempt::AttemptNo, crate::interaction::Secret)>,
    /// Live unredacted arguments for capabilities that declare `redact_journal`, held strictly
    /// in RAM until `begin_effect` hands them over (or until the Operation settles). Never
    /// journaled: a process loss drops them cleanly.
    pub(crate) ephemeral_arguments: BTreeMap<OperationId, Value>,
    /// Operations whose `ephemeral_arguments` were inserted in the active transaction,
    /// removed on rollback and cleared on commit.
    pub(crate) pending_ephemeral_arguments: Vec<OperationId>,
    /// Live unredacted result outputs for capabilities that declare `redact_result_journal`,
    /// bounded to [`EPHEMERAL_RESULTS_CAP`] recent entries and held strictly in RAM for live
    /// `operation()` and View reads. Never journaled: a process loss drops them cleanly.
    pub(crate) ephemeral_results: BTreeMap<OperationId, serde_json::Map<String, Value>>,
    /// Unredacted result outputs staged in the active transaction and committed to
    /// `ephemeral_results` only once SQLite commits.
    pub(crate) pending_ephemeral_results: Vec<(OperationId, serde_json::Map<String, Value>)>,
    pub(crate) views: Views,
    /// The one notification router, when the composition declares rules.
    pub(crate) router: Option<crate::notify::Router>,
    /// Owning bundle ID for bundle-registered notification rules (`rule_id -> bundle_id`).
    pub(crate) bundle_notifications: BTreeMap<String, String>,
    /// Each View restored from a snapshot, by name, and the newest entry it already holds.
    pub(crate) views_through: BTreeMap<String, Seq>,
    /// Compactions the step found due, each run in a transaction of its own after it.
    pub(crate) compactions_due: Vec<OperationId>,
    /// The children recurring reads' results asked for, each dispatched in a transaction of
    /// its own at the next step. Memory only: a read that runs again asks again.
    pub(crate) follow_ups: Vec<(OperationId, crate::registry::ChildSpec)>,
    /// Each delegated run's own registry while its grant lives, folded from the grants'
    /// journals.
    pub(crate) runs: BTreeMap<Principal, crate::delegation::RunRegistry>,
    /// Each bundle the lifecycle Operations changed, folded from their results.
    pub(crate) modules: crate::bundle::Modules,
    /// The last sealed checkpoint of each resource, folded from the seals.
    pub(crate) checkpoints: crate::checkpoint::Checkpoints,
    /// Every daemon identity this store's epochs ran under: this one, and the ones a
    /// restore copied it from. Their own Operations are this daemon's own.
    pub(crate) lineage: BTreeSet<DaemonId>,
    /// Whether this daemon may write: a restored one may not until a person establishes
    /// its exclusive ownership (crate::restore).
    pub(crate) authority: crate::restore::Authority,
    /// The clock gaps the driver reported in this epoch (crate::awake).
    pub(crate) gaps: crate::awake::Gaps,
    /// Non-background children admitted with `parent: Some(p)` (rebuilt deterministically from
    /// `Body::Intent` during journal fold/replay).
    pub(crate) spawned_children: BTreeMap<OperationId, Vec<OperationId>>,
    /// Every Operation that borrowed a given ancestor Lease (rebuilt deterministically from
    /// `Accepted` / `Acquire` / `Answer` during journal fold/replay).
    pub(crate) borrowed_by: BTreeMap<crate::id::LeaseId, Vec<OperationId>>,
    /// Effect conclusions deferred while a parent waits for live `host.invoke` spawned children
    /// to settle before publishing its result and releasing exclusive Leases.
    pub(crate) pending_conclusions: BTreeMap<OperationId, Conclusion>,
    /// In-memory source verifications queued by unchanged recurring reads until commit.
    pub(crate) pending_verified: Vec<(CapabilityName, Value, String, Timestamp, ContextId)>,
    /// Decisions recorded in the active transaction, applied to `records` only on commit.
    pub(crate) pending_decisions: Vec<(OperationId, DecisionId)>,
    pub(crate) pending: Vec<(Cursor, Entry)>,
    /// The entries a compaction deleted in the transaction under way, by Operation, for
    /// memory to drop once it commits, before it takes the resnapshot that replaces them
    /// (F197).
    deleted: Vec<(OperationId, Vec<Seq>)>,
    /// Notification expiry prune deferred until the surrounding SQLite transaction commits.
    pub(crate) pending_router_prune: Option<Timestamp>,
    published: Vec<(Cursor, Entry)>,
    /// The `Commit` invariants' breaches kept under `OnBreach::Report` (crate::invariant).
    #[cfg(feature = "faults")]
    pub(crate) breaches: crate::invariant::Kept,
}

impl Core {
    /// Calls the fault hook at every boundary a committed transaction passed, in log order,
    /// and answers the first at which it asks for a kill.
    #[cfg(feature = "faults")]
    fn boundaries(
        &mut self,
        committed: &[(OperationId, EntryKind, Option<&'static str>, Seq)],
    ) -> Option<crate::faults::Boundary> {
        let mut killed = None;
        let transaction = committed.first().map(|(_, _, _, seq)| *seq)?;
        for (operation, kind, intent, seq) in committed {
            let Some(record) = self.records.get(operation) else {
                continue;
            };
            let boundary = crate::faults::Boundary {
                daemon: self.daemon,
                operation: *operation,
                capability: record.capability.clone(),
                key: record.key.clone(),
                after: *kind,
                intent: *intent,
                seq: *seq,
                transaction,
            };
            let hook = self.config.faults.hook.as_mut()?;
            if hook.at(&boundary) == crate::faults::FaultAction::Kill && killed.is_none() {
                killed = Some(boundary);
            }
        }
        killed
    }

    /// Whether `operation` has an entry in the transaction under way, which memory takes only
    /// once it commits.
    pub(crate) fn pending_for(&self, operation: OperationId) -> bool {
        self.pending.iter().any(|(_, e)| e.operation == operation)
    }

    /// Whether `operation`'s effect began in the transaction under way, which its record
    /// shows only once it commits.
    pub(crate) fn began_pending(&self, operation: OperationId) -> bool {
        self.pending
            .iter()
            .any(|(_, e)| e.operation == operation && matches!(e.body, Body::EffectBegun(_)))
    }

    /// Entries a compaction appended through the writer itself, for memory to take once the
    /// transaction commits.
    pub(crate) fn taken(&mut self, appended: Vec<(Cursor, Entry)>) {
        self.pending.extend(appended);
    }

    /// Entries a compaction deleted from the store, for memory to drop once the transaction
    /// commits.
    pub(crate) fn deleted(&mut self, plans: &[crate::compact::Plan]) {
        self.deleted
            .extend(plans.iter().map(|p| (p.target, p.delete.clone())));
    }

    /// Whether `principal` is this daemon or an earlier incarnation of its store, whose
    /// own Operations a restore keeps as this daemon's own.
    pub(crate) fn own(&self, principal: &Principal) -> bool {
        matches!(principal, Principal::Daemon(d) if self.lineage.contains(d))
    }

    /// The identity an effect presents to its provider: this daemon's, and the earlier ones
    /// its store ran under (F58).
    pub(crate) fn identity(&self) -> crate::effect::DaemonIdentity {
        crate::effect::DaemonIdentity {
            id: self.daemon,
            earlier: self
                .lineage
                .iter()
                .copied()
                .filter(|d| *d != self.daemon)
                .collect(),
        }
    }

    /// A new ID for `now`.
    pub(crate) fn new_id<P: Prefix>(&mut self, now: Timestamp) -> Id<P> {
        Id::from_parts(now, self.ids.random())
    }

    /// Appends entries in the caller's transaction; the kernel's memory takes them once it
    /// commits.
    pub(crate) fn append(
        &mut self,
        tx: &mut Txn<'_, Full>,
        entries: Vec<NewEntry>,
    ) -> Result<Vec<Cursor>, Abort> {
        let appended = self.writer.append(tx, &entries)?;
        crate::retention::record_intent_keys(tx, &self.pending, &appended)?;
        let cursors = appended.iter().map(|(c, _)| *c).collect();
        self.pending.extend(appended);
        Ok(cursors)
    }

    /// Records the Decision an accepted Operation pinned, with its trace.
    pub(crate) fn record_decision(
        &mut self,
        tx: &mut Txn<'_, Full>,
        decision: &Decision,
        operation: OperationId,
    ) -> Result<(), Abort> {
        let body = serde_json::to_string(&decision.trace).unwrap_or_default();
        tx.execute(
            "INSERT INTO decisions (id, operation, generation, body) VALUES (?1, ?2, ?3, ?4)",
            (
                decision.id.to_string(),
                operation.to_string(),
                decision.generation.to_string(),
                body,
            ),
        )?;
        self.decision_policy
            .insert(decision.id, decision.generation);
        self.pending_decisions.push((operation, decision.id));
        Ok(())
    }

    /// Takes one committed entry into memory. `artifact` reads a retained artifact's body,
    /// which a View folds from when a result's output was retained whole.
    fn absorb(&mut self, cursor: Cursor, entry: Entry, artifact: &Artifacts<'_>) {
        self.absorb_entry(cursor, entry, artifact);
    }

    /// The declaration an Operation of `capability` by `principal` in `context` runs under.
    pub(crate) fn decl_of_in(
        &self,
        context: &crate::context::ContextId,
        capability: &CapabilityName,
        principal: &Principal,
    ) -> Option<std::sync::Arc<crate::registry::CapabilityDecl>> {
        self.registry
            .get(capability)
            .cloned()
            .or_else(|| self.modules.current_in(context, capability))
            .or_else(|| {
                crate::delegation::run_decl(self, principal, capability).map(|(decl, _)| decl)
            })
    }

    /// The declaration an Operation runs under: the Generation of the bundle it pinned,
    /// loaded or replaced since, else what [`Core::decl_of_in`] finds.
    pub(crate) fn decl_for(
        &self,
        record: &Operation,
    ) -> Option<std::sync::Arc<crate::registry::CapabilityDecl>> {
        record
            .pinned
            .bundle
            .as_ref()
            .and_then(|digest| self.modules.pinned(&record.capability, digest))
            .or_else(|| self.decl_of_in(&record.context, &record.capability, &record.principal))
    }

    /// The registry Generation: the composition's, moved by each bundle loaded or
    /// unloaded.
    pub(crate) fn registry_generation(&self) -> u64 {
        self.modules.generation(&self.registry)
    }
}

pub(crate) use crate::views::{FoldedView, Views};

/// Reads a retained artifact's body by its reference.
pub(crate) type Artifacts<'a> = dyn Fn(crate::id::EvidenceId) -> Option<Value> + 'a;

use crate::claims_fold::{rows_at, rows_named};

/// Whether the daemon's lifetime is serving new work or giving way to exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lifetime {
    Serving,
    GivingWay,
}

pub(crate) use crate::views::began;

/// Folds one result into every View that reads or updates from its capability, and the
/// rows of a View that names resources into the resource Generation fold. A write's rows
/// remember its result entry, `seq`. A read's rows that a write updated after the read's
/// effect began, at `began`, stay as the write left them, in the View and the resource
/// fold alike: the read listed the source before that write's effect, however late its own
/// result was recorded.
#[expect(
    clippy::too_many_arguments,
    reason = "matches fold_dynamic context and optional changed-view tracking without a wrapper struct"
)]
pub(crate) fn fold_views(
    views: &mut Views,
    mut resources: Option<&mut Resources>,
    registry: &Registry,
    record: &Operation,
    result: &crate::entry::ResultRecorded,
    (at, seq, began, through): (Timestamp, Seq, Option<Seq>, &BTreeMap<String, Seq>),
    artifact: &Artifacts<'_>,
    mut changed: Option<&mut Vec<String>>,
) {
    // A read's source is the provider instance its receipt names, so one capability reading
    // several instances keeps each instance's rows and coverage apart; a result with no
    // receipt is the declared instance's.
    let source = record
        .receipts
        .last()
        .map(|r| r.provider.clone())
        .filter(|p| !p.is_empty())
        .or_else(|| registry.get(&record.capability).map(|d| d.provider.clone()))
        .unwrap_or_default();
    let mut reconcile_resources = false;
    for (name, folded) in views.iter_mut() {
        // A View restored from a compaction's snapshot already holds this entry.
        if through.get(name).is_some_and(|t| seq <= *t) {
            continue;
        }
        let decl = folded.decl.clone();
        let latest = folded.for_context_mut(&record.context);
        if let Some(feed) = &decl.dynamic {
            if crate::claims_fold::fold_dynamic(
                &decl,
                feed,
                latest,
                registry,
                record,
                result,
                (at, seq, began),
                artifact,
            ) && let Some(out) = changed.as_deref_mut()
            {
                out.push(name.clone());
            }
            continue;
        }
        let source = decl
            .source
            .as_ref()
            .and_then(|pointer| record.arguments.pointer(pointer))
            .and_then(Value::as_str)
            .map_or_else(|| source.clone(), str::to_owned);
        if let Some(update) = decl
            .updates
            .iter()
            .find(|u| u.capability == record.capability)
        {
            if result.state != TerminalKind::Succeeded {
                continue;
            }
            let Some(rows) = rows_named(result, &update.rows, artifact) else {
                continue;
            };
            if let (Some(fold), Some(named)) = (resources.as_deref_mut(), &decl.resources) {
                fold.observe(named, &rows);
            }
            if let Ok(read) = decl.fold.read(&source, at, at, &rows) {
                if update.whole {
                    latest.replace(read, seq, began);
                    reconcile_resources |= decl.resources.is_some();
                } else {
                    latest.update(read, seq);
                }
                if let Some(out) = changed.as_deref_mut() {
                    out.push(name.clone());
                }
            }
            continue;
        }
        if decl.capability != record.capability {
            continue;
        }
        if result.state != TerminalKind::Succeeded {
            latest.apply(crate::fold::SourceRead {
                source: source.clone(),
                observed_at: at,
                received_at: at,
                status: CoverageStatus::Unavailable,
                complete: false,
                rows: Vec::new(),
                detail: result.error.as_ref().map(|e| e.message.clone()),
                evidence: None,
            });
            if let Some(out) = changed.as_deref_mut() {
                out.push(name.clone());
            }
            continue;
        }
        let rows = rows_at(result, &decl.rows, artifact);
        if let (Some(fold), Some(named)) = (resources.as_deref_mut(), &decl.resources) {
            let current: Vec<Value> = rows
                .iter()
                .filter(|row| {
                    !began.is_some_and(|began| {
                        decl.fold
                            .key_of(row)
                            .is_some_and(|key| latest.written_after(&key, began))
                    })
                })
                .cloned()
                .collect();
            fold.observe(named, &current);
        }
        if let Ok(mut read) = decl.fold.read(&source, at, at, &rows) {
            if let Some(shape) = &decl.completeness {
                let evidence = registry.get(&record.capability).is_some_and(|d| d.evidence);
                let output = output_of(result, evidence, artifact);
                read.complete = output
                    .pointer(&shape.complete)
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                read.detail = output
                    .pointer(&shape.detail)
                    .and_then(Value::as_str)
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned);
            }
            if registry.get(&record.capability).is_some_and(|d| d.evidence)
                && let Some(kept) = result.artifacts.first()
            {
                read.evidence = Some(crate::evidence::ReadEvidence {
                    reference: kept.reference,
                    operation: record.id,
                    content: kept.content,
                    rows: decl.rows.clone(),
                });
            }
            let whole = decl.fold.replace && read.complete;
            latest.apply_since(read, began);
            if let Some(out) = changed.as_deref_mut() {
                out.push(name.clone());
            }
            reconcile_resources |= whole && decl.resources.is_some();
        }
    }
    if reconcile_resources && let Some(fold) = resources {
        crate::views::reconcile_live_resources(views, fold);
    }
}

/// A result's whole output: as its entry carries it, or its retained artifact when it was
/// too large for the entry. A read that keeps its evidence retains its whole output as its
/// first artifact, whose entry may carry only its brief members.
fn output_of(
    result: &crate::entry::ResultRecorded,
    evidence: bool,
    artifact: &Artifacts<'_>,
) -> Value {
    if evidence
        && let Some(whole) = result
            .artifacts
            .first()
            .and_then(|a| artifact(a.reference))
            .filter(Value::is_object)
    {
        return whole;
    }
    if result.output.is_empty() {
        result
            .artifacts
            .iter()
            .rev()
            .find_map(|a| artifact(a.reference).filter(Value::is_object))
            .unwrap_or_else(|| Value::Object(Map::new()))
    } else {
        Value::Object(result.output.clone())
    }
}

/// Folds a committed entry into the one notification router: a recurring read's result
/// into the rules over its capability, and a person's root write at its acceptance and its
/// settlement into the rules over Operations.
pub(crate) fn fold_notifications(
    router: Option<&mut crate::notify::Router>,
    through: &BTreeMap<String, Seq>,
    record: &Operation,
    journal: &[Entry],
    entry: &Entry,
    seq: Seq,
    artifact: &Artifacts<'_>,
) {
    let Some(router) = router else {
        return;
    };
    if through.get(crate::notify::VIEW).is_some_and(|t| seq <= *t) {
        return;
    }
    match &entry.body {
        Body::Result(result) => router.result_in_context(
            record.id,
            &record.context,
            &record.capability,
            result,
            &|pointer| rows_at(result, pointer, artifact),
            entry.at,
        ),
        Body::Intent(_) | Body::Settled(_) => {
            router.operation_in_context(&record.context, journal, entry)
        }
        Body::Accepted(_)
        | Body::Admitted(_)
        | Body::EffectBegun(_)
        | Body::Receipt(_)
        | Body::Published(_)
        | Body::Note(_)
        | Body::Resnapshot(_) => {}
    }
}

impl Core {
    /// Whether the daemon has received give-way and admits nothing new.
    pub(crate) fn is_giving_way(&self) -> bool {
        self.lifetime_state == Lifetime::GivingWay
    }
    /// Live, non-background children of `record` that have not settled (composite children and
    /// `host.invoke` spawned children alike).
    pub(crate) fn live_children(&self, record: &Operation) -> Vec<OperationId> {
        pipeline::live_children_of(self, record)
    }

    /// Ends `operation` with `conclusion` and settles it unless owned children still
    /// settle, in which case it is completing and settles on a later step.
    pub(crate) fn conclude(
        &mut self,
        tx: &mut Txn<'_, Full>,
        operation: OperationId,
        conclusion: Conclusion,
        now: Timestamp,
    ) -> Result<(), Abort> {
        let conclusion = pipeline::upgrade_if_unknown_descendant(self, operation, conclusion);
        let published = pipeline::publish(self, tx, operation, conclusion, now)?;
        let children = self
            .records
            .get(&operation)
            .map(|r| self.live_children(r))
            .unwrap_or_default();
        if children.is_empty() {
            published.settle(self, tx, now)?;
        }
        Ok(())
    }

    /// Aborts `operation` bottom-up: its live non-background children first, then itself.
    /// An Operation whose effect is in flight is marked cancel-requested and ends when its
    /// effect does: a non-interruptible phase may finish.
    pub(crate) fn abort(
        &mut self,
        tx: &mut Txn<'_, Full>,
        operation: OperationId,
        conclusion: &Conclusion,
        key: Option<&IntentKey>,
        now: Timestamp,
    ) -> Result<(), Abort> {
        let Some(record) = self.records.get(&operation).cloned() else {
            return Ok(());
        };
        if record.settled() || (record.result.is_some() && !crate::schedule::recurs(&record)) {
            return Ok(());
        }
        for child in self.live_children(&record) {
            self.abort(tx, child, conclusion, None, now)?;
        }
        // A composite that owns a cleanup, or whose effect is in flight, is marked
        // cancel-requested: the step settles it once its cleanup or its effect has.
        let cleans_up = self.cleans_up(&record);
        if cleans_up || self.running.contains_key(&operation) || self.must_reconcile(&record) {
            if !record.cancel_requested {
                let key = match key {
                    Some(key) => key.clone(),
                    None => kernel_key(&format!("abort-{operation}"))?,
                };
                let entry =
                    NewEntry::new(operation, now, Body::Admitted(Admitted::Cancel { key }))?;
                self.append(tx, vec![entry])?;
            }
            self.interrupt(&record);
            return Ok(());
        }
        self.pending_conclusions.remove(&operation);
        let mut own = crate::composite::cancelled_end(self, &record, conclusion);
        if record.effect_open {
            // The interrupted effect may have happened: the result names it as unknown.
            own.last_entry = last_begun(self, operation).map(|(seq, _)| EntryRef {
                seq,
                kind: EntryKind::EffectBegun,
            });
        }
        self.conclude(tx, operation, own, now)
    }

    /// Whether `record` is a composite that owns a cleanup after a cancel.
    pub(crate) fn cleans_up(&self, record: &Operation) -> bool {
        self.registry
            .get(&record.capability)
            .and_then(|d| d.composite.as_ref())
            .is_some_and(|c| c.cleanup.is_some())
    }

    /// Stops `record`'s effect in flight when its capability is interruptible: the next step
    /// hands the attempt to the driver, which drops the effect and reports it lost.
    pub(crate) fn interrupt(&mut self, record: &Operation) {
        let interruptible = self
            .registry
            .get(&record.capability)
            .is_some_and(|d| d.interruptible && d.class() != EffectClass::ReconcilableWrite);
        if let Some(running) = self.running.get(&record.id)
            && interruptible
            && !self.interrupts.contains(&running.request.attempt)
        {
            self.interrupts.push(running.request.attempt);
        }
    }

    /// Whether a cancel must wait for the provider's answer: a reconcilable write whose
    /// interrupted effect or pending lookup may still land is looked up first, and its
    /// outcome stands.
    pub(crate) fn must_reconcile(&self, record: &Operation) -> bool {
        self.registry
            .get(&record.capability)
            .is_some_and(|d| d.class() == EffectClass::ReconcilableWrite)
            && (record.effect_open
                || last_disposition(record) == Some(DispositionKind::Pending)
                || crate::restore::Recovery::of(self, record) == crate::restore::Recovery::Owed)
    }
}

/// A malformed value the kernel built itself, such as a digest it cannot take.
pub(crate) fn malformed(e: impl std::fmt::Display) -> Abort {
    Refusal::new(Code::Failed, reason::SW_ENTRY_UNKNOWN, e.to_string()).into()
}

/// A key the kernel derives itself; its derivations stay under the 128-character limit.
pub(crate) fn kernel_key(text: &str) -> Result<IntentKey, Abort> {
    IntentKey::new(text)
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_INTENT_KEY, e.to_string()).into())
}

pub(crate) fn scope(record: &Operation) -> Scope {
    match record.parent {
        Some(parent) => Scope::Child(parent),
        None => Scope::root_in(record.context.clone(), record.principal.clone()),
    }
}

/// The kernel: the log writer, the folds, the wake index, the Leases, the buckets and the
/// registry, owned by one thread.
pub struct Kernel {
    // Declared before `store` so `core.retention`'s cached reader drops before `Store`'s lock.
    pub(crate) core: Core,
    pub(crate) store: Store,
}

impl std::fmt::Debug for Kernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kernel")
            .field("daemon", &self.core.daemon)
            .field("epoch", &self.core.epoch)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Core")
            .field("daemon", &self.daemon)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The identity file beside a store: `swd.id` for `swd.db`.
pub(crate) fn identity_path(path: &Path) -> PathBuf {
    path.with_extension("id")
}

/// Renames the identity at `id_path` to `<aside>.id`, beside the store renamed aside to
/// `aside`, when there is one, durably.
fn identity_aside(id_path: &Path, aside: &Path) -> Result<(), KernelError> {
    if !id_path.exists() {
        return Ok(());
    }
    let mut to = aside.as_os_str().to_os_string();
    to.push(".id");
    Ok(sw_store::durable::rename(id_path, &PathBuf::from(to))?)
}

/// The marker beside a store a restore has begun on: `forged.restoring` for `swd.db`,
/// holding the daemon the copy is restored from. It is durable before the restore's first
/// commit and removed once that commit is (durability/checkpoint.md).
pub(crate) fn restoring_path(path: &Path) -> PathBuf {
    path.with_extension("restoring")
}

/// Marks the copy of a store placed at `path` as a restore from `from`, durably, before any
/// daemon opens it: a start that finds the mark, plain or `--restore`, opens the copy as a
/// restore until the restore's first transaction has committed. `forged --restore-from` marks
/// the snapshot it places, so a crash between placing it and the first commit cannot open it as
/// an established daemon. The folder sync also makes the placed copy's own name durable.
pub fn mark_restore(path: &Path, from: DaemonId) -> Result<(), KernelError> {
    Ok(sw_store::durable::replace(
        &restoring_path(path),
        format!("{from}\n").as_bytes(),
    )?)
}

/// The daemon a begun restore restores from, when its marker is there.
fn restoring(marker: &Path) -> Result<Option<DaemonId>, KernelError> {
    match std::fs::read_to_string(marker) {
        Ok(text) => text.trim().parse().map(Some).map_err(|_| {
            KernelError::Corrupt(format!(
                "{} names no daemon: {:?}",
                marker.display(),
                text.trim()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(KernelError::Store(StoreError::Io {
            path: marker.to_path_buf(),
            source,
        })),
    }
}

/// The daemon the store's last epoch ran under: the store's own record of its identity.
pub(crate) fn last_daemon(reader: &sw_store::Reader) -> Result<Option<DaemonId>, KernelError> {
    let mut statement = reader.prepare("SELECT daemon FROM epochs ORDER BY epoch DESC LIMIT 1")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let daemon: String = row.get(0)?;
    daemon
        .parse()
        .map(Some)
        .map_err(|_| KernelError::Corrupt(format!("the last epoch names no daemon: {daemon:?}")))
}

/// Where a daemon's identity comes from as an epoch begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// The store's last epoch names it: the daemon continues.
    Stored(DaemonId),
    /// A new store, a store renamed aside or a restore: a new identity.
    New,
}

/// How an open begins its epoch: continuing the store's incarnation, or restoring a copy as
/// a new one taken from `from`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Incarnate {
    Continue,
    Restore { from: DaemonId },
}

impl Kernel {
    /// Opens the store at `path` and begins an epoch: a new daemon identity on an empty
    /// store, the previous epoch's lifetime ended as process loss after a crash, this
    /// epoch's lifetime Operation, the kernel's own Operations re-pinned, and every
    /// interrupted Operation listed for recovery by its effect class.
    pub fn open(
        path: &Path,
        registry: Registry,
        policy: Policy,
        config: KernelConfig,
        ids: Box<dyn IdSource>,
        now: Timestamp,
    ) -> Result<(Kernel, Recovery), KernelError> {
        Kernel::begin(
            path,
            registry,
            policy,
            config,
            ids,
            now,
            Incarnate::Continue,
        )
    }

    /// Opens the copy of a store at `path`, in a directory of its own, as a new incarnation
    /// (crate::restore): the copy must be this build's catalogue whole and pass SQLite's
    /// integrity check, or nothing is opened or changed. It takes a new daemon identity at
    /// the next epoch, gives every Lease a new fence, and accepts the transfer that waits on
    /// a person's establishment; until then the daemon writes nothing. Operation and
    /// resource identities are kept.
    pub fn restore(
        path: &Path,
        registry: Registry,
        policy: Policy,
        config: KernelConfig,
        ids: Box<dyn IdSource>,
        now: Timestamp,
    ) -> Result<(Kernel, Recovery), KernelError> {
        let unreadable = |detail: String| -> KernelError {
            Refusal::new(
                Code::Failed,
                reason::SW_RESTORE_UNREADABLE,
                format!("{} cannot be restored: {detail}", path.display()),
            )
            .into()
        };
        // A copy cut by a power loss in its first open has a hot journal, which the read-only
        // judgement below cannot roll back (F163).
        sw_store::recover_journal(path)?;
        match sw_store::contents(path, &CATALOGUE)? {
            // A copy from an earlier build of this cut's history restores as it opens.
            sw_store::Contents::Ours | sw_store::Contents::Kept | sw_store::Contents::Converted => {
            }
            sw_store::Contents::Newer => {
                return Err(unreadable(
                    "a newer build wrote it, and a store is never downgraded".into(),
                ));
            }
            sw_store::Contents::Empty => return Err(unreadable("it holds no store".into())),
            sw_store::Contents::Unreadable => {
                return Err(unreadable(
                    "it is another catalogue's store, which this build does not read".into(),
                ));
            }
        }
        let reader = sw_store::Reader::inspect(path)?;
        let integrity: String = reader.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(unreadable(format!("its integrity check says {integrity}")));
        }
        let from: Option<String> = reader
            .query_row(
                "SELECT daemon FROM epochs ORDER BY epoch DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .ok();
        let Some(from) = from.and_then(|d| d.parse::<DaemonId>().ok()) else {
            return Err(unreadable("it records no epoch to restore from".into()));
        };
        drop(reader);
        Kernel::begin(
            path,
            registry,
            policy,
            config,
            ids,
            now,
            Incarnate::Restore { from },
        )
    }

    /// Opens the store and begins an epoch, continuing its incarnation or restoring it as a
    /// new one.
    fn begin(
        path: &Path,
        registry: Registry,
        policy: Policy,
        mut config: KernelConfig,
        mut ids: Box<dyn IdSource>,
        now: Timestamp,
        incarnate: Incarnate,
    ) -> Result<(Kernel, Recovery), KernelError> {
        #[cfg(feature = "faults")]
        let catalogue = config.faults.history.map_or(CATALOGUE, |history| {
            sw_store::Catalogue::with_history(crate::catalogue::RECORDS, history)
        });
        #[cfg(not(feature = "faults"))]
        let catalogue = CATALOGUE;
        let (mut store, opening) = Store::open(path, &catalogue)?;
        crate::retention::ensure_intent_keys(&mut store)?;
        crate::retention::ensure_decisions_index(&mut store)?;
        crate::consumer_cursor::ensure_consumer_cursors(&mut store)?;
        if let Some(gauge) = config.headroom.clone() {
            store.watch(gauge);
        }
        // Read at the start, before the epoch writes: a store below its floor still opens,
        // so accepted work recovers and settles, and admits nothing new until space is freed.
        let headroom = store.headroom();
        let id_path = identity_path(path);
        let marker = restoring_path(path);
        // The store names its identity: the daemon of its last epoch. The identity file
        // beside it is a copy, written after the epoch commits, so a power loss can leave it
        // missing or stale but never ahead of the store.
        let stored = last_daemon(&store.reader()?)?;
        // A restore whose first commit never reached the disk left its marker, and the store's
        // last epoch is still the daemon it restores from: a plain start carries the restore on,
        // so the copy never opens as an established daemon. Once the restore's epoch is in the
        // store, the marker is stale and goes below.
        let incarnate = match (incarnate, &opening) {
            (Incarnate::Continue, Opening::Existing | Opening::Kept | Opening::Converted) => {
                match restoring(&marker)? {
                    Some(from) if stored.is_none_or(|s| s == from) => Incarnate::Restore { from },
                    _ => Incarnate::Continue,
                }
            }
            (incarnate, _) => incarnate,
        };
        if let Incarnate::Restore { from } = incarnate {
            sw_store::durable::replace(&marker, format!("{from}\n").as_bytes())?;
        }
        let identity = match (&opening, incarnate) {
            // A store kept or converted under the rule from the cut is the same store: its
            // identity goes on (F81), and the store's last epoch names it.
            (Opening::Existing | Opening::Kept | Opening::Converted, Incarnate::Continue) => {
                stored.map_or(Identity::New, Identity::Stored)
            }
            // A restore is a new incarnation whatever identity the copy carries.
            (Opening::Existing | Opening::Kept | Opening::Converted, Incarnate::Restore { .. })
            | (Opening::Created, _) => Identity::New,
            // The identity belongs to the store it was written with, so it goes aside with
            // that store, kept beside it, and the new store starts a new incarnation.
            (Opening::Replaced { aside }, _) => {
                identity_aside(&id_path, aside)?;
                Identity::New
            }
        };
        let daemon = match identity {
            Identity::Stored(daemon) => daemon,
            Identity::New => DaemonId::from_parts(now, ids.random()),
        };
        let opened = match (opening, incarnate) {
            (
                Opening::Existing | Opening::Kept | Opening::Converted,
                Incarnate::Restore { from },
            ) => Opened::Restored { from },
            (Opening::Existing | Opening::Kept | Opening::Converted, Incarnate::Continue) => {
                Opened::Existing
            }
            (Opening::Created, _) => Opened::EmptyStore,
            (Opening::Replaced { aside }, _) => Opened::Replaced { aside },
        };
        let reader = store.reader()?;
        let last_epoch: i64 =
            reader.query_row("SELECT COALESCE(MAX(epoch), 0) FROM epochs", [], |row| {
                row.get(0)
            })?;
        let epoch = Epoch::new(u64::try_from(last_epoch).unwrap_or(0) + 1);
        let mut lineage = BTreeSet::from([daemon]);
        {
            let mut statement = reader.prepare("SELECT DISTINCT daemon FROM epochs")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                if let Ok(earlier) = row?.parse() {
                    lineage.insert(earlier);
                }
            }
        }
        let views = crate::views_runtime::init_views(&config.views, &config.bundle_views);
        let facts = std::mem::take(&mut config.facts);
        let bundle_notifications = std::mem::take(&mut config.bundle_notifications);
        let router = (!config.notifications.is_empty())
            .then(|| crate::notify::Router::new(std::mem::take(&mut config.notifications)))
            .transpose()
            .map_err(|e| KernelError::Corrupt(e.to_string()))?;
        let own = config.own;
        let tail = Tail::new(config.tail);
        let modules = crate::bundle::Modules::new(config.bundles.clone(), config.builtin.clone());
        let mut retention = crate::retention::RetentionState::new(path.to_path_buf());
        if let Some(limit) = config.settled_limit {
            retention.settled_limit = limit;
        }
        let mut core = Core {
            daemon,
            epoch,
            writer: LogWriter::new(daemon, epoch),
            registry,
            policy,
            ids,
            config,
            facts,
            journals: BTreeMap::new(),
            records: BTreeMap::new(),
            unreadable: BTreeMap::new(),
            keys: BTreeMap::new(),
            retention,
            wake: Default::default(),
            leases: LeaseTable::load(&reader)?,
            workspaces: Default::default(),
            buckets: Buckets::load(&reader)?,
            tail,
            resources: Resources::default(),
            decision_policy: BTreeMap::new(),
            running: BTreeMap::new(),
            interrupted: BTreeSet::new(),
            unanswered: BTreeSet::new(),
            lost: BTreeSet::new(),
            interrupts: Vec::new(),
            lifetime: OperationId::from_parts(now, 0),
            lifetime_state: Lifetime::Serving,
            headroom: sw_store::Headroom::Unwatched,
            operation_intents: operation_intents_layer()?,
            approvals: crate::approval::layer()?,
            answers: BTreeMap::new(),
            ephemeral_arguments: BTreeMap::new(),
            pending_ephemeral_arguments: Vec::new(),
            ephemeral_results: BTreeMap::new(),
            pending_ephemeral_results: Vec::new(),
            views,
            router,
            bundle_notifications,
            views_through: BTreeMap::new(),
            compactions_due: Vec::new(),
            follow_ups: Vec::new(),
            runs: BTreeMap::new(),
            modules,
            checkpoints: crate::checkpoint::Checkpoints::default(),
            lineage,
            authority: crate::restore::Authority::Exclusive,
            gaps: crate::awake::Gaps::default(),
            spawned_children: BTreeMap::new(),
            borrowed_by: BTreeMap::new(),
            pending_conclusions: BTreeMap::new(),
            pending_verified: Vec::new(),
            pending_decisions: Vec::new(),
            pending: Vec::new(),
            deleted: Vec::new(),
            pending_router_prune: None,
            published: Vec::new(),
            #[cfg(feature = "faults")]
            breaches: Default::default(),
        };
        // A compaction's snapshots stand in for the reads it deleted.
        let loaded_snapshots =
            crate::snapshot::load(&reader, &mut core.views, core.router.as_mut())?;
        core.views_through = loaded_snapshots.through;
        let notifications_digest = loaded_snapshots.notifications_digest;
        for folded in core.views.values() {
            if let Some(named) = &folded.decl.resources
                && core.views_through.contains_key(&folded.decl.fold.view)
            {
                let rows: Vec<Value> = folded
                    .default
                    .rows(now)
                    .into_iter()
                    .map(|(_, row, _)| row.current.clone())
                    .collect();
                core.resources.observe(named, &rows);
            }
        }
        let log = LogReader::new(reader, daemon);
        core.replay_log(&log)?;
        // Capture the committed log's latest entry timestamp BEFORE `lifetime::begin` appends
        // epoch-start entries at wall-clock `now`, so `Kernel::open` pruning depends strictly
        // on the committed log and never drifts with wall-clock time.
        let replayed_last_at = core.retention.last_entry_at;
        // Load decision IDs and pinned policy generations only for resident Operations
        // (unsettled + bounded settled window), using the `decisions_operation` index so
        // boot does not scan or retain historical decisions for settled/evicted Operations.
        let resident_ops: Vec<OperationId> = core.records.keys().copied().collect();
        if !resident_ops.is_empty() {
            let loaded = core.retention.with_reader(|conn| {
                let mut out: Vec<(OperationId, Vec<crate::retention::DecisionPolicy>)> =
                    Vec::with_capacity(resident_ops.len());
                for op_id in resident_ops {
                    let decs = crate::retention::load_decision_policies_for_conn(conn, op_id)?;
                    if !decs.is_empty() {
                        out.push((op_id, decs));
                    }
                }
                Ok::<_, rusqlite::Error>(out)
            })??;
            for (op_id, decs) in loaded {
                if let Some(record) = core.records.get_mut(&op_id) {
                    for (id, generation) in decs {
                        core.decision_policy.insert(id, generation);
                        if !record.decisions.contains(&id) {
                            record.decisions.push(id);
                        }
                    }
                }
            }
        }
        // A build that cannot run what a person's Operation in flight pins is refused before
        // the epoch begins, so nothing is written and the build that runs it can open the
        // store again (kernel.md, Generation; S14).
        crate::generations::check(&core.registry, core.records.values())?;
        core.modules.opened();
        core.headroom = headroom.clone();
        let mut kernel = Kernel { store, core };
        let (lifetime, lost, repinned, abandoned) = kernel.transact(|core, tx| {
            tx.execute(
                "INSERT INTO epochs (epoch, daemon, began_at, lifetime) VALUES (?1, ?2, ?3, '')",
                (int(epoch.get()), daemon.to_string(), now.to_string()),
            )?;
            let (lifetime, lost, repinned) = lifetime::begin(core, tx, now)?;
            let abandoned = crate::generations::abandon_removed(core, tx, now)?;
            if let Incarnate::Restore { from } = incarnate {
                crate::restore::begin(core, tx, from, now)?;
            }
            Ok((lifetime, lost, repinned, abandoned))
        })?;
        // The epoch, and a restore's transfer, are in the store now: the identity file follows
        // the store, and a restore's marker has done its work.
        let written = std::fs::read_to_string(&id_path)
            .ok()
            .and_then(|t| t.trim().parse::<DaemonId>().ok());
        if written != Some(daemon) {
            sw_store::durable::replace(&id_path, format!("{daemon}\n").as_bytes())?;
        }
        sw_store::durable::remove(&marker)?;
        kernel.core.authority = crate::restore::Authority::of(&kernel.core);
        if matches!(kernel.core.authority, crate::restore::Authority::Exclusive) {
            let (pruned_views, pruned_notifications) = if let Some(prune_at) = replayed_last_at {
                let pruned_views: Vec<String> = kernel
                    .core
                    .views
                    .iter_mut()
                    .filter_map(|(name, folded)| {
                        folded.decl.dynamic.as_ref()?;
                        let mut changed = crate::claims_fold::prune_expired_dynamic_claims(
                            &folded.decl,
                            &mut folded.default,
                            prune_at,
                        );
                        for ctx_latest in folded.contexts.values_mut() {
                            changed += crate::claims_fold::prune_expired_dynamic_claims(
                                &folded.decl,
                                ctx_latest,
                                prune_at,
                            );
                        }
                        (changed > 0).then(|| name.clone())
                    })
                    .collect();
                let pruned_notifications = kernel
                    .core
                    .router
                    .as_mut()
                    .is_some_and(|router| router.prune_expired(prune_at) > 0);
                (pruned_views, pruned_notifications)
            } else {
                (Vec::new(), false)
            };
            let save_notifications = pruned_notifications
                || notifications_digest == crate::snapshot::NotificationDigest::Legacy;
            let through = kernel.core.retention.last_seq.max(
                kernel
                    .core
                    .views_through
                    .get(crate::notify::VIEW)
                    .copied()
                    .unwrap_or(Seq::ZERO),
            );
            if (!pruned_views.is_empty() || save_notifications) && through > Seq::ZERO {
                let map_abort = |abort| match abort {
                    Abort::Store(e) => e,
                    Abort::Refused(r) => {
                        StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(
                            std::io::Error::other(r.message),
                        )))
                    }
                };
                kernel.store.full(|tx| {
                    for name in &pruned_views {
                        crate::snapshot::save_view(&kernel.core, tx, name, through)
                            .map_err(map_abort)?;
                    }
                    if save_notifications {
                        crate::snapshot::save_notifications(&kernel.core, tx, through)
                            .map_err(map_abort)?;
                    }
                    Ok(())
                })?;
                for name in pruned_views {
                    kernel.core.views_through.insert(name, through);
                }
                if save_notifications {
                    kernel
                        .core
                        .views_through
                        .insert(crate::notify::VIEW.to_owned(), through);
                }
            }
        }
        let transfer = match kernel.core.authority {
            crate::restore::Authority::Transferring { transfer, .. } => Some(transfer),
            crate::restore::Authority::Exclusive => None,
        };
        let interrupted: Vec<(OperationId, EffectClass)> = kernel
            .core
            .records
            .values()
            .filter(|r| {
                // An open effect may have happened. A resume the restore's establishment
                // wrote is a reconciliation owed to a write of the copy that may have run
                // in the original after the backup (crate::restore::Recovery).
                // A reconcilable write whose provider answered pending lost its process too:
                // its next lookup counts that loss (F41).
                !r.settled()
                    && ((r.effect_open && (r.result.is_none() || r.schedule.is_some()))
                        || crate::restore::Recovery::of(&kernel.core, r)
                            == crate::restore::Recovery::Owed
                        || (r.effect == EffectClass::ReconcilableWrite
                            && !r.effect_open
                            && r.result.is_none()
                            && last_disposition(r) == Some(DispositionKind::Pending)))
            })
            .map(|r| (r.id, r.effect))
            .collect();
        kernel.core.interrupted = interrupted.iter().map(|(id, _)| *id).collect();
        kernel.core.lifetime = lifetime;
        kernel.store.full(|tx| {
            tx.execute(
                "UPDATE epochs SET lifetime = ?1 WHERE epoch = ?2",
                (lifetime.to_string(), int(epoch.get())),
            )?;
            Ok(())
        })?;
        kernel.core.lost = kernel
            .core
            .records
            .values()
            .filter(|r| live_composite(&kernel.core, r) && !r.effect_open)
            .map(|r| r.id)
            .collect();
        if own != crate::own::OwnSchedules::default() {
            kernel.transact(|core, tx| crate::own::submit(core, tx, own, now))?;
        }
        let reattached = if kernel
            .core
            .records
            .values()
            .any(|r| live_composite(&kernel.core, r))
        {
            kernel.transact(|core, tx| reattach(core, tx, now))?
        } else {
            Vec::new()
        };
        Ok((
            kernel,
            Recovery {
                opened,
                daemon,
                epoch,
                lifetime,
                lost,
                interrupted,
                repinned,
                reattached,
                abandoned,
                headroom,
                transfer,
            },
        ))
    }

    /// Runs `f` in one `Txn<Full>`. On commit the kernel's memory takes every entry
    /// appended; on a refusal or a store failure everything rolls back and the tables that
    /// changed inside are read again.
    fn transact<T>(
        &mut self,
        f: impl FnOnce(&mut Core, &mut Txn<'_, Full>) -> Result<T, Abort>,
    ) -> Result<T, KernelError> {
        let Kernel { store, core } = self;
        let mut refused = None;
        #[cfg(feature = "faults")]
        let path = store.path().to_path_buf();
        let result = store.full(|tx| {
            let value = f(core, tx).map_err(|abort| match abort {
                Abort::Store(e) => e,
                Abort::Refused(r) => {
                    refused = Some(r);
                    StoreError::Statement(rusqlite::Error::InvalidQuery)
                }
            })?;
            #[cfg(feature = "faults")]
            if core.config.faults.full() && !core.pending.is_empty() {
                return Err(StoreError::Sqlite {
                    path,
                    source: rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                        Some("database or disk is full".into()),
                    ),
                });
            }
            Ok(value)
        });
        let deleted = std::mem::take(&mut core.deleted);
        let pending_router_prune = core.pending_router_prune.take();
        match result {
            Ok(value) => {
                idle::apply_compacted_deletes(core, deleted);
                if let Some(prune_at) = pending_router_prune
                    && let Some(router) = core.router.as_mut()
                {
                    router.prune_expired(prune_at);
                }
                let committed = std::mem::take(&mut core.pending);
                let verified = std::mem::take(&mut core.pending_verified);
                let decisions = std::mem::take(&mut core.pending_decisions);
                let ephemeral_results = std::mem::take(&mut core.pending_ephemeral_results);
                core.pending_ephemeral_arguments.clear();
                #[cfg(feature = "faults")]
                let seqs = crate::faults::committed(&committed);
                #[cfg(debug_assertions)]
                let mut steps = crate::invariant::Steps::new(&committed);
                let artifact = |r| {
                    store
                        .with_reader(|conn| Ok(crate::log::LogReader::artifact_conn(conn, r)))
                        .ok()
                        .flatten()
                };
                for (cursor, entry) in committed {
                    core.published.push((cursor, entry.clone()));
                    #[cfg(debug_assertions)]
                    steps.before(core, &entry);
                    core.absorb(cursor, entry, &artifact);
                    #[cfg(debug_assertions)]
                    steps.after(core);
                }
                for (op_id, dec_id) in decisions {
                    if let Some(record) = core.records.get_mut(&op_id) {
                        if !record.decisions.contains(&dec_id) {
                            record.decisions.push(dec_id);
                        }
                    } else {
                        core.decision_policy.remove(&dec_id);
                    }
                }
                crate::pipeline_settle::commit_ephemeral_results(core, ephemeral_results);
                crate::views::apply_verified(core, verified);
                #[cfg(debug_assertions)]
                self.commit_checked(steps);
                #[cfg(feature = "faults")]
                let killed = self.core.boundaries(&seqs);
                self.core.retire_settled();
                #[cfg(feature = "faults")]
                if let Some(boundary) = killed {
                    return Err(KernelError::Killed(Box::new(boundary)));
                }
                Ok(value)
            }
            Err(error) => {
                idle::rollback_core(core, store)?;
                match refused {
                    Some(refusal) => Err(KernelError::Refused(*refusal)),
                    None => Err(KernelError::Store(error)),
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn transact_for_test<T>(
        &mut self,
        f: impl FnOnce(&mut Core, &mut Txn<'_, Full>) -> Result<T, Abort>,
    ) -> Result<T, KernelError> {
        self.transact(f)
    }

    #[cfg(test)]
    pub(crate) fn append_for_test(&mut self, entries: Vec<NewEntry>) -> Result<(), KernelError> {
        self.transact(|core, tx| {
            core.append(tx, entries)?;
            Ok(())
        })
    }

    /// Admits an Intent through Admit, Decide, Pin, Acquire and Record in one transaction.
    pub fn submit(&mut self, intent: Intent, now: Timestamp) -> Result<Submitted, KernelError> {
        self.submit_inner(intent, None, now)
    }

    pub(crate) fn submit_inner(
        &mut self,
        intent: Intent,
        cause: Option<crate::CausalLineage>,
        now: Timestamp,
    ) -> Result<Submitted, KernelError> {
        if intent.capability.as_str() == crate::approval::APPROVAL_SAVE {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_CAPABILITY_KERNEL,
                format!(
                    "{} is submitted by the kernel when a person replies always to an ask; reply always to the ask instead",
                    intent.capability
                ),
            )
            .into());
        }
        // A restored daemon admits nothing new before its ownership is established; a retry
        // of an admitted key is answered as ever.
        let key_known = self
            .core
            .lookup_key(&Scope::of(&intent), &intent.key)
            .is_some();
        if let Some(refused) = self.core.authority.refusal(intent.capability.as_str())
            && !key_known
        {
            return Err(refused.into());
        }
        // Below the store's floor nothing new is admitted; a retry of an admitted key is
        // not new and is answered as ever.
        if !key_known && let Err(low) = self.store.admit() {
            // A transient refusal, as giving way is: the daemon takes nothing new for now,
            // and the same call succeeds once space is freed (F51).
            return Err(Refusal::new(
                Code::AuthorityUnavailable,
                reason::SW_STORE_HEADROOM,
                low.to_string(),
            )
            .retryable()
            .into());
        }
        let mut intent = intent;
        self.transact(|core, tx| {
            // A proxy's delegation names no grant of this log: the daemon that carried it
            // checked the run's grant in its own (crate::proxy).
            crate::delegation::admit_intent_delegation(core, tx, &mut intent, now)?;
            crate::observability::submit_with_cause(core, tx, intent, false, cause, now)
        })
    }

    /// Checks the delegation a run presents against the grant it names: the same run,
    /// ceiling and person, an expiry no later than the grant's, and a grant that holds now.
    /// A read is admitted while the run's admission bucket is empty; an Intent is not.
    pub fn check_delegation(
        &self,
        principal: &Principal,
        delegation: &crate::principal::Delegation,
        acting: crate::delegation::Acting,
        now: Timestamp,
    ) -> Result<crate::delegation::Grant, Refusal> {
        crate::delegation::check(&self.core, principal, delegation, acting, now)
    }

    /// The grant `operation` is, as it stands at `now`; none for any other Operation.
    pub fn grant(
        &self,
        operation: OperationId,
        now: Timestamp,
    ) -> Option<crate::delegation::Grant> {
        let record = self.core.operation_of(operation)?;
        crate::delegation::grant(&self.core, record, now)
    }

    /// The grant `granted_by` names, as it stands at `now`.
    pub fn grant_by_decision(
        &self,
        granted_by: DecisionId,
        now: Timestamp,
    ) -> Result<crate::delegation::Grant, Refusal> {
        crate::delegation::by_decision(&self.core, granted_by, now)
    }

    /// Records a delegated run's read on the grant that delegated to it.
    pub fn record_read(
        &mut self,
        read: &crate::delegation::Read,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        self.transact(|core, tx| crate::delegation::record_read(core, tx, read, now))
    }

    /// Records on the proxy record `record` what it ran (crate::proxy): the Operation the
    /// audience admitted. A record that ended, or that already names it, records nothing.
    pub fn record_proxied(
        &mut self,
        record: OperationId,
        ran: crate::proxy::ProxiedRef,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        let Some(op) = self.core.operation_of(record) else {
            return Err(KernelError::Refused(Refusal::new(
                Code::Failed,
                reason::SW_OPERATION_UNKNOWN,
                format!("no proxy record {record}"),
            )));
        };
        if op.capability.as_str() != crate::proxy::PROXY {
            return Err(KernelError::Refused(Refusal::new(
                Code::Failed,
                reason::SW_PROXY_CREDENTIAL,
                format!("{record} is not a proxy record"),
            )));
        }
        if op.settled() || self.proxied(record).contains(&ran) {
            return Ok(());
        }
        self.transact(|core, tx| {
            let entry = NewEntry::new(
                record,
                now,
                Body::Admitted(Admitted::Proxied {
                    key: ran.key.clone(),
                    proxied: ran,
                }),
            )?;
            core.append(tx, vec![entry])?;
            Ok(())
        })
    }

    /// The ceiling check of `intent` under its delegation here, as admission would read it
    /// before any policy layer; none for an Intent without a delegation or a capability this
    /// registry does not hold. A daemon checks a delegated run's Intent so before it carries
    /// it to another daemon, so the proxy never reaches past the grant here.
    pub fn ceiling_of(
        &self,
        intent: &Intent,
        now: Timestamp,
    ) -> Option<crate::policy::CeilingCheck> {
        intent.delegation.as_ref()?;
        let decl = self.core.registry.get(&intent.capability)?;
        let question = Question {
            principal: intent.principal.clone(),
            delegation: intent.delegation.clone(),
            action: intent.capability.to_string(),
            effect_class: Some(decl.class()),
            resources: pipeline::resources(&self.core, decl, &intent.arguments, &intent.context),
            destination: None,
            facts: Default::default(),
            intent: None,
            context: intent.context.clone(),
        };
        let id = DecisionId::from_parts(now, 0);
        crate::policy::evaluate(&question, &[], &self.core.policy, id, now)
            .trace
            .ceiling_check
    }

    /// What the proxy record `record` ran, in order.
    pub fn proxied(&self, record: OperationId) -> Vec<crate::proxy::ProxiedRef> {
        self.journal(record)
            .iter()
            .filter_map(|e| {
                if let Body::Admitted(Admitted::Proxied { proxied, .. }) = &e.body {
                    Some(proxied.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    /// The Operation another daemon admitted for `id` under a proxy record of this log, with
    /// the record and its arguments: what this daemon carried there.
    pub fn carried(
        &self,
        id: OperationId,
    ) -> Option<(OperationId, crate::proxy::ProxiedRef, Value)> {
        self.core
            .records
            .values()
            .filter(|r| r.capability.as_str() == crate::proxy::PROXY)
            .find_map(|r| {
                self.proxied(r.id)
                    .into_iter()
                    .find(|ran| ran.operation == id && ran.authority != self.core.daemon)
                    .map(|ran| (r.id, ran, r.arguments.clone()))
            })
    }

    /// Registers a capability `run` wrote for itself, in its own registry Generation on its
    /// grant in force, and answers that Generation.
    pub fn register_run(
        &mut self,
        run: &Principal,
        manifest: crate::delegation::RunManifest,
        now: Timestamp,
    ) -> Result<u64, KernelError> {
        self.transact(|core, tx| crate::delegation::register(core, tx, run, manifest, now))
    }

    /// The export View of the tree under `operation`: its records, entries and evidence,
    /// which the journal adapters write as a trajectory and as spans.
    pub fn export(&self, operation: OperationId) -> Result<crate::export::Tree, Refusal> {
        crate::export::tree(&self.core, operation)
    }

    /// What a retried call reaches: the key of `principal`'s latest root Operation of
    /// `capability` with these `arguments`, while it is in flight or once it succeeded with
    /// no other write of the principal's since, and the principal's latest root write.
    pub fn retried(
        &self,
        principal: &Principal,
        capability: &CapabilityName,
        arguments: &Value,
    ) -> (Option<IntentKey>, Option<OperationId>) {
        pipeline::retried_write(&self.core, principal, capability, arguments)
    }

    /// The name of every View this kernel serves: the ones it folds, its packets and its
    /// built-in Views, in name order.
    pub fn view_names(&self) -> Vec<String> {
        crate::views::names(&self.core)
    }

    /// The arguments each View that requires any cannot be read without, in name order.
    pub fn view_arguments(&self) -> Vec<(String, Vec<crate::packet::ViewArgument>)> {
        crate::views::arguments(&self.core)
    }

    /// What `capability` is, as `principal` may see it: its summary, guidance, example and
    /// what each argument means.
    pub fn describe(
        &self,
        principal: &Principal,
        capability: &str,
    ) -> Option<crate::describe::Describe> {
        crate::describe::describe_of(&self.core, principal, capability)
    }

    /// Delivers an Intent to an existing Operation from `by`, the principal the transport
    /// authenticated. The delivery is decided as its own `kernel.operation.<kind>.v1`
    /// question, with who `by` is to the Operation as the kernel's fact, and the Decision is
    /// recorded in the same transaction as the admitted entry.
    pub fn deliver(
        &mut self,
        to: OperationId,
        intent: OperationIntent,
        by: &Principal,
        now: Timestamp,
    ) -> Result<Submitted, KernelError> {
        let Some(record) = self.core.operation_of(to).cloned() else {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_OPERATION_UNKNOWN,
                format!("no Operation {to}"),
            )
            .into());
        };
        if let crate::restore::Authority::Transferring { transfer, .. } = self.core.authority {
            // Before its ownership is established a restored daemon takes only the
            // establishment of its transfer and the give-way of its lifetime.
            let allowed = match &intent {
                OperationIntent::Establish { .. } => to == transfer,
                OperationIntent::GiveWay { .. } => to == self.core.lifetime,
                OperationIntent::Cancel { .. }
                | OperationIntent::Steer { .. }
                | OperationIntent::Queue { .. }
                | OperationIntent::Answer { .. }
                | OperationIntent::Undo { .. }
                | OperationIntent::Abandon { .. }
                | OperationIntent::Trigger { .. }
                | OperationIntent::Note { .. }
                | OperationIntent::Resolve { .. } => false,
            };
            if !allowed && let Some(refused) = self.core.authority.refusal(intent.capability()) {
                return Err(refused.into());
            }
        }
        if delivered(&self.core, &record, &intent)? {
            // An undo sent again answers the reverse it made, as its first delivery did.
            let operation = match intent {
                OperationIntent::Undo { .. } => record.compensation.unwrap_or(to),
                OperationIntent::Cancel { .. }
                | OperationIntent::Steer { .. }
                | OperationIntent::Queue { .. }
                | OperationIntent::Answer { .. }
                | OperationIntent::Abandon { .. }
                | OperationIntent::GiveWay { .. }
                | OperationIntent::Trigger { .. }
                | OperationIntent::Note { .. }
                | OperationIntent::Resolve { .. }
                | OperationIntent::Establish { .. } => to,
            };
            return Ok(Submitted::Existing { operation });
        }
        let giving_way = matches!(intent, OperationIntent::GiveWay { .. });
        let abandon = matches!(intent, OperationIntent::Abandon { .. });
        let answer = self.transact(|core, tx| {
            decide_delivery(core, tx, &record, &intent, by, now)?;
            deliver(core, tx, &record, intent, by, now)
        })?;
        if giving_way {
            self.core.lifetime_state = Lifetime::GivingWay;
        }
        if abandon {
            // An abandoned attempt's answer is refused when it arrives.
            self.core.running.remove(&to);
        }
        Ok(answer)
    }

    /// Takes an effect's answer back: matched to its running Operation by attempt, refused
    /// if the attempt is not the one running, then published and settled.
    pub fn effect_done(&mut self, done: EffectDone, now: Timestamp) -> Result<(), KernelError> {
        let operation = done.attempt.operation;
        let matches = self
            .core
            .running
            .get(&operation)
            .is_some_and(|r| r.request.attempt == done.attempt);
        if !matches {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_EFFECT_STALE,
                format!("{operation} has no running attempt {:?}", done.attempt),
            )
            .into());
        }
        let Some(running) = self.core.running.remove(&operation) else {
            return Ok(());
        };
        let request = running.request.clone();
        let result = self.transact(|core, tx| effect_done(core, tx, &request, done.outcome, now));
        match result {
            Ok(()) => Ok(()),
            Err(KernelError::Refused(refusal)) => {
                let last_entry = last_begun(&self.core, operation).map(|(seq, _)| EntryRef {
                    seq,
                    kind: EntryKind::EffectBegun,
                });
                match self.transact(|core, tx| {
                    crate::pipeline_settle::fallback_conclude_refused_effect(
                        core, tx, operation, last_entry, &refusal, now,
                    )
                }) {
                    Ok(()) => Ok(()),
                    Err(fallback_err @ KernelError::Store(_)) => {
                        self.core.running.insert(operation, running);
                        Err(fallback_err)
                    }
                    Err(_) => Err(KernelError::Refused(refusal)),
                }
            }
            Err(error) => {
                self.core.running.insert(operation, running);
                Err(error)
            }
        }
    }

    /// The driver lost the worker running `attempt` without an answer: it stopped, or it
    /// hangs past the driver's deadline. The kernel fences and releases the busy claim the
    /// worker presents, so nothing the worker does from now on passes a fence check and its
    /// late answer names a stale attempt, and the next step recovers the Operation by its
    /// effect class, counting the loss against the restart limit. Nothing is journaled: the
    /// next `effect_begun`, or the result at the limit, is the Operation's next entry.
    pub fn effect_lost(&mut self, attempt: Attempt) -> Result<(), KernelError> {
        self.finish_interrupted(attempt, None)
    }

    /// An attempt ran past the driver's awake deadline. Fences and releases the busy claim
    /// atomically: `RepeatableRead` settles `Failed` (`SW_EFFECT_TIMEOUT`) with zero restart
    /// amplification (and recurring reads fail only this sample as transient); writes enter
    /// recovery unchanged.
    pub fn effect_timed_out(
        &mut self,
        attempt: Attempt,
        waited: SignedDuration,
        wait_evidence: Option<sw_kernel_types::WaitEvidence>,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        let timeout = crate::pipeline_settle::TimeoutDetail {
            waited,
            evidence: wait_evidence,
            now,
        };
        self.finish_interrupted(attempt, Some(timeout))
    }

    fn finish_interrupted(
        &mut self,
        attempt: Attempt,
        timeout: Option<crate::pipeline_settle::TimeoutDetail>,
    ) -> Result<(), KernelError> {
        let op = attempt.operation;
        let Some(class) = self
            .core
            .running
            .get(&op)
            .filter(|r| r.request.attempt == attempt)
            .map(|r| r.request.class)
        else {
            let msg = format!("{op} has no running attempt {attempt:?}");
            return Err(Refusal::new(Code::Failed, reason::SW_EFFECT_STALE, msg).into());
        };
        self.commit_interrupted(attempt, class, timeout)
    }

    /// Records how the wall clock moved apart from the host's awake time, as the driver
    /// measured it against the monotonic clock: a sleep, or a clock set back (crate::awake).
    pub fn clock_moved(&mut self, gap: crate::awake::ClockGap) {
        self.core.gaps.record(self.core.retention.last_seq, gap);
    }

    /// Due wakes, the expiry sweep, asks past their deadline, and every Operation ready to
    /// run, publish, settle or recover.
    pub fn step(&mut self, now: Timestamp) -> Result<Step, KernelError> {
        if idle::step_definitely_idle(&self.core, now) {
            self.core.retention.trim_read_caches();
            return Ok(Step {
                effects: Vec::new(),
                interrupts: std::mem::take(&mut self.core.interrupts),
                published: std::mem::take(&mut self.core.published),
                exit: false,
                overdue: Vec::new(),
            });
        }
        // Read before the step appends the wakes, which take them out of the index.
        let overdue = self.core.wake.overdue(now);
        self.core.headroom = self.store.headroom();
        let (started, handled, replan, exit) = self.transact(|core, tx| step(core, tx, now))?;
        if let crate::restore::Authority::Transferring { .. } = self.core.authority
            && crate::restore::Authority::of(&self.core) == crate::restore::Authority::Exclusive
        {
            // Established: every open write the copy holds may have been dispatched by the
            // original after the backup, so each is reconciled before it runs again.
            self.core.authority = crate::restore::Authority::Exclusive;
            let open = crate::restore::open_writes(&self.core);
            self.core.interrupted.extend(open);
        }
        let mut effects = Vec::new();
        for mut running in started {
            effects.push(running.request.clone());
            // The driver's copy carries the one-time code; the kernel keeps none.
            if let Some(reply) = &mut running.request.interaction {
                reply.code = None;
            }
            self.core
                .running
                .insert(running.request.attempt.operation, running);
        }
        for op in handled {
            self.core.interrupted.remove(&op);
            self.core.unanswered.remove(&op);
        }
        for op in replan {
            self.dispatch_stage(op, now)?;
        }
        for (parent, spec) in std::mem::take(&mut self.core.follow_ups) {
            self.follow_up(parent, &spec, now)?;
        }
        for op in std::mem::take(&mut self.core.compactions_due) {
            let (deleted, outbox_pruned) =
                self.transact(|core, tx| crate::own::compact(core, tx, op, now))?;
            crate::own::reclaim_after_compact(&mut self.store, &deleted, outbox_pruned);
        }
        Ok(Step {
            effects,
            interrupts: std::mem::take(&mut self.core.interrupts),
            published: std::mem::take(&mut self.core.published),
            exit,
            overdue,
        })
    }

    /// Loses the worker of `operation`, as the sweep's `kill_worker` does: an effect in
    /// flight is lost as [`Kernel::effect_lost`] loses it, and a live composite's
    /// scheduling is lost until it next has work and resumes.
    #[cfg(feature = "faults")]
    pub fn lose_worker(&mut self, operation: OperationId) -> Result<(), KernelError> {
        if let Some(running) = self.core.running.get(&operation) {
            let attempt = running.request.attempt;
            return self.effect_lost(attempt);
        }
        if self
            .core
            .records
            .get(&operation)
            .is_some_and(|r| live_composite(&self.core, r))
        {
            self.core.lost.insert(operation);
        }
        Ok(())
    }

    /// Dispatches the next stage of composite `op` in its own transaction. A child the
    /// kernel refuses fails the composite, aborting its live children, and nothing else.
    fn dispatch_stage(&mut self, op: OperationId, now: Timestamp) -> Result<(), KernelError> {
        let Some(record) = self.core.records.get(&op).cloned() else {
            return Ok(());
        };
        let Some(composite) = self
            .core
            .registry
            .get(&record.capability)
            .and_then(|d| d.composite.clone())
        else {
            return Ok(());
        };
        if record.cancel_requested
            && let Some(plan) = composite.cleanup.clone()
        {
            return self.dispatch_cleanup(&record, &plan, now);
        }
        match self.transact(|core, tx| dispatch_planned(core, tx, &record, &composite, now)) {
            Ok(_) => Ok(()),
            Err(KernelError::Refused(refusal)) => self.transact(|core, tx| {
                let aborted = Conclusion::failed(
                    TerminalKind::Cancelled,
                    Code::Failed,
                    reason::SW_CANCELLED,
                    "its composite could not dispatch a child",
                );
                for child in core.live_children(&record) {
                    core.abort(tx, child, &aborted, None, now)?;
                }
                core.conclude(
                    tx,
                    op,
                    Conclusion::failed(
                        TerminalKind::Failed,
                        refusal.code,
                        refusal.reason.clone(),
                        format!("a child could not be dispatched: {}", refusal.message),
                    ),
                    now,
                )
            }),
            Err(other) => Err(other),
        }
    }

    /// Dispatches cancelled composite `record`'s cleanup child, keyed [`CLEANUP_KEY`], in
    /// its own transaction, with the composite's wait on it. A cleanup the kernel refuses,
    /// such as one its Decision denies, ends the composite cancelled and says the cleanup
    /// did not run.
    fn dispatch_cleanup(
        &mut self,
        record: &Operation,
        plan: &crate::registry::CleanupPlan,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        let dispatched = self.transact(|core, tx| {
            let Some(spec) = crate::composite::cleanup_child(core, tx, record, plan)? else {
                return Ok(());
            };
            let spec = crate::registry::ChildSpec {
                key: Some(kernel_key(crate::registry::CLEANUP_KEY)?),
                background: false,
                after: Vec::new(),
                ..spec
            };
            let intent = pipeline::child_intent(record, &spec, 0, now)?;
            let mut child = crate::entry::ChildRef {
                key: intent.key.clone(),
                capability: intent.capability.clone(),
                id: None,
                background: false,
                authority: None,
            };
            core.append(
                tx,
                vec![NewEntry::new(
                    record.id,
                    now,
                    Body::Admitted(Admitted::Child {
                        child: child.clone(),
                    }),
                )?],
            )?;
            let lender = crate::lend::lender_of(core, tx, record)?;
            let how = crate::observability::ChildDispatch {
                lender: lender.as_ref(),
                ..Default::default()
            };
            let id = crate::observability::submit_with_cause_opts(
                core, tx, intent, false, None, how, now,
            )?
            .operation();
            child.id = Some(id);
            core.append(
                tx,
                vec![
                    NewEntry::new(record.id, now, Body::Admitted(Admitted::Child { child }))?,
                    NewEntry::new(
                        record.id,
                        now,
                        Body::Admitted(Admitted::Wait {
                            subjects: vec![WaitSubject::OperationSettled(id)],
                            policy: WaitPolicy::AllSettled,
                            until: None,
                            ask: None,
                            interaction: None,
                            deadline: None,
                            purpose: None,
                        }),
                    )?,
                ],
            )
            .map(|_| ())
        });
        match dispatched {
            Ok(_) => Ok(()),
            Err(KernelError::Refused(refusal)) => self.transact(|core, tx| {
                let mut ended = crate::composite::cancelled();
                ended.stated = Some(crate::interaction::Checked {
                    output: serde_json::Map::new(),
                    summary: format!(
                        "Cancelled; its cleanup could not be dispatched: {}",
                        refusal.message
                    ),
                });
                core.conclude(tx, record.id, ended, now)
            }),
            Err(other) => Err(other),
        }
    }

    /// The earliest stored wake instant, including ask deadlines and contested Lease expiries.
    pub fn next_wake(&self) -> Option<Timestamp> {
        let next_ask = self.core.wake.next_ask_deadline(|op| {
            self.core.records.get(&op).is_some_and(|r| {
                !r.settled() && r.waiting.as_ref().is_some_and(|w| w.ask.is_some())
            })
        });
        [
            self.core.wake.next_wake(),
            self.core.leases.next_fence_wake(),
            next_ask,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// One View page.
    pub fn view(&self, request: ViewRequest, now: Timestamp) -> Result<ViewPage, Refusal> {
        if request.view == crate::evidence::VIEW {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_VIEW_UNKNOWN,
                "the evidence View records a Decision for each read: read it through Kernel::read",
            ));
        }
        view(&self.core, request, now)
    }

    /// One View page, where a read may record a Decision: the `evidence` View decides each
    /// read as an `information.transfer` question about the reference to the reader's
    /// destination and records it before anything is read; every other View is
    /// [`Kernel::view`].
    pub fn read(&mut self, request: ViewRequest, now: Timestamp) -> Result<ViewPage, Refusal> {
        if request.view != crate::evidence::VIEW {
            return view(&self.core, request, now);
        }
        let unknown = |message: String| {
            Refusal::new(
                Code::UnknownCapability,
                reason::SW_EVIDENCE_UNKNOWN,
                message,
            )
        };
        // What an agent passed instead of an evidence reference, read in the baselines of
        // 2026-11-08: an Operation's ID or its View's URI.
        let not_evidence = |asked: &str, why: String| {
            let operation = asked
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|part| part.starts_with("op_"));
            let next = match operation {
                Some(op) => format!(
                    "{asked} names an Operation, not evidence: read sw://views/operation?operation={op} for its journal, notes and result, and the evidence its result links as sw://evidence/<ev_ID>."
                ),
                None => "Name an ev_ reference that a result's links or a View's evidence list, as sw://evidence/<ev_ID>.".to_owned(),
            };
            unknown(why).with_hint(next)
        };
        let asked = request.arguments.get("ref").ok_or_else(|| {
            unknown("the evidence View names a ref".into()).with_hint(
                "Read sw://evidence/<ev_ID> with an ev_ reference that a result's links or a View's evidence list.",
            )
        })?;
        let reference: crate::id::EvidenceId = asked
            .parse()
            .map_err(|e| not_evidence(asked, format!("ref: {e}")))?;
        let selector = request
            .arguments
            .get("selector")
            .cloned()
            .unwrap_or_default();
        let principal = request
            .principal
            .clone()
            .unwrap_or(Principal::Daemon(self.core.daemon));
        // A reader names where the content goes: its own destination, or a model it sends
        // the content to, never wider. An agent run's destination is always its model.
        let destination = match request.arguments.get("destination") {
            Some(named)
                if named.starts_with("model:") && !matches!(principal, Principal::Agent { .. }) =>
            {
                named.clone()
            }
            _ => crate::evidence::destination(&principal),
        };
        let stored = self
            .store
            .with_reader(|conn| {
                crate::log::LogReader::retained_conn(conn, reference).map_err(|e| {
                    StoreError::Statement(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
                })
            })
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_STORE, e.to_string()))?;
        let Some(artifact) = stored else {
            return Err(unknown(format!(
                "no evidence {reference} is visible to {principal}"
            )));
        };
        let cached_requested = request.arguments.get("cached").is_some_and(|v| v == "true");
        let (decision_id, served_from_cache) = match crate::revocation::authorize_evidence_read(
            self,
            &artifact,
            &principal,
            &destination,
            cached_requested,
            now,
        )? {
            crate::revocation::EvidenceAccess::Cached => (None, true),
            crate::revocation::EvidenceAccess::Decided(id) => (Some(id), false),
        };
        let budget = Budget {
            rows: request.budget.rows,
            bytes: Some(
                request
                    .budget
                    .bytes
                    .map_or(Budget::PACKET.bytes.unwrap_or(8192), |b| {
                        b.min(Budget::PACKET.bytes.unwrap_or(8192))
                    }),
            ),
        };
        let budget_bytes = budget.bytes.unwrap_or(8192);
        let mut rows = crate::evidence::rows(&artifact, &selector, budget_bytes).map_err(|e| {
            // The members a reader can select instead, from the document's top.
            let members: Vec<String> = match &artifact.body {
                serde_json::Value::Object(m) => m
                    .keys()
                    .take(12)
                    .map(|k| format!("/{}", k.replace('~', "~0").replace('/', "~1")))
                    .collect(),
                serde_json::Value::Array(items) if !items.is_empty() => {
                    vec![format!("/0 to /{}", items.len() - 1)]
                }
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::String(_)
                | serde_json::Value::Array(_) => Vec::new(),
            };
            let next = if members.is_empty() {
                format!("Read sw://evidence/{reference} with no selector for the whole document.")
            } else {
                format!(
                    "Its document's members are {}: read sw://evidence/{reference} with one of them as the selector, or with none for the whole document.",
                    members.join(", ")
                )
            };
            Refusal::new(Code::Failed, reason::SW_EVIDENCE_SELECTOR, e.to_string()).with_hint(next)
        })?;
        let truncated = crate::evidence_bound::bound_rows(&mut rows, budget_bytes);
        let at = cursor(&self.core);
        let size = |row: &crate::evidence::EvidenceRow| {
            serde_json::to_string(row)
                .ok()
                .and_then(|t| sw_digest::canonical_len(&t).ok())
                .unwrap_or(usize::MAX / 2)
        };
        let cut = crate::fold::cut(&rows, size, |_| false, budget, at, request.offset);
        let mut omissions = cut.omissions;
        let complete = crate::evidence_bound::record_omissions(
            &mut omissions,
            &truncated,
            &cut.kept,
            reference,
            budget_bytes,
        );
        let fold = sw_digest::digest::<sw_digest::Fold>(
            &json!({"view": crate::evidence::VIEW, "fold": "kernel.v1"}).to_string(),
        )
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
        Ok(ViewPage {
            view: crate::evidence::VIEW.into(),
            fold,
            cursor: at,
            budget,
            rows: cut
                .kept
                .iter()
                .filter_map(|&i| rows.get(i).and_then(|r| serde_json::to_value(r).ok()))
                .collect(),
            coverage: vec![crate::fold::Coverage {
                source: artifact.operation.to_string(),
                status: CoverageStatus::Checked,
                freshness: crate::fold::Freshness::Current,
                complete,
                observed_at: Some(artifact.retained_at),
                received_at: None,
                detail: served_from_cache
                    .then(|| "served from cache within declared access-validity Decision".into()),
            }],
            omissions,
            skipped: Vec::new(),
            scope: Some(json!({
                "principal": principal.to_string(),
                "destination": destination,
                "decision": decision_id.map(|id| id.to_string()),
                "cached": served_from_cache,
            })),
            current: None,
            contradictions: Vec::new(),
            evidence: vec![crate::evidence::EvidenceRef {
                reference,
                operation: artifact.operation,
                selector: selector.clone(),
                content: artifact.content,
            }],
            arguments: Some(json!({"ref": reference.to_string(), "selector": selector})),
        })
    }

    pub(crate) fn run_in_tx<T>(
        &mut self,
        f: impl FnOnce(&mut Core, &mut Txn<'_, Full>) -> Result<T, Abort>,
    ) -> Result<T, KernelError> {
        self.transact(f)
    }

    pub(crate) fn store_reader(&self) -> Result<sw_store::Reader, KernelError> {
        Ok(self.store.reader()?)
    }

    pub(crate) fn artifact_is_secret(&self, operation: OperationId) -> bool {
        self.core
            .operation_of(operation)
            .and_then(|record| self.core.decl_for(record))
            .is_some_and(|decl| decl.secret)
    }

    /// Dispatches one child a recurring read's result asked for, as a background child of
    /// the read, and records it on the read: with its Operation once admitted, or with
    /// none when the kernel refused it, such as for a Lease another Operation holds or a
    /// Generation that moved, so the read's record shows why nothing ran.
    fn follow_up(
        &mut self,
        parent: OperationId,
        spec: &crate::registry::ChildSpec,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        let Some(record) = self.core.records.get(&parent).cloned() else {
            return Ok(());
        };
        if !crate::schedule::recurs(&record) {
            return Ok(());
        }
        let Ok(intent) = pipeline::child_intent(&record, spec, 0, now) else {
            return Ok(());
        };
        let child = |id: Option<OperationId>| crate::entry::ChildRef {
            key: intent.key.clone(),
            capability: intent.capability.clone(),
            id,
            background: true,
            authority: None,
        };
        let refused_child = child(None);
        let admitted = self.transact(|core, tx| {
            let submitted = submit(core, tx, intent.clone(), true, now)?;
            if let Submitted::Accepted { operation, .. } | Submitted::Asked { operation, .. } =
                &submitted
            {
                let entry = NewEntry::new(
                    parent,
                    now,
                    Body::Admitted(Admitted::Child {
                        child: child(Some(*operation)),
                    }),
                )?;
                core.append(tx, vec![entry])?;
            }
            Ok(())
        });
        match admitted {
            Ok(()) => Ok(()),
            Err(KernelError::Refused(_)) => self.transact(|core, tx| {
                let entry = NewEntry::new(
                    parent,
                    now,
                    Body::Admitted(Admitted::Child {
                        child: refused_child.clone(),
                    }),
                )?;
                core.append(tx, vec![entry])?;
                Ok(())
            }),
            Err(other) => Err(other),
        }
    }

    /// When this daemon's heartbeat last ran, if it runs one.
    pub fn heartbeat(&self) -> Option<Timestamp> {
        crate::own::last_heartbeat(&self.core)
    }

    /// A source budget's bucket as it reads at `now`.
    pub fn bucket(
        &self,
        key: &crate::bucket::BucketKey,
        now: Timestamp,
    ) -> Option<crate::bucket::Bucket> {
        self.core.buckets.row(key, now)
    }

    /// Takes every token from the bucket `key`, as another reader of the same source
    /// would: the sweep's and the harness's `exhaust_budget` fault.
    #[cfg(feature = "faults")]
    pub fn exhaust_budget(
        &mut self,
        key: &crate::bucket::BucketKey,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        self.transact(|core, tx| {
            if let Some(row) = core.buckets.row(key, now) {
                // The whole tokens; a fraction left cannot pay for a read.
                let whole = row.tokens.floor();
                if whole >= 1.0 {
                    let n = u32::try_from(whole as u64).unwrap_or(u32::MAX);
                    let _ = core.buckets.take(tx, key, now, n)?;
                }
            }
            Ok(())
        })
    }

    /// The keyed-latest Views this kernel folds that differ from the same Views rebuilt
    /// from the log as the store holds it now, by name. Compaction must leave none.
    pub fn views_differing_from_the_log(&self) -> Result<Vec<String>, KernelError> {
        let mut rebuilt: Views = self
            .core
            .views
            .iter()
            .map(|(name, folded)| (name.clone(), FoldedView::new(folded.decl.clone())))
            .collect();
        let mut router = self.core.router.as_ref().map(|r| {
            let mut fresh = r.clone();
            fresh.fold = crate::fold::KeyedLatest::new(r.fold.spec());
            fresh.contexts.clear();
            fresh
        });
        let snapshots = self.store.reader()?;
        let through = crate::snapshot::load(&snapshots, &mut rebuilt, router.as_mut())?.through;
        let log = self.reader()?;
        let mut journals: BTreeMap<OperationId, Vec<Entry>> = BTreeMap::new();
        let logged = log.after(Seq::ZERO, usize::MAX)?;
        let refused: BTreeSet<OperationId> = logged
            .iter()
            .filter_map(|l| l.entry.as_ref().err()?.operation)
            .collect();
        for logged in logged {
            let entry = match logged.entry {
                Ok(entry) if !refused.contains(&entry.operation) => entry,
                Ok(_) | Err(_) => {
                    for (name, folded) in &mut rebuilt {
                        if through.get(name).is_none_or(|&t| logged.cursor.seq > t) {
                            folded.skip(logged.cursor.seq);
                        }
                    }
                    continue;
                }
            };
            let journal = journals.entry(entry.operation).or_default();
            journal.push(entry.clone());
            let Ok(record) = fold(journal) else {
                continue;
            };
            let artifact = |r| log.artifact(r).ok().flatten();
            if let Body::Result(result) = &entry.body {
                fold_views(
                    &mut rebuilt,
                    None,
                    &self.core.registry,
                    &record,
                    result,
                    (entry.at, logged.cursor.seq, began(journal), &through),
                    &artifact,
                    None,
                );
            }
            fold_notifications(
                router.as_mut(),
                &through,
                &record,
                journal,
                &entry,
                logged.cursor.seq,
                &artifact,
            );
        }
        let mut differing: Vec<String> = self
            .core
            .views
            .iter()
            .filter(|(name, folded)| rebuilt.get(*name).is_none_or(|r| r != *folded))
            .map(|(name, _)| name.clone())
            .collect();
        if let (Some(rebuilt), Some(kept)) = (&router, &self.core.router)
            && (rebuilt.fold != kept.fold || rebuilt.contexts != kept.contexts)
        {
            differing.push(crate::notify::VIEW.to_owned());
        }
        Ok(differing)
    }
}

/// The `effect_begun` an interrupted or rerun effect continues from.
pub(super) fn last_begun(core: &Core, operation: OperationId) -> Option<(Seq, Timestamp)> {
    core.journals
        .get(&operation)?
        .iter()
        .rev()
        .find_map(|e| match e.body {
            Body::EffectBegun(_) => Some((e.seq, e.at)),
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::Receipt(_)
            | Body::Result(_)
            | Body::Published(_)
            | Body::Settled(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => None,
        })
}

/// The disposition of the newest receipt, when it came from a reconciliation.
fn last_disposition(record: &Operation) -> Option<DispositionKind> {
    record.receipts.last().and_then(|r| r.disposition)
}

/// Where a write's last process loss fell, read from its journal as the newer of its last
/// `effect_begun` and its last `resume` (F41). A run writes `effect_begun`. A lookup writes
/// no entry of its own, so the recovery that begins one after a loss writes a `resume`,
/// which counts that loss, and the restore's establishment writes one for the lookup it
/// owes (crate::restore::Recovery). The transitions:
///
/// - `Run` to `Lookup` when a `resume` is appended.
/// - `Lookup` to `Run` when an `effect_begun` is appended: the lookup found the effect
///   absent and it runs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastLoss {
    /// During the write's effect, or with nothing written since it was accepted.
    Run,
    /// During a lookup, or before the lookup a `resume` owes began.
    Lookup,
}

impl LastLoss {
    fn of(core: &Core, operation: OperationId) -> LastLoss {
        let newest = core.journals.get(&operation).and_then(|journal| {
            journal.iter().rev().find_map(|e| match &e.body {
                Body::EffectBegun(_) => Some(LastLoss::Run),
                Body::Admitted(admitted) => {
                    matches!(admitted, Admitted::Resume { .. }).then_some(LastLoss::Lookup)
                }
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::Receipt(_)
                | Body::Result(_)
                | Body::Published(_)
                | Body::Settled(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => None,
            })
        });
        newest.unwrap_or(LastLoss::Run)
    }
}

/// Whether the write already began a run at `restart`: a second run at the same count would
/// pass the restart limit unseen.
fn ran_at(core: &Core, operation: OperationId, restart: RestartCount) -> bool {
    core.journals.get(&operation).is_some_and(|journal| {
        journal
            .iter()
            .any(|e| matches!(&e.body, Body::EffectBegun(b) if b.restart == restart))
    })
}

/// The restart count a reconcilable write's effect runs again at once its lookup found it
/// absent: the `resume` before the lookup already counted the loss, and a lost answer, which
/// lost no process, counts at the rerun. No recovery checked the limit for that second
/// count, so the rerun's caller does: a write whose every answer is lost and proved absent
/// would otherwise run again without end.
fn rerun_after_absence(core: &Core, record: &Operation) -> RestartCount {
    match LastLoss::of(core, record.id) {
        LastLoss::Lookup => record.restarts,
        LastLoss::Run => RestartCount::new(record.restarts.get() + 1),
    }
}

/// An effect's answer, published and settled. A reconcilable write's lookup is concluded by
/// the recovery table ([`crate::reconcile::Recovery`]): a pending answer waits on a time
/// subject within the recovery budget, and an absent one is recorded for the rerun. Every
/// lookup's answer is a receipt with the attempt it asked about.
fn effect_done(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    request: &EffectRequest,
    outcome: EffectOutcome,
    now: Timestamp,
) -> Result<(), Abort> {
    let operation = request.attempt.operation;
    let last = last_begun(core, operation);
    let observed = |revision: Option<String>, budget_ends: Option<Timestamp>| ObservedAttempt {
        restart: request.attempt.restart,
        fence: request.attempt.fence.get(),
        revision,
        budget_ends,
        basis: None,
        read_as_pending: None,
    };
    let unknown = |provider: String, native: Value, why: crate::reconcile::Unresolved| Conclusion {
        state: TerminalKind::OutcomeUnknown,
        error: Some(crate::entry::ResultError {
            code: Code::OutcomeUnknown,
            reason: reason::SW_OUTCOME_UNKNOWN,
            message: why.message(),
            chain: Vec::new(),
            persistence: crate::reason::Persistence::Transient,
        }),
        receipt: Some((
            crate::effect::Receipt {
                provider,
                native,
                output: Default::default(),
                summary: String::new(),
                resource_generation: None,
            },
            Some(Reconciled {
                disposition: DispositionKind::Unknown,
                observation: observed(None, None),
            }),
        )),
        last_entry: last.map(|(seq, _)| EntryRef {
            seq,
            kind: EntryKind::EffectBegun,
        }),
        resource: crate::pipeline::ResourceDisposition::Keep,
        stated: None,
        artifacts: Vec::new(),
        stepped_workspace: None,
    };
    let fenced = crate::pipeline::is_fenced_for_completion(&core.leases, &request.fences);
    let record = core.records.get(&operation);
    let cancelled = record.is_some_and(|r| r.cancel_requested);
    let conclusion = match outcome {
        EffectOutcome::Asked(interaction) if !fenced && !cancelled => {
            return crate::ask::raise(core, tx, operation, &interaction, now);
        }
        EffectOutcome::Awaited(wait) if !fenced && !cancelled => {
            let entries =
                crate::wake::await_entries(core, operation, wait, last.map(|(seq, _)| seq), now)?;
            core.append(tx, entries)?;
            return Ok(());
        }
        EffectOutcome::Asked(_) | EffectOutcome::Awaited(_) if !fenced => Conclusion::failed(
            TerminalKind::Cancelled,
            Code::Failed,
            reason::SW_CANCELLED,
            "cancelled while the step ran",
        ),
        EffectOutcome::Asked(_) | EffectOutcome::Awaited(_) => Conclusion::failed(
            TerminalKind::Failed,
            Code::LeaseHeld,
            reason::SW_LEASE_FENCED,
            "a fence moved while the step ran; its wait is not recorded",
        ),
        EffectOutcome::Checked(checked) => {
            if !fenced
                && request.capability.as_str() == crate::approval::APPROVAL_SAVE
                && let Some(pattern) = crate::approval::saved_pattern(&checked)
                && let Ok(saved) = core.policy.saved.with(pattern)
            {
                // A save recovered after a restart puts its pattern back into the policy
                // the restart read from the file before the save ran.
                core.policy.saved = saved;
            }
            if fenced {
                Conclusion::failed(
                    TerminalKind::Failed,
                    Code::LeaseHeld,
                    reason::SW_LEASE_FENCED,
                    "a fence moved while the step ran; its result is not published",
                )
            } else {
                Conclusion::checked(checked)
            }
        }
        EffectOutcome::Ran(Ok(receipt)) => {
            if fenced {
                let mut fenced = Conclusion::failed(
                    TerminalKind::Failed,
                    Code::LeaseHeld,
                    reason::SW_LEASE_FENCED,
                    "a fence moved while the effect ran; its result is not published",
                );
                fenced.receipt = Some((receipt, None));
                fenced
            } else {
                Conclusion::succeeded(receipt, None)
            }
        }
        EffectOutcome::Stepped(stepped) => {
            let (receipt, step) = *stepped;
            if fenced {
                let mut fenced = Conclusion::failed(
                    TerminalKind::Failed,
                    Code::LeaseHeld,
                    reason::SW_LEASE_FENCED,
                    "a fence moved while the step ran; it is not committed",
                );
                fenced.receipt = Some((receipt, None));
                fenced
            } else {
                // The step is committed in this transaction with the result, so the log
                // holds it exactly when it holds the result.
                let workspace = step.workspace.clone();
                match crate::workspace::commit(core, tx, operation, step, now)? {
                    Ok(snapshot) => {
                        let mut done = Conclusion::succeeded(receipt, None);
                        done.artifacts.push(snapshot);
                        done.stepped_workspace = Some(workspace);
                        done
                    }
                    Err(refusal) => {
                        let mut refused = Conclusion::failed(
                            TerminalKind::Failed,
                            refusal.code,
                            refusal.reason,
                            refusal.message,
                        );
                        refused.receipt = Some((receipt, None));
                        refused
                    }
                }
            }
        }
        EffectOutcome::Ran(Err(error))
            if error.code == Code::OutcomeUnknown
                && request.class == EffectClass::ReconcilableWrite
                && !fenced =>
        {
            // The effect may have happened and its answer was lost on the way back. No
            // process was lost, so nothing counts a restart: the next step asks the
            // provider about the same attempt, as recovery after a process loss would.
            core.unanswered.insert(operation);
            return Ok(());
        }
        EffectOutcome::Ran(Err(error)) => Conclusion {
            state: TerminalKind::Failed,
            error: Some(crate::entry::ResultError {
                code: error.code,
                reason: error.reason,
                message: error.message,
                chain: error.chain,
                persistence: crate::reason::Persistence::Transient,
            }),
            receipt: None,
            last_entry: last.map(|(seq, _)| EntryRef {
                seq,
                kind: EntryKind::EffectBegun,
            }),
            resource: crate::pipeline::ResourceDisposition::Release,
            stated: None,
            artifacts: Vec::new(),
            stepped_workspace: None,
        },
        EffectOutcome::Reconciled(answer) => {
            use crate::reconcile::Recovery;
            let budget = core
                .registry
                .get(&request.capability)
                .map_or(SignedDuration::ZERO, |d| d.recovery_budget);
            // The budget counts only time the host was awake (F50): its end moves by the
            // sleep reported since the pending answer that carries it, less any time the
            // clock was set back.
            let carried = core
                .records
                .get(&operation)
                .and_then(|r| r.receipts.last())
                .filter(|r| r.disposition == Some(DispositionKind::Pending))
                .and_then(|r| r.observation.as_ref())
                .and_then(|o| o.budget_ends)
                .map(|ends| {
                    let since = core
                        .journals
                        .get(&operation)
                        .and_then(|journal| {
                            journal
                                .iter()
                                .rev()
                                .find(|e| matches!(e.body, Body::Receipt(_)))
                        })
                        .map_or(Seq::ZERO, |e| e.seq);
                    ends.checked_add(core.gaps.since(since)).unwrap_or(ends)
                });
            let class = request.provider_class();
            match Recovery::of(answer, &class, &request.provider, budget, carried, now) {
                Recovery::Settle { receipt } => Conclusion::succeeded(
                    receipt,
                    Some(Reconciled {
                        disposition: DispositionKind::Completed,
                        observation: observed(None, None),
                    }),
                ),
                Recovery::ObserveAgain {
                    observation,
                    next,
                    budget_ends,
                    read_as,
                } => {
                    let entries = vec![
                        NewEntry::new(
                            operation,
                            now,
                            Body::Receipt(crate::entry::ReceiptRecorded {
                                provider: observation.provider,
                                native: observation.native,
                                disposition: Some(DispositionKind::Pending),
                                observation: Some(ObservedAttempt {
                                    read_as_pending: read_as,
                                    ..observed(None, Some(budget_ends))
                                }),
                            }),
                        )?,
                        NewEntry::new(
                            operation,
                            now,
                            Body::Admitted(Admitted::Wait {
                                subjects: vec![WaitSubject::Time(next)],
                                policy: WaitPolicy::Any,
                                until: Some(next),
                                ask: None,
                                interaction: None,
                                deadline: None,
                                purpose: None,
                            }),
                        )?,
                    ];
                    core.append(tx, entries)?;
                    return Ok(());
                }
                Recovery::RunAgain {
                    observation,
                    proof,
                    basis,
                } => {
                    let entry = NewEntry::new(
                        operation,
                        now,
                        Body::Receipt(crate::entry::ReceiptRecorded {
                            provider: observation.provider,
                            native: observation.native,
                            disposition: Some(DispositionKind::Absent),
                            observation: Some(ObservedAttempt {
                                basis: Some(basis),
                                ..observed(Some(proof.as_str().to_owned()), None)
                            }),
                        }),
                    )?;
                    core.append(tx, vec![entry])?;
                    return Ok(());
                }
                Recovery::EndUnknown {
                    provider,
                    native,
                    why,
                } => unknown(provider, native, why),
                Recovery::Fault {
                    provider,
                    native,
                    ends,
                } => {
                    // The provider promised an answer and gave none within the budget: the
                    // outcome stays unknown and the resource stays held, as for an unknown,
                    // but the Operation is faulted so the broken promise is seen.
                    let mut broken = unknown(
                        provider,
                        native,
                        crate::reconcile::Unresolved::ProviderCannotSay,
                    );
                    broken.state = TerminalKind::Faulted;
                    if let Some(error) = broken.error.as_mut() {
                        error.reason = reason::SW_PROVIDER_CLASS_BROKEN;
                        error.message = format!(
                            "{} declares itself authoritative and still answered that it cannot say when the recovery budget ran out at {ends}",
                            request.provider
                        );
                    }
                    broken
                }
            }
        }
    };
    let conclusion =
        crate::claims_fold::guard_conclusion(&core.views, core.records.get(&operation), conclusion);
    // A recurring read that ran is one read: it is published and the next is scheduled. A
    // read that failed with a permanent reason is not: it ends the Operation failed.
    let conclusion = match core.records.get(&operation).cloned() {
        Some(record) if crate::schedule::recurs(&record) => {
            let conclusion = crate::schedule::classify(core, conclusion);
            if crate::schedule::read_outcome(conclusion.state, conclusion.error.as_ref()) {
                return crate::schedule::conclude_read(core, tx, &record, conclusion, now);
            }
            conclusion
        }
        _ => conclusion,
    };
    // A start that loads a bundle wakes every Operation paused on one of its capabilities,
    // in the transaction that records the start's result.
    if request.capability.as_str() == crate::bundle::START
        && conclusion.state == TerminalKind::Succeeded
        && let Some(output) = conclusion
            .receipt
            .as_ref()
            .map(|(receipt, _)| &receipt.output)
            .or(conclusion.stated.as_ref().map(|checked| &checked.output))
    {
        let woken =
            crate::bundle::announce(&core.wake, core.modules.source.as_deref(), output, now)?;
        core.append(tx, woken)?;
    }
    pipeline::conclude_or_defer_for_children(core, tx, operation, conclusion, now)
}

/// Recovery by effect class of an Operation the process loss interrupted. The restart
/// limit wins: at the limit the Operation ends `faulted` with the last effect's outcome
/// unknown. A read or an idempotent write runs again; a reconcilable write asks its
/// provider first, with a `resume` that counts the loss, since a lookup writes no entry of
/// its own; a non-replayable effect never runs again. A reconcilable write whose last loss
/// fell in a lookup ends at the limit with its outcome unknown and its resource owned
/// (`SW_LOOKUP_RESTART_LIMIT`, F41).
fn recover(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    decl: &crate::registry::CapabilityDecl,
    now: Timestamp,
    started: &mut Vec<Running>,
) -> Result<(), Abort> {
    let last_entry = last_begun(core, record.id).map(|(seq, _)| EntryRef {
        seq,
        kind: EntryKind::EffectBegun,
    });
    if crate::schedule::restart_limit_reached(record) {
        if decl.class() == EffectClass::ReconcilableWrite
            && LastLoss::of(core, record.id) == LastLoss::Lookup
        {
            // The daemon was lost during each lookup up to the limit, so nobody knows
            // whether the effect happened: the outcome is unknown and the resource stays
            // owned until a person resolves it on the owner (F41).
            let unknown = Conclusion {
                state: TerminalKind::Faulted,
                error: Some(crate::entry::ResultError {
                    code: Code::OutcomeUnknown,
                    reason: reason::SW_LOOKUP_RESTART_LIMIT,
                    message: format!(
                        "the daemon was lost during each lookup of this write up to its restart limit of {}; whether its effect happened is unknown, and its resource stays owned",
                        record.restart_limit.get()
                    ),
                    chain: Vec::new(),
                    persistence: crate::reason::Persistence::Transient,
                }),
                receipt: None,
                last_entry,
                resource: crate::pipeline::ResourceDisposition::Keep,
                stated: None,
                artifacts: Vec::new(),
                stepped_workspace: None,
            };
            return core.conclude(tx, record.id, unknown, now);
        }
        if decl.class() == EffectClass::ReconcilableWrite {
            // The last run may have happened and nobody has asked. It is looked up once,
            // under a resume at the count already reached, so a loss during this lookup ends
            // the write unknown and owned above, and its answer decides the end: completed
            // settles, a proven absence faults, unknown or pending stays owned.
            let last = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Resume {
                    restart: record.restarts,
                }),
            )?;
            core.append(tx, vec![last])?;
            let lookup = Begin::Reconcile {
                attempt: RestartCount::ZERO,
            };
            return execute(core, tx, record, lookup, now, started);
        }
        let mut faulted = Conclusion::failed(
            TerminalKind::Faulted,
            Code::RestartLimit,
            reason::SW_RESTART_LIMIT,
            format!(
                "faulted after {} resumes; the last effect's outcome is unknown",
                crate::schedule::counted_restarts(record).get()
            ),
        );
        faulted.last_entry = last_entry;
        return core.conclude(tx, record.id, faulted, now);
    }
    let next = RestartCount::new(record.restarts.get() + 1);
    let begin = match decl.class() {
        EffectClass::RepeatableRead | EffectClass::IdempotentWrite => Begin::Run {
            restart: next,
            attempt: next,
        },
        EffectClass::ReconcilableWrite => {
            #[cfg(feature = "faults")]
            if core.config.faults.planted.rerun_without_lookup {
                let rerun = Begin::Run {
                    restart: next,
                    attempt: RestartCount::ZERO,
                };
                return execute(core, tx, record, rerun, now, started);
            }
            // A lookup writes no entry, so this process loss is counted here, in the
            // transaction that hands the lookup out (F41).
            let counted = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Resume { restart: next }),
            )?;
            core.append(tx, vec![counted])?;
            Begin::Reconcile {
                attempt: RestartCount::ZERO,
            }
        }
        EffectClass::NonReplayable => {
            let mut interrupted = Conclusion::failed(
                TerminalKind::Failed,
                Code::OutcomeUnknown,
                reason::SW_EFFECT_INTERRUPTED,
                "a process loss interrupted the effect, which may have partly happened; it is never run again",
            );
            interrupted.last_entry = last_entry;
            for child in core.live_children(record) {
                let abandoned = Conclusion::failed(
                    TerminalKind::Failed,
                    Code::Failed,
                    reason::SW_OPERATION_ABANDONED,
                    "its non-replayable parent was interrupted",
                );
                core.abort(tx, child, &abandoned, None, now)?;
            }
            return core.conclude(tx, record.id, interrupted, now);
        }
    };
    execute(core, tx, record, begin, now, started)
}

/// Stage 6 for `record`, recording a fence refusal as the Operation's failure.
pub(crate) fn execute(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    begin: Begin,
    now: Timestamp,
    started: &mut Vec<Running>,
) -> Result<(), Abort> {
    #[cfg(feature = "faults")]
    if core.config.faults.planted.restart_on_pending
        && matches!(begin, Begin::Reconcile { .. })
        && last_disposition(record) == Some(DispositionKind::Pending)
    {
        let counted = NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Resume {
                restart: RestartCount::new(record.restarts.get() + 1),
            }),
        )?;
        core.append(tx, vec![counted])?;
    }
    if matches!(begin, Begin::Run { .. })
        && core.decl_for(record).is_some_and(|d| d.checkpoint)
        && let Err(unestablished) = crate::checkpoint::establish(core, record)
    {
        // A checkpoint whose boundary does not hold is refused before its capture: a
        // complete checkpoint is never weakened to fit (durability design, section 5).
        return core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Failed,
                Code::Failed,
                unestablished.reason(),
                unestablished.to_string(),
            ),
            now,
        );
    }
    // A retire is refused while anything pins its checkpoint, in the transaction that would
    // append its effect_begun, so nothing is removed (checkpoints-grants-pools.md, "The pin").
    if matches!(begin, Begin::Run { .. })
        && let Some(crate::registry::Pin::Retires(pointer)) =
            core.decl_for(record).and_then(|d| d.pins.clone())
        && let Some(checkpoint) = record.arguments.pointer(&pointer).and_then(Value::as_str)
        && let Some(why) = crate::checkpoint::pinned(core, record, checkpoint)
    {
        return core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Failed,
                Code::Failed,
                reason::SW_CHECKPOINT_PINNED,
                format!("nothing was removed: {why}"),
            ),
            now,
        );
    }
    match recovery::recorded(record).execute(core, tx, begin, now)? {
        Ok(running) => {
            started.push(running);
            Ok(())
        }
        Err(refusal) => core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Failed,
                refusal.code,
                refusal.reason,
                refusal.message,
            ),
            now,
        ),
    }
}

/// Whether an Operation is the kernel's own: it runs no handler and the `generations` View
/// leaves it out. The module lifecycle is the daemon's own too, but runs its module host's
/// handler, and a capability in the kernel's namespace that the composition registered with
/// a handler, such as the quarantine the daemon submits as itself, runs through it.
fn kernel_owned(core: &Core, record: &Operation) -> bool {
    core.own(&record.principal)
        && record.capability.as_str().starts_with("kernel.")
        && crate::bundle::Change::of(record.capability.as_str()).is_none()
        && core.registry.get(&record.capability).is_none()
}

/// What one step's transaction did: the runs it started, the interrupted Operations it
/// recovered, the composites with a next stage to dispatch, and whether the daemon exits.
type Stepped = (Vec<Running>, Vec<OperationId>, Vec<OperationId>, bool);

/// One step: due wakes, the expiry sweep, the give-way exit, and every live Operation's
/// next stage.
fn step(core: &mut Core, tx: &mut Txn<'_, Full>, now: Timestamp) -> Result<Stepped, Abort> {
    let mut started = Vec::new();
    let mut handled = Vec::new();
    let mut replan = Vec::new();
    if let crate::restore::Authority::Transferring { transfer, .. } = core.authority {
        // A restored daemon before its establishment writes nothing: no wake, no expiry
        // sweep, no effect, no recovery. It steps its transfer, and gives way leaving every
        // Lease as the copy held it.
        if core.is_giving_way() && core.running.is_empty() {
            let lifetime = core.lifetime;
            if core
                .records
                .get(&lifetime)
                .is_some_and(|r| r.result.is_none())
            {
                core.conclude(
                    tx,
                    lifetime,
                    Conclusion::checked(crate::interaction::Checked {
                        output: Map::new(),
                        summary: "gave way before its ownership was established".into(),
                    }),
                    now,
                )?;
            }
            return Ok((started, handled, replan, true));
        }
        if !core.pending_for(transfer)
            && let Some(record) = core.records.get(&transfer).cloned()
        {
            crate::restore::step(core, tx, &record, now)?;
        }
        return Ok((started, handled, replan, false));
    }
    let mut entries = Vec::new();
    for wake in core.wake.due(now).collect::<Vec<_>>() {
        entries.push(wake.entry(now)?);
    }
    for wake in core.wake.pending() {
        entries.push(wake.entry(now)?);
    }
    for fenced in core.leases.sweep(tx, now)? {
        entries.push(NewEntry::new(
            fenced.holder,
            now,
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::LeaseFenced(fenced.lease),
                failed: false,
            }),
        )?);
    }
    core.append(tx, entries)?;

    if core.is_giving_way() && core.running.is_empty() {
        let claims: Vec<(crate::id::LeaseId, OperationId)> = core
            .leases
            .all()
            .filter(|l| l.mode == Mode::Busy)
            .map(|l| (l.id, l.holder))
            .collect();
        for (lease, holder) in claims {
            core.leases
                .release(tx, lease, holder)?
                .map_err(|e| Abort::Refused(Box::new(e.into())))?;
        }
        let lifetime = core.lifetime;
        if core
            .records
            .get(&lifetime)
            .is_some_and(|r| r.result.is_none())
        {
            core.conclude(
                tx,
                lifetime,
                Conclusion {
                    state: TerminalKind::Succeeded,
                    error: None,
                    receipt: None,
                    last_entry: None,
                    resource: crate::pipeline::ResourceDisposition::Release,
                    stated: None,
                    artifacts: Vec::new(),
                    stepped_workspace: None,
                },
                now,
            )?;
        }
        return Ok((started, handled, replan, true));
    }

    for op in crate::delegation::step_order(core) {
        // Memory takes entries only after the transaction commits, so an Operation that
        // already has an entry in this one waits for the next step rather than be read stale.
        if core.running.contains_key(&op) || core.pending.iter().any(|(_, e)| e.operation == op) {
            continue;
        }
        if core.records.get(&op).is_none_or(Operation::settled) {
            continue;
        }
        let Some(record) = core.records.get(&op).cloned() else {
            continue;
        };
        if kernel_owned(core, &record) {
            // The heartbeat and the compaction are the kernel's own recurring Operations,
            // and a resource's owner waits on its release: each runs in the kernel rather
            // than through a handler.
            if crate::owner::is_owner(&record) {
                crate::owner::step(core, tx, &record, now)?;
            } else if crate::restore::is_transfer(&record) {
                crate::restore::step(core, tx, &record, now)?;
            } else {
                crate::own::step(core, tx, &record, now)?;
            }
            continue;
        }
        if crate::delegation::step(core, tx, &record, now)? {
            // The kernel holds a grant itself until it expires or is revoked, and holds a
            // run's Operations while their ended grant settles on the next step.
            continue;
        }
        let Some(decl) = core.decl_for(&record) else {
            // No handler for the pinned capability: recovery is blocked, visibly.
            continue;
        };
        // A loaded bundle's capability runs under the Generation it pinned, whose handler
        // reads its own input schema; the build's registry judges the rest.
        if record.result.is_none()
            && decl.run.is_none()
            && core.registry.get(&record.capability).is_some()
            && !crate::generations::Standing::of(&core.registry, &record).runnable()
        {
            // Its handler does not read the input schema it pinned: no old checkpoint runs
            // through the new handler, and the generations View shows it blocked.
            continue;
        }
        if record.cancel_requested
            && record.result.is_none()
            && let Some(composite) = decl.composite.clone()
            && let Some(cleanup) = composite.cleanup.clone()
        {
            // A cancelled composite that owns a cleanup settles only once its cleanup has.
            if crate::composite::step_cancelled(core, tx, &record, &cleanup, now)? {
                replan.push(op);
            }
            continue;
        }
        let begun = last_begun(core, op).is_some();
        if !begun
            && let Some(composite) = decl.composite.clone()
            && record.result.is_none()
            && !record.cancel_requested
            && record
                .waiting
                .as_ref()
                .is_none_or(|w| w.ask.is_none() && w.interaction.is_none())
        {
            match step_composite(core, tx, &record, &composite, now)? {
                CompositeStep::Done => continue,
                CompositeStep::Dispatch => {
                    // Each composite dispatches in its own transaction after this one, so
                    // a child the kernel refuses fails that composite and stops nothing
                    // else.
                    replan.push(op);
                    continue;
                }
                CompositeStep::Compose => {}
            }
        }
        if let Some(waiting) = &record.waiting {
            // An ask past its deadline escalates or ends by its expiry policy.
            crate::ask::expire(core, tx, &record, waiting, now)?;
            continue;
        }
        match record.acquisition {
            crate::operation::Acquisition::Taken => {}
            // A wait on a Lease's release or a sibling borrower that has not woken yet waits on.
            crate::operation::Acquisition::Waiting(_)
            | crate::operation::Acquisition::WaitingBorrower(_) => continue,
            crate::operation::Acquisition::Released(_)
            | crate::operation::Acquisition::BorrowerSettled(_)
            | crate::operation::Acquisition::Lapsed => {
                // The Lease it waited on was released, its sibling borrower settled, or a
                // person's resolution reopened it: it takes its Leases now, or waits again.
                pipeline::acquire_after_wait(core, tx, &record, &decl, now)?;
                continue;
            }
        }
        if record
            .interaction
            .as_ref()
            .is_some_and(crate::interaction::InteractionState::is_expired)
        {
            crate::ask::expire_interaction(core, tx, &record, now)?;
            continue;
        }
        if record.result.is_some() && !crate::schedule::recurs(&record) {
            if core.live_children(&record).is_empty() {
                recovery::published(&record).settle(core, tx, now)?;
            }
            continue;
        }
        if record.cancel_requested && !core.must_reconcile(&record) {
            let cancelled = Conclusion::failed(
                TerminalKind::Cancelled,
                Code::Failed,
                reason::SW_CANCELLED,
                "cancelled",
            );
            core.abort(tx, op, &cancelled, None, now)?;
            if core.interrupted.contains(&op) {
                handled.push(op);
            }
            continue;
        }
        if core.unanswered.contains(&op) && record.effect_open {
            // A run's answer was lost: the provider is asked about the same attempt. No
            // process was lost, so the restart limit is neither counted nor checked.
            handled.push(op);
            execute(
                core,
                tx,
                &record,
                Begin::Reconcile {
                    attempt: RestartCount::ZERO,
                },
                now,
                &mut started,
            )?;
            continue;
        }
        if pipeline::step_pending_conclusion(core, tx, &record, now)? {
            continue;
        }
        if core.interrupted.contains(&op) {
            if !core.live_children(&record).is_empty() {
                continue;
            }
            if pipeline::has_unknown_descendant(core, op) {
                handled.push(op);
                let unknown = pipeline::child_unknown_conclusion(core, op, None);
                core.conclude(tx, op, unknown, now)?;
                continue;
            }
            // The handler that would recover it resumes the recovery revision it pinned,
            // under the effect class it was accepted with: equal schemas prove neither.
            let understood = record.effect == decl.class()
                && (record.pinned.schema_in.is_none()
                    || crate::revision::Reading::of(
                        &decl,
                        record.pinned.recovery,
                        &record.arguments,
                    )
                    .resumes());
            if understood {
                handled.push(op);
                recover(core, tx, &record, &decl, now, &mut started)?;
            }
            continue;
        }
        if pipeline::step_crashed_waiting_on_children(core, tx, &record, now)? {
            continue;
        }
        if !begun && composite_drive::waited_on_a_failure(core, &record, decl.composite.is_some()) {
            core.conclude(
                tx,
                op,
                Conclusion::failed(
                    TerminalKind::Cancelled,
                    Code::Failed,
                    reason::SW_CANCELLED,
                    "an Operation it waited on failed",
                ),
                now,
            )?;
            continue;
        }
        if begun
            && record.awaiting
            && record.waiting.is_none()
            && (record.result.is_none() || crate::schedule::recurs(&record))
        {
            // A handler's wait woke: its effect runs again, under the same restart count. A
            // recurring read that waited holds its earlier reads' results, so a result does
            // not end the wait's run there.
            execute(
                core,
                tx,
                &record,
                Begin::Run {
                    restart: record.restarts,
                    attempt: RestartCount::ZERO,
                },
                now,
                &mut started,
            )?;
            continue;
        }
        if begun && record.effect_open && record.interaction.is_some() {
            // A wait on a person woke: the run that raised it continues, with what became
            // of its interaction.
            execute(core, tx, &record, Begin::Continue, now, &mut started)?;
            continue;
        }
        if let Some(at) = crate::schedule::ReadAt::of(&record) {
            match at {
                crate::schedule::ReadAt::Due => {
                    crate::schedule::begin(core, tx, &record, now, &mut started)?;
                }
                crate::schedule::ReadAt::Concluded => {
                    let holds = record
                        .result
                        .as_ref()
                        .is_some_and(|r| r.state == TerminalKind::Succeeded);
                    crate::schedule::schedule_next(core, tx, &record, holds, now)?;
                }
                crate::schedule::ReadAt::Reading
                | crate::schedule::ReadAt::ReadingTriggered
                | crate::schedule::ReadAt::Queued
                | crate::schedule::ReadAt::Waiting
                | crate::schedule::ReadAt::Ended => {}
            }
            continue;
        }
        if !begun
            && !crate::writer::Writer::of(core, &started, &decl, &record.arguments, op).begins()
        {
            // Another write on the instance its arguments name is in flight: this one waits,
            // accepted, until that effect returns.
            continue;
        }
        if let Some(resolution) = record.reopened
            && !record.effect_open
        {
            // A person's resolution reopened it: it asks its provider about its own attempt
            // again, or runs again under it, never under a new one (decision 30).
            let begin = match resolution {
                crate::owner::Resolution::ObserveAgain => Begin::Reconcile {
                    attempt: RestartCount::ZERO,
                },
                crate::owner::Resolution::RetryUnderOriginalAttempt => Begin::Run {
                    restart: RestartCount::new(record.restarts.get() + 1),
                    attempt: RestartCount::ZERO,
                },
                crate::owner::Resolution::ReleaseWithAbsence => continue,
            };
            execute(core, tx, &record, begin, now, &mut started)?;
            continue;
        }
        let begin = match (begun, last_disposition(&record)) {
            // A composite's own effect begins at the count its resumes reached. A restored
            // copy's write that never began in the copy, and that its lookup found absent,
            // begins at its count too.
            (false, None | Some(DispositionKind::Absent)) => Begin::Run {
                restart: record.restarts,
                attempt: RestartCount::ZERO,
            },
            // The original may be performing it: the provider is asked again.
            (false, Some(DispositionKind::Pending)) => Begin::Reconcile {
                attempt: RestartCount::ZERO,
            },
            (true, Some(DispositionKind::Absent)) if !record.effect_open => {
                let restart = rerun_after_absence(core, &record);
                // A rerun after a lost answer counts a restart no recovery checked, since
                // no process was lost: at the limit it would be a run past it.
                let past_limit =
                    restart > record.restarts && crate::schedule::restart_limit_reached(&record);
                if past_limit || ran_at(core, op, restart) {
                    // The lookup at the restart limit proved the last run absent: no run is
                    // left, and nothing the provider holds is the write's.
                    let mut faulted = Conclusion::failed(
                        TerminalKind::Faulted,
                        Code::RestartLimit,
                        reason::SW_RESTART_LIMIT,
                        format!(
                            "faulted after {} resumes; a lookup proved its last run absent",
                            record.restarts.get()
                        ),
                    );
                    faulted.last_entry = last_begun(core, op).map(|(seq, _)| EntryRef {
                        seq,
                        kind: EntryKind::EffectBegun,
                    });
                    core.conclude(tx, op, faulted, now)?;
                    continue;
                }
                Begin::Run {
                    restart,
                    attempt: RestartCount::ZERO,
                }
            }
            #[cfg(feature = "faults")]
            (true, Some(DispositionKind::Pending))
                if !record.effect_open && core.config.faults.planted.retry_after_pending =>
            {
                Begin::Run {
                    restart: RestartCount::new(record.restarts.get() + 1),
                    attempt: RestartCount::ZERO,
                }
            }
            (true, Some(DispositionKind::Pending)) if !record.effect_open => Begin::Reconcile {
                attempt: RestartCount::ZERO,
            },
            _ => continue,
        };
        execute(core, tx, &record, begin, now, &mut started)?;
    }
    Ok((started, handled, replan, false))
}

/// An Operation record as the bulk `operations` View shows it (redacted `record.result` only).
pub(crate) fn operation_row(core: &Core, record: &Operation) -> Value {
    let (state, waiting) = crate::views::operation_state_and_waiting(core, record);
    let last_seq = record.last_seq;
    let authority = core.daemon;
    let epoch = core.epoch;
    let row_cursor = Cursor {
        authority,
        epoch,
        seq: last_seq,
    };
    let mut row = json!({
        "id": record.id.to_string(),
        "seq": last_seq.get(),
        "cursor": row_cursor.to_string(),
        "notes": record.notes,
        "capability": record.capability.as_str(),
        "principal": record.principal.to_string(),
        "key": record.key.as_str(),
        "parent": record.parent.map(|p| p.to_string()),
        "effect": record.effect,
        "state": state,
        "cancel_requested": record.cancel_requested,
        "restarts": record.restarts,
        "restart_limit": record.restart_limit,
        "pinned": record.pinned,
        "waiting": waiting,
        "children": record.children,
        "leases": record.leases,
        "compensation": record.compensation.map(|c| c.to_string()),
        "owner": record.owner.map(|o| o.to_string()),
        "result": record.result,
    });
    if !record.context.is_default()
        && let Some(map) = row.as_object_mut()
    {
        map.insert("context".into(), json!(record.context.as_str()));
    }
    crate::observability::decorate_operation_row(record, &mut row);
    row
}

/// A built-in View's rows cut to the budget, measured by their canonical size.
pub(crate) fn page(
    core: &Core,
    name: &str,
    rows: Vec<Value>,
    request: &ViewRequest,
) -> Result<ViewPage, Refusal> {
    let fold: Digest<Fold> = sw_digest::digest(&json!({"view": name, "builtin": true}).to_string())
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let cursor = cursor(core);
    let size = crate::fold::canonical_value_len;
    let cut = cut(
        &rows,
        size,
        |_| false,
        request.budget,
        cursor,
        request.offset,
    );
    Ok(ViewPage {
        view: name.to_owned(),
        fold,
        cursor,
        budget: request.budget,
        rows: cut
            .kept
            .iter()
            .filter_map(|&i| rows.get(i).cloned())
            .collect(),
        coverage: vec![Coverage {
            source: format!("kernel:{}", core.daemon),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions: cut.omissions,
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: None,
    })
}

pub(crate) fn cursor(core: &Core) -> Cursor {
    Cursor {
        authority: core.daemon,
        epoch: core.epoch,
        seq: core.retention.last_seq,
    }
}

/// One View page: an Operation's record, the pending asks, the in-flight Operations by
/// pinned Generation, or a keyed-latest View the kernel folds.
fn view(core: &Core, request: ViewRequest, now: Timestamp) -> Result<ViewPage, Refusal> {
    if let Some(packet) = core
        .config
        .packets
        .iter()
        .find(|p| p.0.name() == request.view)
    {
        return packet_page(core, packet, &request, now);
    }
    match request.view.as_str() {
        "operation" => {
            let record = request
                .operation
                .and_then(|id| core.operation_of(id))
                .filter(|record| record.context == request.context)
                .ok_or_else(|| {
                    Refusal::new(
                        Code::Failed,
                        reason::SW_OPERATION_UNKNOWN,
                        "the operation View names an Operation the log holds",
                    )
                    .with_hint(
                        "Read sw://views/operation?operation=<op_ID> with the op_ ID a tool result names; the generations View lists the Operations in flight.",
                    )
                })?;
            page(
                core,
                "operation",
                vec![crate::views_operations::operation_row_live(core, record)],
                &request,
            )
        }
        "operations" => {
            let mut view_page = crate::views::operations_page(core, &request)?;
            if let Some(map) = view_page.arguments.as_mut().and_then(Value::as_object_mut)
                && let Some(scan_seq) = map.get("scan_seq").and_then(Value::as_u64)
            {
                let scan_cursor = Cursor {
                    authority: core.daemon,
                    epoch: core.epoch,
                    seq: Seq::new(scan_seq),
                };
                map.insert("scan_cursor".into(), json!(scan_cursor.to_string()));
            }
            Ok(view_page)
        }
        "decisions" => page(
            core,
            "decisions",
            crate::ask::rows(core, &request.context),
            &request,
        ),
        crate::bundle::VIEW if core.modules.enabled => crate::bundle_view::page(core, &request),
        crate::describe::VIEW => crate::describe::page(core, &request, now),
        crate::resume::VIEW => crate::resume::page(core, &request),
        crate::notify::VIEW => match core.router.as_ref() {
            Some(router) => router.view_in_context(
                cursor(core),
                request.budget,
                request.offset,
                &request.arguments,
                &request.context,
                now,
            ),
            None => Err(crate::views::unknown(core, crate::notify::VIEW)),
        },
        crate::ledger::VIEW => crate::ledger::page(core, &request, now),
        "generations" => {
            let (rows, current) =
                crate::generations::rows(core, request.principal.as_ref(), &request.context);
            let mut page = page(core, "generations", rows, &request)?;
            page.current = Some(current);
            let mut scope = json!({
                "principal": request.principal.as_ref().map_or_else(|| core.daemon.to_string(), ToString::to_string),
                "authority": core.daemon.to_string(),
            });
            if !request.context.is_default()
                && let Some(map) = scope.as_object_mut()
            {
                map.insert("context".into(), json!(request.context.as_str()));
            }
            page.scope = Some(scope);
            Ok(page)
        }
        name => {
            let Some(folded) = core.views.get(name) else {
                return Err(crate::views::unknown(core, name));
            };
            let empty;
            let latest = match folded.for_context(&request.context) {
                Some(latest) => latest,
                None => {
                    empty = KeyedLatest::new(folded.decl.fold.spec());
                    &empty
                }
            };
            latest
                .view_filtered(
                    &folded.decl.fold,
                    cursor(core),
                    request.budget,
                    request.offset,
                    &request.arguments,
                    now,
                )
                .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))
        }
    }
}

/// A compiled fold's page: the packet's rows cut to the budget with its pinned rows first
/// and never cut, its contradictions whole, and the evidence the kept rows link, once each.
fn packet_page(
    core: &Core,
    packet: &crate::packet::PacketDecl,
    request: &ViewRequest,
    now: Timestamp,
) -> Result<ViewPage, Refusal> {
    let reads_notif = packet.0.reads().iter().any(|n| n == crate::notify::VIEW);
    let notif_held = match core.router.as_ref().filter(|_| reads_notif) {
        Some(r) => Some(r.packet_held_in_context(cursor(core), &request.context, now)?),
        None => None,
    };
    let held = packet
        .0
        .reads()
        .iter()
        .filter_map(|name| {
            if name == crate::notify::VIEW {
                return notif_held
                    .as_ref()
                    .map(|(f, c)| (name.as_str(), crate::notify::held_view(f, c, now)));
            }
            let folded = core.views.get(name)?;
            let Some(latest) = folded.for_context(&request.context) else {
                return Some((
                    name.as_str(),
                    crate::packet::HeldView {
                        rows: Vec::new(),
                        coverage: Vec::new(),
                        by_index: BTreeMap::new(),
                    },
                ));
            };
            let rows: Vec<crate::packet::HeldRow<'_>> = latest
                .rows(now)
                .into_iter()
                .map(|(key, row, freshness)| crate::packet::HeldRow {
                    key,
                    latest: row,
                    freshness,
                })
                .collect();
            let by_index = crate::claims_fold::held_index(&folded.decl, latest, &rows);
            Some((
                name.as_str(),
                crate::packet::HeldView {
                    rows,
                    coverage: latest.coverage(now),
                    by_index,
                },
            ))
        })
        .collect();
    let packed = packet.0.build(&crate::packet::PacketQuery {
        context: &request.context,
        arguments: &request.arguments,
        held,
        now,
    })?;
    let at = cursor(core);
    let size = |row: &crate::packet::PacketRow| crate::fold::canonical_value_len(&row.row);
    let cut = crate::fold::cut(
        &packed.rows,
        size,
        |row| row.pinned,
        request.budget,
        at,
        request.offset,
    );
    let mut omissions = cut.omissions;
    if omissions.rows > 0 {
        omissions.detail.clone_from(&packed.cut);
    }
    let mut evidence: Vec<crate::evidence::EvidenceRef> = Vec::new();
    for &i in &cut.kept {
        if let Some(link) = packed.rows.get(i).and_then(|r| r.evidence.as_ref()) {
            let whole = link.whole();
            if !evidence.contains(&whole) {
                evidence.push(whole);
            }
        }
    }
    Ok(ViewPage {
        view: packet.0.name().to_owned(),
        fold: packet.0.fold(),
        cursor: at,
        budget: request.budget,
        rows: cut
            .kept
            .iter()
            .filter_map(|&i| packed.rows.get(i).map(|r| r.row.clone()))
            .collect(),
        coverage: packed.coverage,
        omissions,
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: packed.contradictions,
        evidence,
        arguments: Some(Value::Object(packed.arguments)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::RngIds;
    use crate::policy::{Layer, Saved};
    use crate::registry::RegistryBuilder;

    fn open(path: &Path, seed: u64, now: Timestamp) -> (Kernel, Recovery) {
        open_with(path, seed, now, KernelConfig::default())
    }

    fn open_with(
        path: &Path,
        seed: u64,
        now: Timestamp,
        config: KernelConfig,
    ) -> (Kernel, Recovery) {
        let policy = Policy {
            layers: vec![Layer::shipped("test").unwrap()],
            ceilings: BTreeMap::new(),
            saved: Saved::new("saved", Vec::new()).unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        Kernel::open(
            path,
            RegistryBuilder::new(1).build().unwrap(),
            policy,
            config,
            Box::new(RngIds::seeded(seed)),
            now,
        )
        .unwrap()
    }

    fn malformed(e: impl std::fmt::Display) -> Abort {
        Refusal::new(Code::Failed, reason::SW_ENTRY_UNKNOWN, e.to_string()).into()
    }

    #[test]
    fn the_kernels_own_operations_re_pin_at_each_epoch_and_the_wake_index_rebuilds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let (mut kernel, first) = open(&path, 1, now);
        // A resource owner the daemon accepted for itself, waiting for the resource's end.
        let owner = kernel
            .transact(|core, tx| {
                let operation: OperationId = core.new_id(now);
                let pinned = lifetime::kernel_generations(core, None);
                let deleted: WaitSubject = "machine:int-9313:deleted".parse().map_err(malformed)?;
                let entries = vec![
                    NewEntry::new(
                        operation,
                        now,
                        Body::Accepted(Box::new(crate::entry::Accepted {
                            decision: core.new_id(now),
                            pinned,
                            principal: Principal::Daemon(core.daemon),
                            delegation: None,
                            key: kernel_key("owner-int-9313")?,
                            capability: CapabilityName::new("kernel.machines.owner.v1")
                                .map_err(malformed)?,
                            payload_digest: sw_digest::digest("{}").map_err(malformed)?,
                            context: Default::default(),
                            cause_cursor: None,
                            hops: None,
                            borrowed_leases: Vec::new(),
                        })),
                    )?,
                    NewEntry::new(
                        operation,
                        now,
                        Body::Intent(crate::entry::IntentRecorded {
                            effect: EffectClass::NonReplayable,
                            arguments: json!({}),
                            parent: None,
                            expires: None,
                            leases: Vec::new(),
                            restart_limit: None,
                            retention: crate::state::Retention::Full,
                            background: false,
                            schedule: None,
                            owner: None,
                        }),
                    )?,
                    NewEntry::new(
                        operation,
                        now,
                        Body::Admitted(Admitted::Wait {
                            subjects: vec![
                                deleted,
                                WaitSubject::Time(now + SignedDuration::from_hours(1)),
                            ],
                            policy: WaitPolicy::Any,
                            until: None,
                            ask: None,
                            interaction: None,
                            deadline: None,
                            purpose: None,
                        }),
                    )?,
                ];
                core.append(tx, entries)?;
                Ok(operation)
            })
            .unwrap();
        assert_eq!(first.epoch, Epoch::FIRST);
        drop(kernel);

        let later = now + SignedDuration::from_mins(1);
        let (kernel, second) = open(&path, 2, later);
        assert_eq!(second.epoch.get(), 2);
        assert_eq!(second.repinned, [owner]);
        let record = kernel.operation(owner).unwrap();
        assert_eq!(record.pinned.daemon_epoch, Some(second.epoch));
        assert!(matches!(
            kernel.journal(owner).last().map(|e| &e.body),
            Some(Body::Admitted(Admitted::Repin { .. }))
        ));
        let generations = kernel
            .view(
                ViewRequest {
                    view: "generations".into(),
                    operation: None,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                later,
            )
            .unwrap();
        assert!(
            generations.rows.is_empty(),
            "the kernel's own Operations are left out"
        );

        // The wake index the kernel kept equals the one rebuilt from the log.
        let entries: Vec<Entry> = kernel
            .reader()
            .unwrap()
            .after(Seq::ZERO, usize::MAX)
            .unwrap()
            .into_iter()
            .filter_map(|l| l.entry.ok())
            .collect();
        assert_eq!(&crate::wake::WakeIndex::fold(&entries), kernel.wake_index());
        assert!(kernel.wake_index().indexes_every_subject());
        assert_eq!(
            kernel.next_wake(),
            Some(now + SignedDuration::from_hours(1))
        );
    }

    /// The daemon's own Operation, accepted and live, with the Generations it pinned.
    fn accept_own(
        kernel: &mut Kernel,
        now: Timestamp,
    ) -> (OperationId, crate::generation::Generations) {
        kernel
            .transact(|core, tx| {
                let operation: OperationId = core.new_id(now);
                let pinned = lifetime::kernel_generations(core, None);
                let entries = vec![
                    NewEntry::new(
                        operation,
                        now,
                        Body::Accepted(Box::new(crate::entry::Accepted {
                            decision: core.new_id(now),
                            pinned: pinned.clone(),
                            principal: Principal::Daemon(core.daemon),
                            delegation: None,
                            key: kernel_key("step-int-9313")?,
                            capability: CapabilityName::new("kernel.machines.owner.v1")
                                .map_err(malformed)?,
                            payload_digest: sw_digest::digest("{}").map_err(malformed)?,
                            context: Default::default(),
                            cause_cursor: None,
                            hops: None,
                            borrowed_leases: Vec::new(),
                        })),
                    )?,
                    NewEntry::new(
                        operation,
                        now,
                        Body::Intent(crate::entry::IntentRecorded {
                            effect: EffectClass::NonReplayable,
                            arguments: json!({}),
                            parent: None,
                            expires: None,
                            leases: Vec::new(),
                            restart_limit: None,
                            retention: crate::state::Retention::Full,
                            background: false,
                            schedule: None,
                            owner: None,
                        }),
                    )?,
                ];
                core.append(tx, entries)?;
                Ok((operation, pinned))
            })
            .unwrap()
    }

    /// Commits a repin of `operation` to `pinned` at an earlier epoch: the fold takes it, and
    /// only the action property `pinned_generations_never_fall` refuses it.
    fn repin_to_epoch_zero(
        kernel: &mut Kernel,
        operation: OperationId,
        mut pinned: crate::generation::Generations,
        now: Timestamp,
    ) -> Result<(), KernelError> {
        pinned.daemon_epoch = Some(Epoch::new(0));
        kernel.transact(|core, tx| {
            let entry = NewEntry::new(
                operation,
                now,
                Body::Admitted(Admitted::Repin {
                    epoch: Epoch::new(0),
                    pinned: Box::new(pinned.clone()),
                }),
            )?;
            core.append(tx, vec![entry]).map(|_| ())
        })
    }

    /// A committed step that breaks an action property panics at its commit with the
    /// property's name, through the same check every transaction runs; the store it left
    /// opens, since opening a store checks no step.
    #[test]
    fn a_step_that_breaks_an_action_property_panics_at_its_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let (mut kernel, _) = open(&path, 1, now);
        let (operation, pinned) = accept_own(&mut kernel, now);
        let repin = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            repin_to_epoch_zero(&mut kernel, operation, pinned, now)
        }));
        if cfg!(debug_assertions) {
            let payload = repin.expect_err("the repin's commit panics");
            let text = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(
                text.starts_with(&format!(
                    "invariant pinned_generations_never_fall: Operation {operation} pinned daemon_epoch 0 after 1 at the repin entry "
                )),
                "{text}"
            );
        } else {
            assert!(
                matches!(repin, Ok(Ok(()))),
                "a release build checks nothing"
            );
        }
        drop(kernel);
        let (kernel, _) = open(&path, 2, now + SignedDuration::from_mins(1));
        assert!(kernel.operation(operation).is_some(), "the store opens");
    }

    /// Under `OnBreach::Report` a step's breach is kept, once, for `take_breaches`, and the
    /// commit stands.
    #[cfg(feature = "faults")]
    #[test]
    fn the_report_setting_keeps_a_steps_breach() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let config = KernelConfig {
            faults: crate::faults::Faults {
                on_breach: crate::faults::OnBreach::Report,
                ..crate::faults::Faults::default()
            },
            ..KernelConfig::default()
        };
        let (mut kernel, _) = open_with(&path, 1, now, config);
        let (operation, pinned) = accept_own(&mut kernel, now);
        repin_to_epoch_zero(&mut kernel, operation, pinned, now).expect("the commit stands");
        let taken = kernel.take_breaches();
        if !cfg!(debug_assertions) {
            assert!(taken.is_empty(), "a release build checks nothing");
            return;
        }
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert_eq!(
            taken[0].to_string(),
            format!(
                "invariant pinned_generations_never_fall: Operation {operation} pinned daemon_epoch 0 after 1 at the repin entry {}",
                kernel.journal(operation).last().unwrap().seq
            )
        );
        assert_eq!(kernel.take_breaches(), [], "each breach is taken once");
    }

    #[derive(Debug)]
    struct CountingVolume {
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl sw_store::Volume for CountingVolume {
        fn free(&self, _path: &Path) -> std::io::Result<u64> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(1 << 40)
        }
    }

    #[derive(Debug)]
    struct NoopExec;

    impl crate::effect::Execute for NoopExec {
        fn execute<'a>(
            &'a self,
            _call: crate::effect::EffectCall<'a>,
        ) -> crate::effect::EffectFuture<'a, Result<crate::Receipt, crate::EffectError>> {
            Box::pin(async {
                Ok(crate::Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    #[test]
    fn idle_step_does_not_call_headroom_or_write_txn() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let config = KernelConfig {
            headroom: Some(sw_store::Gauge {
                floor: sw_store::Gauge::FLOOR,
                volume: std::sync::Arc::new(CountingVolume {
                    reads: reads.clone(),
                }),
            }),
            ..KernelConfig::default()
        };
        let (mut kernel, _) = open_with(&path, 1, now, config);
        // Drain entries published during `Kernel::open` so the idle check observes only `step()`.
        kernel.core.published.clear();
        let before_reads = reads.load(std::sync::atomic::Ordering::SeqCst);
        let before_seq = kernel.core.retention.last_seq;
        let before_version: i64 = kernel
            .store
            .with_reader(|conn| {
                conn.query_row("PRAGMA data_version", [], |row| row.get(0))
                    .map_err(StoreError::Statement)
            })
            .unwrap();

        assert!(idle::step_definitely_idle(&kernel.core, now));
        let stepped = kernel.step(now).unwrap();
        assert!(stepped.effects.is_empty());
        assert!(stepped.published.is_empty());
        assert!(stepped.overdue.is_empty());
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            before_reads,
            "idle step must not call store.headroom()"
        );
        assert_eq!(kernel.core.retention.last_seq, before_seq);
        let after_version: i64 = kernel
            .store
            .with_reader(|conn| {
                conn.query_row("PRAGMA data_version", [], |row| row.get(0))
                    .map_err(StoreError::Statement)
            })
            .unwrap();
        assert_eq!(after_version, before_version);
    }

    #[test]
    fn step_definitely_idle_skips_future_ask_and_expires_due_ask() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swd.db");
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let deadline = now + SignedDuration::from_mins(5);
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let schema = crate::schema::SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(crate::registry::CapabilityDecl::new(
                CapabilityName::new("test.ask.v1").unwrap(),
                schema.clone(),
                schema,
                crate::Effect::IdempotentWrite(std::sync::Arc::new(NoopExec)),
                "test",
            ))
            .unwrap();
        let policy = Policy {
            layers: vec![Layer::shipped("test").unwrap()],
            ceilings: BTreeMap::new(),
            saved: Saved::new("saved", Vec::new()).unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        let config = KernelConfig {
            headroom: Some(sw_store::Gauge {
                floor: sw_store::Gauge::FLOOR,
                volume: std::sync::Arc::new(CountingVolume {
                    reads: reads.clone(),
                }),
            }),
            ..KernelConfig::default()
        };
        let (mut kernel, _) = Kernel::open(
            &path,
            builder.build().unwrap(),
            policy,
            config,
            Box::new(RngIds::seeded(41)),
            now,
        )
        .unwrap();

        let ask_op = kernel
            .transact(|core, tx| {
                let operation: OperationId = core.new_id(now);
                let attempt = crate::attempt::AttemptNo::new(std::num::NonZeroU32::new(1).unwrap());
                let entries = vec![
                    NewEntry::new(
                        operation,
                        now,
                        Body::Accepted(Box::new(crate::entry::Accepted {
                            decision: core.new_id(now),
                            pinned: lifetime::kernel_generations(core, None),
                            principal: Principal::Daemon(core.daemon),
                            delegation: None,
                            key: kernel_key("ask-idle-test")?,
                            capability: CapabilityName::new("test.ask.v1").map_err(malformed)?,
                            payload_digest: sw_digest::digest("{}").map_err(malformed)?,
                            context: Default::default(),
                            cause_cursor: None,
                            hops: None,
                            borrowed_leases: Vec::new(),
                        })),
                    )?,
                    NewEntry::new(
                        operation,
                        now,
                        Body::Intent(crate::entry::IntentRecorded {
                            effect: EffectClass::IdempotentWrite,
                            arguments: json!({}),
                            parent: None,
                            expires: None,
                            leases: Vec::new(),
                            restart_limit: None,
                            retention: crate::state::Retention::Full,
                            background: false,
                            schedule: None,
                            owner: None,
                        }),
                    )?,
                    NewEntry::new(
                        operation,
                        now,
                        Body::Admitted(Admitted::Wait {
                            subjects: vec![WaitSubject::Attempt(operation, attempt)],
                            policy: WaitPolicy::Any,
                            until: None,
                            ask: Some(json!({
                                "deadline": deadline,
                                "on_expiry": "deny",
                            })),
                            interaction: None,
                            deadline: None,
                            purpose: None,
                        }),
                    )?,
                ];
                core.append(tx, entries)?;
                Ok(operation)
            })
            .unwrap();

        assert_eq!(kernel.next_wake(), Some(deadline));
        // Drain entries published by `Kernel::open` and setup `transact` before the idle step.
        kernel.core.published.clear();
        let before_reads = reads.load(std::sync::atomic::Ordering::SeqCst);
        let before_len = kernel.journal(ask_op).len();

        // While the ask deadline is in the future, step_definitely_idle must be true and
        // Kernel::step must neither call headroom() nor append any entries.
        assert!(idle::step_definitely_idle(
            &kernel.core,
            now + SignedDuration::from_mins(1)
        ));
        let idle_step = kernel.step(now + SignedDuration::from_mins(1)).unwrap();
        assert!(idle_step.published.is_empty());
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            before_reads,
            "idle step with future ask must not call store.headroom()"
        );
        assert_eq!(kernel.journal(ask_op).len(), before_len);
        assert!(!kernel.operation(ask_op).unwrap().settled());

        // Once now >= deadline, step_definitely_idle must be false and step must expire the ask.
        assert!(!idle::step_definitely_idle(&kernel.core, deadline));
        let expired_step = kernel.step(deadline).unwrap();
        assert!(!expired_step.published.is_empty());
        assert!(
            reads.load(std::sync::atomic::Ordering::SeqCst) > before_reads,
            "non-idle step refreshes headroom"
        );
        let settled = kernel.operation(ask_op).unwrap();
        assert!(settled.settled());
        assert_eq!(
            settled
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .map(|e| e.reason.clone()),
            Some(reason::SW_DECISION_EXPIRED)
        );
        assert_ne!(kernel.next_wake(), Some(deadline));
    }
}
