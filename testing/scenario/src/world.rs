//! The world a scenario runs in (rust-workspace.md, "The world"): one kernel per daemon
//! alias, each over a real store file, one manual clock, seeded IDs, model clients that
//! persist root Intents and retry by key, partitions, suspend, kills and restarts at the
//! next epoch, and each daemon's fake provider.
//!
//! The world is the kernels' driver. It steps every live daemon until nothing is ready at
//! the current time, hands each effect request to a worker that polls its future with a
//! no-op waker, polls again whenever the clock moves, and returns each answer. No runtime
//! and no timer are involved, so a run is the same every time.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value};
use sw_kernel::faults::{Boundary, FaultAction, FaultHook, Faults, Planted};
use sw_kernel::policy::{Layer, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, DaemonId, EffectDone, EffectFuture, EffectRequest, Entry, EntryKind, FoldSpec, Intent,
    IntentKey, Kernel, KernelConfig, KernelError, Operation, OperationId, Principal, Refusal,
    ResourceKind, RngIds, Scope, Seq, Submitted, ViewDecl, reason,
};

use sw_compute::ManualClock;
use sw_provider_fake::{Fake, Profile, Seed, WorkerFault};

use crate::capabilities::CapabilityError;
use crate::load::{Advertises, CapabilityFault, IntentOutcome, Scenario};

/// The instant every run starts at.
pub const START: &str = "2026-11-03T15:00:00Z";

/// How long a client asks the authority to keep a root Intent's receipt.
pub const RECEIPT_PERIOD: SignedDuration = SignedDuration::from_hours(7 * 24);

/// The Views every daemon folds.
pub const VIEWS: &[&str] = &["machines"];

/// Why the world cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum WorldError {
    #[error("{daemon}: {source}")]
    Kernel {
        daemon: String,
        #[source]
        source: Box<KernelError>,
    },
    #[error(transparent)]
    Capability(#[from] CapabilityError),
    #[error("policy: {0}")]
    Policy(String),
    #[error("{0}")]
    Action(String),
}

pub(crate) fn action(message: impl Into<String>) -> WorldError {
    WorldError::Action(message.into())
}

/// How a daemon stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Down {
    /// A fault the file planned: it stays down until the file restarts it.
    Planned,
    /// The sweep's kill: the init system restarts it before anything else runs.
    Swept,
    /// A kill a fault the file armed to recur, such as `kill_during_lookup`: the init system
    /// restarts it before anything else runs, as after the sweep's kill.
    Supervised,
}

/// What the sweep's kill leaves of the killed daemon's store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KillStore {
    /// A process kill: the operating system keeps every write the process made.
    #[default]
    Kept,
    /// A power loss under the daemon's host: its store holds only what stable storage held,
    /// as the power-loss VFS models it (finding F80).
    #[cfg(feature = "faults")]
    PowerLoss(sw_power_loss::Loss),
}

/// How the init system starts a daemon next. The transitions:
///
/// - Every daemon starts `Continue`: its store's incarnation goes on.
/// - `restore` sets `Restore`: the next start opens the store as a copy, a new incarnation.
/// - That start sets `Continue` before it opens, so a kill while it opens leaves the next
///   start to continue the incarnation the restore's first transaction began.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Start {
    #[default]
    Continue,
    Restore,
}

/// A worker running one effect.
pub(crate) struct Worker {
    pub(crate) request: EffectRequest,
    future: EffectFuture<'static, EffectDone>,
}

/// One daemon by alias.
pub struct Node {
    pub alias: String,
    pub index: usize,
    pub path: PathBuf,
    pub kernel: Option<Kernel>,
    pub id: Option<DaemonId>,
    pub fake: Fake,
    /// What a person acts on beside the daemon, outliving its restarts.
    pub outside: crate::interaction::Outside,
    /// The build this daemon runs, which its lifetime pins.
    pub build: String,
    /// The build the init system starts once this one gives way.
    pub(crate) next_build: Option<String>,
    /// The registrations this build puts in place of setup capabilities (S14's `register`).
    pub registrations: Vec<String>,
    /// Each keyed-latest View this build folds, and whether its fold replaces a source's
    /// rows on a checked, complete read.
    pub(crate) views: BTreeMap<String, bool>,
    pub unattended: bool,
    pub suspended: bool,
    pub down: Option<Down>,
    /// How the init system starts the daemon next.
    pub start: Start,
    opens: u64,
    pub(crate) workers: Vec<Worker>,
    /// Workers the world lost, which the kernel was told of. A killed worker cannot be told
    /// from a hung one, so each counts as running until its daemon's process ends.
    pub(crate) lost: Vec<EffectRequest>,
    /// Invariant problems the world saw while driving the daemon, reported with the next
    /// check.
    pub(crate) observed: Vec<crate::invariants::Problem>,
    /// Intent keys whose next run's answer is lost on the way back: the provider performed
    /// the effect, and the kernel hears that its outcome is unknown (`lose_receipt`).
    pub(crate) lose_answers: Vec<String>,
    /// A planned kill took the daemon down for a fault that brings it back once the step's
    /// action is done (S16's `empty_listing_before_commit`).
    pub(crate) restart_after_kill: bool,
    /// The truth ledgers of the providers of the daemon's earlier homes, which performed the
    /// effects a store restored from an export holds (S23).
    pub earlier: Vec<sw_provider_fake::TruthLedger>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("alias", &self.alias)
            .field("id", &self.id)
            .field("suspended", &self.suspended)
            .field("down", &self.down)
            .finish_non_exhaustive()
    }
}

impl Node {
    /// The truth ledger of every provider the daemon's world holds: its fake and, in S8,
    /// each of its instances' fakes.
    pub fn ledger(&self) -> sw_provider_fake::TruthLedger {
        let fleet = self.outside.fleet.ledger();
        let own = self.fake.ledger();
        sw_provider_fake::TruthLedger::merged([&own, &fleet].into_iter().chain(self.earlier.iter()))
    }

    /// Whether the daemon steps: running and not suspended.
    pub fn live(&self) -> bool {
        self.kernel.is_some() && !self.suspended
    }

    /// Drops the kernel without anything written, as a process loss leaves it. Its workers
    /// end with the process.
    pub(crate) fn crash(&mut self, down: Down) {
        self.kernel = None;
        // A reader an export's run never took ends with the process.
        self.outside.exports.clear();
        self.workers.clear();
        self.lost.clear();
        self.down = Some(down);
    }
}

/// A root Intent a client keeps: the Intent, its authority, the Operation once heard and
/// the last answer to a retry.
#[derive(Debug, Clone)]
pub struct Persisted {
    pub intent: Intent,
    pub authority: usize,
    pub operation: Option<OperationId>,
    pub outcome: Option<IntentOutcome>,
}

/// A model client. What it persists survives `kill_client`.
#[derive(Debug, Clone)]
pub struct Client {
    pub alive: bool,
    pub intents: BTreeMap<String, Persisted>,
    pub order: Vec<String>,
    /// What it wrote while it could not reach the authority: never an Intent, never sent.
    pub drafts: Vec<Intent>,
    /// Every key it sent or asked about, with the daemon it reached for.
    pub contacts: Vec<(String, usize)>,
}

impl Default for Client {
    fn default() -> Self {
        Client {
            alive: true,
            intents: BTreeMap::new(),
            order: Vec::new(),
            drafts: Vec::new(),
            contacts: Vec::new(),
        }
    }
}

/// What an armed fault does when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fires {
    /// The daemon's process stops.
    KillDaemon,
    /// The Operation's worker is lost and the daemon goes on.
    LoseWorker,
}

/// A fault the file armed at a journal boundary.
#[derive(Debug, Clone)]
pub(crate) struct ArmedKill {
    pub(crate) daemon: String,
    /// The Operation's key, or any Operation's.
    pub(crate) key: Option<String>,
    pub(crate) after: EntryKind,
    pub(crate) fires: Fires,
}

/// A delay armed from an Operation's next boundary.
#[derive(Debug, Clone)]
pub(crate) struct ArmedDelay {
    pub(crate) daemon: String,
    pub(crate) key: String,
    pub(crate) span: SignedDuration,
}

/// A boundary by what it is rather than when: daemon alias, capability, Intent key and
/// where it falls.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signature {
    pub daemon: String,
    pub capability: String,
    pub key: String,
    pub after: After,
}

/// Where a boundary falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum After {
    /// After an entry of this kind, in the transaction that appended it.
    Entry(EntryKind),
    /// Between a provider's answer to a reconcilable write's run and the transaction that
    /// records it: the effect happened and the daemon has not written it down. No journal
    /// entry marks it, so the world counts it (ownership design, O1).
    Answer,
}

/// The sweep's state in one run: the boundary to kill at, none to count only.
#[derive(Debug, Default)]
pub(crate) struct Sweeper {
    pub(crate) at: Option<usize>,
    pub(crate) seen: usize,
    /// Each boundary passed, with its signature and the transaction it follows, named by
    /// its daemon and first position.
    pub(crate) passed: Vec<(Signature, (String, Seq))>,
    pub(crate) fired: Option<Signature>,
}

/// What the world's hooks share.
#[derive(Debug, Default)]
pub(crate) struct Armed {
    pub(crate) kills: Vec<ArmedKill>,
    /// Kills armed at an Operation's boundary after an entry of a kind, which take effect at
    /// its next boundary; and those whose first boundary passed, by daemon and key.
    pub(crate) next_kills: Vec<ArmedKill>,
    pub(crate) next: Vec<(String, String, Fires)>,
    /// Workers lost at a boundary, by daemon, for the world to tell the kernel once the
    /// call whose transaction passed the boundary returns.
    pub(crate) lose: Vec<(String, OperationId)>,
    pub(crate) delays: Vec<ArmedDelay>,
    pub(crate) sweep: Option<Sweeper>,
    /// How the last kill the hooks asked for stops its daemon.
    pub(crate) kill: Option<Down>,
    /// Each planned kill that fired, with its boundary.
    pub(crate) fired: Vec<Boundary>,
    pub(crate) planted: Planted,
    /// Each daemon's last log position, as its boundaries passed.
    pub(crate) last: BTreeMap<String, Seq>,
    /// Give-ways armed at a boundary, and those whose boundary passed.
    pub(crate) give_ways: Vec<crate::install::GiveWayArm>,
    pub(crate) fired_give_ways: Vec<crate::install::GiveWayArm>,
    /// The daemon whose boundary the hook saw last.
    pub(crate) last_alias: String,
    /// What the sweep's kill leaves of the store.
    pub(crate) kill_store: KillStore,
    /// Unsynced store changes the sweep's power losses dropped.
    #[cfg(feature = "faults")]
    pub(crate) lost_writes: usize,
    /// Power losses that left the store a WAL to recover from.
    #[cfg(feature = "faults")]
    pub(crate) hot_wals: usize,
    /// Names and contents the power losses put back in the exports folder: renames undone,
    /// names removed, files reverted or emptied.
    #[cfg(feature = "faults")]
    pub(crate) export_losses: usize,
    /// Copies of a store armed at a boundary (crate::restore).
    pub(crate) copies: Vec<crate::restore::ArmedCopy>,
    /// Kills armed at an Operation's lookups (crate::lookups).
    pub(crate) lookup_kills: Vec<crate::lookups::ArmedLookupKill>,
    /// Kills armed at an Operation's runs (crate::runs).
    pub(crate) run_kills: Vec<crate::runs::ArmedRunKill>,
    /// The history every kernel's build declares beside the cut, in place of this build's,
    /// when a test names one (F81).
    pub(crate) history: Option<sw_kernel::faults::History>,
}

impl Armed {
    /// Fires an armed fault at `boundary`: the kill the hook answers, or the worker the
    /// world loses once the call returns.
    fn fire(&mut self, fires: Fires, boundary: &Boundary) -> Option<FaultAction> {
        self.fired.push(boundary.clone());
        match fires {
            Fires::KillDaemon => {
                self.kill = Some(Down::Planned);
                Some(FaultAction::Kill)
            }
            Fires::LoseWorker => {
                let daemon = self.last_alias.clone();
                self.lose.push((daemon, boundary.operation));
                None
            }
        }
    }
}

/// One daemon's fault hook.
struct Hook {
    alias: String,
    fake: Fake,
    armed: Arc<Mutex<Armed>>,
}

impl FaultHook for Hook {
    fn at(&mut self, boundary: &Boundary) -> FaultAction {
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        armed.last.insert(self.alias.clone(), boundary.seq);
        armed.last_alias.clone_from(&self.alias);
        crate::restore::take_copies(&mut armed, &self.alias, boundary);
        let key = boundary.key.as_str();
        if let Some(i) = armed.give_ways.iter().position(|g| {
            g.spec.id == self.alias
                && g.spec.at.key == key
                && g.spec.at.after_entry == boundary.after
        }) {
            let fired = armed.give_ways.remove(i);
            armed.fired_give_ways.push(fired);
        }
        if let Some(i) = armed
            .delays
            .iter()
            .position(|d| d.daemon == self.alias && d.key == key)
        {
            let delay = armed.delays.remove(i);
            self.fake.delay(delay.span);
        }
        if let Some(i) = armed
            .next
            .iter()
            .position(|(daemon, k, _)| *daemon == self.alias && k == key)
        {
            let (_, _, fires) = armed.next.remove(i);
            if let Some(action) = armed.fire(fires, boundary) {
                return action;
            }
        }
        if let Some(i) = armed.next_kills.iter().position(|k| {
            k.daemon == self.alias
                && k.key.as_deref().is_none_or(|k| k == key)
                && k.after == boundary.after
        }) {
            let armed_kill = armed.next_kills.remove(i);
            // A steer's or a queue's next entry is its application, which the kernel
            // writes in a step of its own: the fault lands at the admission's boundary,
            // before that step.
            if matches!(boundary.intent, Some("steer" | "queue")) {
                if let Some(action) = armed.fire(armed_kill.fires, boundary) {
                    return action;
                }
            } else {
                armed
                    .next
                    .push((armed_kill.daemon, key.to_owned(), armed_kill.fires));
            }
        }
        if let Some(i) = armed.kills.iter().position(|k| {
            k.daemon == self.alias
                && k.key.as_deref().is_none_or(|k| k == key)
                && k.after == boundary.after
        }) {
            armed.kills.remove(i);
            armed.kill = Some(Down::Planned);
            armed.fired.push(boundary.clone());
            return FaultAction::Kill;
        }
        let Some(sweep) = armed.sweep.as_mut() else {
            return FaultAction::Continue;
        };
        let index = sweep.seen;
        sweep.seen += 1;
        let signature = Signature {
            daemon: self.alias.clone(),
            capability: boundary.capability.to_string(),
            key: key.to_owned(),
            after: After::Entry(boundary.after),
        };
        if sweep.at.is_none() {
            sweep.passed.push((
                signature.clone(),
                (self.alias.clone(), boundary.transaction),
            ));
        }
        if sweep.at == Some(index) {
            sweep.fired = Some(signature);
            armed.kill = Some(Down::Swept);
            return FaultAction::Kill;
        }
        FaultAction::Continue
    }
}

/// The last root Intent a client submitted: the scenario's owner Operation.
#[derive(Debug, Clone)]
pub struct Root {
    pub node: usize,
    pub principal: Principal,
    pub key: IntentKey,
}

/// Everything a scenario runs in.
pub struct World {
    pub now: Timestamp,
    /// The clock every provider reads, moved with `now`.
    clock: Arc<ManualClock>,
    pub nodes: Vec<Node>,
    pub clients: BTreeMap<String, Client>,
    pub principals: Vec<String>,
    pub partitions: BTreeSet<(String, String)>,
    /// The Operation first accepted under each root key.
    pub original: BTreeMap<String, OperationId>,
    pub root: Option<Root>,
    /// Each daemon's last log position when any daemon was last suspended.
    pub suspended: BTreeMap<String, Seq>,
    /// Each daemon's last log position before it last restarted.
    pub restarted: BTreeMap<String, Seq>,
    /// After each step, which daemons held a Lease of each kind.
    pub holders: Vec<BTreeMap<ResourceKind, Vec<String>>>,
    pub(crate) armed: Arc<Mutex<Armed>>,
    /// The refusals the current step's actions met, newest last.
    pub refusals: Vec<Refusal>,
    /// What the current step's answer was answered, when it was admitted.
    pub answered: Option<IntentOutcome>,
    /// The Operation the current step's action was answered with, when it was admitted.
    pub answered_operation: Option<OperationId>,
    /// Each daemon's last log position as the current step began (`appended`).
    pub step_start: Vec<Option<Seq>>,
    /// Each run's delegation and what each principal's Discover listed before the first step
    /// (S13, S15).
    pub agents: crate::agents::Agents,
    /// The registry Generation each root key was submitted under (S14's `at_submit`).
    pub at_submit: BTreeMap<String, u64>,
    /// How many `bundle` steps ran, which keys each lifecycle Intent (S6).
    pub bundle_changes: u64,
    /// The Operation the step's `read_evidence` read, at its daemon, with the Decisions it
    /// had before (S7).
    pub read_from: Option<(usize, OperationId, usize)>,
    /// What each client following a View was shown, by subject and alert time.
    pub(crate) shown: crate::views::Shown,
    /// While a burst runs, how long each submission and each daemon step took, in
    /// milliseconds (S8).
    pub(crate) timings: Option<Vec<f64>>,
    /// Every root Intent of a model client's key that reached a daemon, for the
    /// statechart rules about clients.
    pub posts: Vec<crate::statechart::Post>,
    /// Who is posting and why while a client's submission or retry sends.
    pub(crate) posting: Option<(String, crate::statechart::Cause)>,
    /// Each daemon's keyed-latest View pages at the last check, by daemon and View.
    pub(crate) pages: BTreeMap<(String, String), sw_kernel::ViewPage>,
    /// What the last burst timed.
    pub(crate) burst_timings: Vec<f64>,
    seed: u64,
    policy: Policy,
    pub(crate) scenario: Scenario,
    /// Which of the kernel's own recurring Operations each daemon runs: none in a scenario
    /// file's world, the compaction in the property world.
    pub(crate) own: sw_kernel::OwnSchedules,
    /// The folder the daemons write checkpoint exports into, when the setup lists them.
    pub exports: Option<PathBuf>,
    /// The power-loss model's hold on that folder, under a power-loss sweep.
    #[cfg(feature = "faults")]
    exports_tree: Option<sw_power_loss::EnrolledTree>,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("World")
            .field("now", &self.now)
            .field("nodes", &self.nodes)
            .finish_non_exhaustive()
    }
}

/// FNV-1a over the scenario's name: the seed of its IDs.
fn seed_of(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Replaces daemon aliases among argument values with the daemons' IDs.
fn resolve(value: &Value, ids: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(text) => ids
            .get(text)
            .map_or_else(|| value.clone(), |id| Value::String(id.clone())),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(k, v)| (k.clone(), resolve(v, ids)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| resolve(v, ids)).collect()),
        other => other.clone(),
    }
}

impl World {
    /// Builds the scenario's world with each daemon's store under `dir`, and opens every
    /// daemon at its first epoch.
    pub fn new(scenario: &Scenario, dir: &Path) -> Result<World, WorldError> {
        World::with_planted(scenario, dir, Planted::default())
    }

    /// The world with bugs planted in every kernel it opens.
    pub fn with_planted(
        scenario: &Scenario,
        dir: &Path,
        planted: Planted,
    ) -> Result<World, WorldError> {
        World::build(
            scenario,
            dir,
            planted,
            None,
            sw_kernel::OwnSchedules::default(),
            KillStore::Kept,
            None,
        )
    }

    /// The world with every daemon running a build that declares `history` beside the cut,
    /// in place of this build's (F81): the store history's proof that a build which adds an
    /// optional member keeps a store the cut wrote.
    pub fn with_history(
        scenario: &Scenario,
        dir: &Path,
        history: sw_kernel::faults::History,
    ) -> Result<World, WorldError> {
        World::build(
            scenario,
            dir,
            Planted::default(),
            None,
            sw_kernel::OwnSchedules::default(),
            KillStore::Kept,
            Some(history),
        )
    }

    /// The world with each daemon running the kernel's own recurring Operations `own`, as
    /// the property world runs the compaction.
    pub fn with_schedules(
        scenario: &Scenario,
        dir: &Path,
        own: sw_kernel::OwnSchedules,
    ) -> Result<World, WorldError> {
        World::build(
            scenario,
            dir,
            Planted::default(),
            None,
            own,
            KillStore::Kept,
            None,
        )
    }

    /// The world under the crash sweep, whose hook counts every boundary from the first
    /// daemon start and kills at boundary `at`, leaving the store as `kill_store` says. A
    /// daemon killed while it starts is started again at its next epoch, as the init system
    /// would.
    #[cfg(feature = "faults")]
    pub(crate) fn swept(
        scenario: &Scenario,
        dir: &Path,
        planted: Planted,
        at: Option<usize>,
        kill_store: KillStore,
    ) -> Result<World, WorldError> {
        World::build(
            scenario,
            dir,
            planted,
            Some(at),
            sw_kernel::OwnSchedules::default(),
            kill_store,
            None,
        )
    }

    /// Cuts the power under the exports folder before its reported event `at`, as the cut
    /// sweep inside an export does. The daemon whose export makes that event dies with it.
    #[cfg(feature = "faults")]
    pub(crate) fn arm_export_cut(&self, at: usize) -> Result<(), WorldError> {
        let root = self
            .exports
            .as_ref()
            .filter(|_| self.exports_tree.is_some())
            .ok_or_else(|| action("no exports folder is under the power-loss model"))?;
        sw_power_loss::arm_tree(root, at).map_err(|e| action(format!("the exports cut: {e}")))
    }

    /// Every event the exports folder reported to the power-loss model, and where its numbered
    /// cut stands.
    #[cfg(feature = "faults")]
    pub(crate) fn export_events(
        &self,
    ) -> Result<(Vec<sw_power_loss::tree::TreeEvent>, sw_power_loss::CutAt), WorldError> {
        match (&self.exports, &self.exports_tree) {
            (Some(root), Some(_)) => {
                let failed =
                    |e: sw_power_loss::PowerLossError| action(format!("the exports folder: {e}"));
                Ok((
                    sw_power_loss::tree_events(root).map_err(failed)?,
                    sw_power_loss::tree_cut_at(root).map_err(failed)?,
                ))
            }
            _ => Ok((Vec::new(), sw_power_loss::CutAt::Unarmed)),
        }
    }

    fn build(
        scenario: &Scenario,
        dir: &Path,
        planted: Planted,
        sweep: Option<Option<usize>>,
        own: sw_kernel::OwnSchedules,
        kill_store: KillStore,
        history: Option<sw_kernel::faults::History>,
    ) -> Result<World, WorldError> {
        let now: Timestamp = START
            .parse()
            .map_err(|e| action(format!("start time: {e}")))?;
        let policy = policy(scenario)?;
        let clock = Arc::new(ManualClock::new(now));
        let armed = Arc::new(Mutex::new(Armed {
            planted,
            sweep: sweep.map(|at| Sweeper {
                at,
                ..Sweeper::default()
            }),
            kill_store,
            history,
            ..Armed::default()
        }));
        let mut nodes = Vec::new();
        for (index, spec) in scenario.setup.daemons.iter().enumerate() {
            let profile = if spec.provider == "fake-remote" {
                Profile::Remote
            } else {
                Profile::Instant
            };
            let seeds: Vec<Seed> = spec
                .machines
                .iter()
                .map(|m| Seed {
                    name: m.name.clone(),
                    state: sw_provider_fake::state(&m.state),
                    generation: m.generation,
                })
                .collect();
            let fake = Fake::new(&spec.provider, profile, clock.clone(), &seeds);
            // The scenario world's providers model runtimes that delete a running machine,
            // as S16's delete after a late start does, not a kind on the K1 contract.
            fake.delete_from(sw_provider_fake::Deletes::Any);
            if let Some(class) = spec
                .provider_class
                .as_ref()
                .and_then(crate::install::typed::<crate::ownership::ClassSpec>)
            {
                class.declare(&fake);
            }
            if let Some(attempts) = spec
                .attempts
                .as_ref()
                .and_then(crate::install::typed::<crate::restore::AttemptsSpec>)
            {
                fake.key_attempts(attempts.attempts());
            }
            for capability in &scenario.setup.capabilities {
                if capability.fault == Some(CapabilityFault::KillWorkerBeforeNextEntry) {
                    fake.kill_workers(WorkerFault {
                        capability: Some(capability.name.clone()),
                        key: None,
                        every: true,
                    });
                }
            }
            let mut outside = crate::interaction::Outside::new(clock.clone());
            if scenario.steps.iter().any(|s| s.bundle.is_some()) {
                outside.bundles = Some(crate::bundles::TestBundles::new(clock.clone()));
            }
            if let Some(instances) = spec
                .instances
                .as_ref()
                .and_then(crate::install::typed::<Vec<crate::fleet::InstanceSpec>>)
            {
                let reading: Arc<dyn sw_compute::Clock> = clock.clone();
                outside.fleet = crate::fleet::Fleet::new(&instances, &reading);
            }
            nodes.push(Node {
                alias: spec.id.clone(),
                index,
                path: dir.join(format!("{}.db", spec.id)),
                kernel: None,
                id: None,
                fake,
                outside,
                build: spec
                    .build
                    .as_ref()
                    .and_then(crate::install::typed::<String>)
                    .unwrap_or_else(|| "dev".into()),
                next_build: None,
                registrations: Vec::new(),
                views: BTreeMap::new(),
                unattended: spec.advertises == Some(Advertises::Unattended),
                suspended: false,
                down: None,
                start: Start::Continue,
                opens: 0,
                workers: Vec::new(),
                lost: Vec::new(),
                observed: Vec::new(),
                lose_answers: Vec::new(),
                restart_after_kill: false,
                earlier: Vec::new(),
            });
        }
        // S23's exports: one folder beside the stores that every daemon writes into.
        let exports = crate::exports::root(dir, &scenario.setup.capabilities);
        if let Some(root) = &exports {
            std::fs::create_dir_all(root)
                .map_err(|e| action(format!("{}: {e}", root.display())))?;
            for node in &mut nodes {
                node.outside.exports.root = Some(root.clone());
            }
        }
        // Under a power loss the exports folder loses what was never synced, as the stores do.
        #[cfg(feature = "faults")]
        let exports_tree = match (&exports, kill_store) {
            (Some(root), KillStore::PowerLoss(_)) => Some(
                sw_power_loss::enroll_tree(root)
                    .map_err(|e| action(format!("the exports folder: {e}")))?,
            ),
            _ => None,
        };
        let mut world = World {
            now,
            clock,
            nodes,
            clients: BTreeMap::new(),
            principals: scenario.setup.principals.clone(),
            partitions: BTreeSet::new(),
            original: BTreeMap::new(),
            root: None,
            suspended: BTreeMap::new(),
            restarted: BTreeMap::new(),
            holders: Vec::new(),
            armed,
            refusals: Vec::new(),
            answered: None,
            answered_operation: None,
            step_start: Vec::new(),
            agents: crate::agents::Agents::default(),
            at_submit: BTreeMap::new(),
            bundle_changes: 0,
            read_from: None,
            shown: crate::views::Shown::new(),
            timings: None,
            posts: Vec::new(),
            posting: None,
            pages: BTreeMap::new(),
            burst_timings: Vec::new(),
            seed: seed_of(&scenario.scenario),
            policy,
            scenario: scenario.clone(),
            own,
            exports,
            #[cfg(feature = "faults")]
            exports_tree,
        };
        for (index, spec) in scenario.setup.daemons.iter().enumerate() {
            if let Some(pipelines) = spec
                .pipelines
                .as_ref()
                .and_then(crate::install::typed::<Vec<crate::views::Pipeline>>)
            {
                world.nodes[index].outside.sources.set_pipelines(&pipelines);
            }
            for source in spec
                .sources
                .as_ref()
                .and_then(crate::install::typed::<Vec<crate::namespace::SourceSpec>>)
                .unwrap_or_default()
            {
                world.nodes[index].outside.sources.namespaces.set(&source);
            }
            for workspace in spec
                .workspaces
                .as_ref()
                .and_then(crate::install::typed::<Vec<crate::workspace::WorkspaceSpec>>)
                .unwrap_or_default()
            {
                world.nodes[index].outside.workspaces.add(&workspace);
            }
        }
        for index in 0..world.nodes.len() {
            let mut epoch = world.open(index)?;
            if sweep.is_some() {
                while epoch.is_none() {
                    epoch = world.open(index)?;
                }
                continue;
            }
            let want = scenario.setup.daemons[index].epoch;
            if epoch != Some(want) {
                return Err(action(format!(
                    "{} opened at epoch {epoch:?}, not the setup's {want}",
                    world.nodes[index].alias
                )));
            }
        }
        world.prepare()?;
        Ok(world)
    }

    /// The Views the setup adds beside `machines`.
    pub(crate) fn views(&self) -> Vec<String> {
        self.scenario
            .setup
            .views
            .as_ref()
            .and_then(crate::install::typed::<Vec<String>>)
            .unwrap_or_default()
    }

    pub(crate) fn armed(&self) -> MutexGuard<'_, Armed> {
        self.armed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens daemon `index` over its store, as the init system starts `forged`, and
    /// answers the epoch it began, or none when a kill stopped it during recovery.
    pub fn open(&mut self, index: usize) -> Result<Option<u64>, WorldError> {
        let notifications = if self
            .views()
            .iter()
            .any(|v| v == crate::views::NOTIFICATIONS)
        {
            crate::views::rules()?
        } else {
            Vec::new()
        };
        let namespace = self.views().iter().any(|v| v == crate::namespace::VIEW);
        let fleet = self.views().iter().any(|v| v == crate::fleet::VIEW);
        let own = self.own;
        let node = &mut self.nodes[index];
        node.opens += 1;
        let registry = crate::capabilities::registry(
            &node.fake,
            &node.outside,
            &self.scenario.setup.capabilities,
            &crate::capabilities::Build {
                drop: Vec::new(),
                add: node.registrations.clone(),
            },
        )?;
        let (planted, history) = {
            let armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
            (armed.planted, armed.history)
        };
        let mut config = KernelConfig {
            views: vec![
                ViewDecl::new(
                    FoldSpec {
                        view: "machines".into(),
                        key: "/name".into(),
                        replace: false,
                        stale_seconds: None,
                        unavailable_seconds: None,
                    },
                    sw_kernel::CapabilityName::new(sw_names::MACHINE_START_V1)
                        .map_err(|e| action(e.to_string()))?,
                    "/machine",
                ),
                ViewDecl {
                    resources: Some(sw_kernel::ResourceRows {
                        name: "/machine".into(),
                        generation: "/resource/generation".into(),
                        state: "/observed".into(),
                        at_rest: vec!["stopped".into()],
                    }),
                    ..ViewDecl::new(
                        FoldSpec {
                            view: "inventory".into(),
                            key: "/machine".into(),
                            replace: true,
                            stale_seconds: None,
                            unavailable_seconds: None,
                        },
                        sw_kernel::CapabilityName::new(sw_family_machines::INVENTORY)
                            .map_err(|e| action(e.to_string()))?,
                        "/machines",
                    )
                },
            ],
            faults: Faults {
                hook: Some(Box::new(Hook {
                    alias: node.alias.clone(),
                    fake: node.fake.clone(),
                    armed: Arc::clone(&self.armed),
                })),
                history,
                ..crate::invariants::planted(planted)
            },
            build: node.build.clone(),
            notifications,
            own,
            run_host: Some(Arc::new(crate::agents::Scripts {
                fake: node.fake.clone(),
            })),
            bundles: node
                .outside
                .bundles
                .clone()
                .map(|b| Arc::new(b) as Arc<dyn sw_kernel::BundleSource>),
            ..KernelConfig::default()
        };
        if fleet {
            config.views.push(crate::fleet::view()?);
        }
        node.views = config
            .views
            .iter()
            .map(|v| (v.fold.view.clone(), v.fold.replace))
            .collect();
        if namespace {
            config.views.push(crate::namespace::reads()?);
            node.views.insert(crate::namespace::READS.into(), true);
            config.packets.push(sw_kernel::PacketDecl(Arc::new(
                crate::namespace::NamespacePacket::new(&node.outside.sources.namespaces)?,
            )));
        }
        let seed = self.seed ^ ((index as u64) << 40) ^ node.opens;
        let start = match std::mem::take(&mut node.start) {
            Start::Continue => Kernel::open,
            Start::Restore => Kernel::restore,
        };
        let opened = start(
            &node.path,
            registry,
            self.policy.clone(),
            config,
            Box::new(RngIds::seeded(seed)),
            self.now,
        );
        if self.power_cut(index) {
            drop(opened);
            self.stop(index, Down::Swept)?;
            return Ok(None);
        }
        match opened {
            Ok((kernel, recovery)) => {
                let node = &mut self.nodes[index];
                node.id = Some(recovery.daemon);
                node.kernel = Some(kernel);
                node.down = None;
                Ok(Some(recovery.epoch.get()))
            }
            Err(KernelError::Killed(_)) => {
                let down = self.armed().kill.take().unwrap_or(Down::Swept);
                self.stop(index, down)?;
                Ok(None)
            }
            Err(source) => Err(WorldError::Kernel {
                daemon: self.nodes[index].alias.clone(),
                source: Box::new(source),
            }),
        }
    }

    /// Stops daemon `index` after a kill. The sweep's kill under a power loss also cuts the
    /// power under its store before the process's connection closes, and then puts the
    /// store's files back to what stable storage held.
    fn stop(&mut self, index: usize, down: Down) -> Result<(), WorldError> {
        let kill_store = self.armed().kill_store;
        match (down, kill_store) {
            #[cfg(feature = "faults")]
            (Down::Swept, KillStore::PowerLoss(loss)) => {
                let path = self.nodes[index].path.clone();
                let lost = |e: sw_power_loss::PowerLossError| {
                    action(format!("power loss under {}: {e}", path.display()))
                };
                sw_power_loss::cut(&path).map_err(lost)?;
                self.nodes[index].crash(down);
                let restored = sw_power_loss::restore(&path, loss).map_err(lost)?;
                let mut armed = self.armed();
                armed.lost_writes += restored.lost();
                // The connection closed after the cut, so its last checkpoint never happened:
                // the store reopens through SQLite's recovery from the WAL.
                if restored
                    .files
                    .iter()
                    .any(|r| r.path.to_string_lossy().ends_with("-wal") && r.length > 0)
                {
                    armed.hot_wals += 1;
                }
                drop(armed);
                // The exports folder stands on the same host, and loses what was never synced.
                if let (Some(root), Some(_)) = (&self.exports, &self.exports_tree) {
                    let lost = sw_power_loss::restore_tree(root)
                        .map_err(|e| action(format!("power loss under {}: {e}", root.display())))?;
                    self.armed().export_losses += lost.vanished.len()
                        + lost.unrenamed.len()
                        + lost.reverted.len()
                        + lost.emptied.len();
                }
            }
            _ => self.nodes[index].crash(down),
        }
        Ok(())
    }

    /// Stops and restores every daemon whose store the power-loss VFS cut outside a kernel
    /// call, such as inside a newer build's write the scenario makes into a stopped daemon's
    /// store, and answers whether there was one.
    #[cfg(feature = "faults")]
    pub(crate) fn recover_cut(&mut self) -> Result<bool, WorldError> {
        let mut any = false;
        for index in 0..self.nodes.len() {
            if self.power_cut(index) {
                self.stop(index, Down::Swept)?;
                any = true;
            }
        }
        Ok(any)
    }

    /// Whether the power-loss VFS cut the power under daemon `index`'s store inside the call
    /// that just returned (a cut point inside a commit). The process died at the cut, so
    /// nothing the call answered left it.
    fn power_cut(&self, index: usize) -> bool {
        #[cfg(feature = "faults")]
        if matches!(self.armed().kill_store, KillStore::PowerLoss(_)) {
            return sw_power_loss::is_cut(&self.nodes[index].path) || self.export_cut();
        }
        let _ = index;
        false
    }

    /// Whether the power was cut inside an export, between its file writes: the export's
    /// daemon died at the cut, so nothing its workers answered left it.
    fn export_cut(&self) -> bool {
        #[cfg(feature = "faults")]
        if let (Some(root), Some(_)) = (&self.exports, &self.exports_tree) {
            return sw_power_loss::is_tree_cut(root);
        }
        false
    }

    /// Stops daemon `index` without giving way, as a process loss does, and starts it at
    /// its next epoch.
    pub fn restart(&mut self, index: usize) -> Result<Option<u64>, WorldError> {
        let alias = self.nodes[index].alias.clone();
        let last = self.armed().last.get(&alias).copied().unwrap_or(Seq::ZERO);
        self.restarted.insert(alias, last);
        self.nodes[index].crash(Down::Planned);
        self.open(index)
    }

    /// The node an alias names.
    pub fn node(&self, alias: &str) -> Result<usize, WorldError> {
        self.nodes
            .iter()
            .position(|n| n.alias == alias)
            .ok_or_else(|| action(format!("no daemon {alias}")))
    }

    /// The node whose daemon ID is `id`.
    pub fn by_id(&self, id: &str) -> Option<usize> {
        self.nodes
            .iter()
            .position(|n| n.id.is_some_and(|d| d.to_string() == id))
    }

    /// Runs `f` on daemon `index`'s kernel. A kill stops the daemon and answers none.
    pub(crate) fn call<T>(
        &mut self,
        index: usize,
        f: impl FnOnce(&mut Kernel, Timestamp) -> Result<T, KernelError>,
    ) -> Result<Option<T>, WorldError> {
        let now = self.now;
        let armed = Arc::clone(&self.armed);
        let node = &mut self.nodes[index];
        let alias = node.alias.clone();
        let Some(kernel) = node.kernel.as_mut() else {
            return Ok(None);
        };
        let result = f(kernel, now).and_then(|value| {
            // The workers an armed fault lost at a boundary this call passed.
            let lost: Vec<OperationId> = {
                let mut armed = armed.lock().unwrap_or_else(PoisonError::into_inner);
                let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(&mut armed.lose)
                    .into_iter()
                    .partition(|(daemon, _)| *daemon == alias);
                armed.lose = others;
                mine.into_iter().map(|(_, operation)| operation).collect()
            };
            for operation in lost {
                kernel.lose_worker(operation)?;
            }
            Ok(value)
        });
        if self.power_cut(index) {
            drop(result);
            self.stop(index, Down::Swept)?;
            return Ok(None);
        }
        match result {
            Ok(value) => Ok(Some(value)),
            Err(KernelError::Killed(_)) => {
                let down = self.armed().kill.take().unwrap_or(Down::Swept);
                self.stop(index, down)?;
                Ok(None)
            }
            Err(source) => Err(WorldError::Kernel {
                daemon: self.nodes[index].alias.clone(),
                source: Box::new(source),
            }),
        }
    }

    /// Restarts every daemon the sweep killed, as the init system restarts a failed
    /// `forged`, and answers whether it restarted any.
    pub(crate) fn recover_swept(&mut self) -> Result<bool, WorldError> {
        let mut any = false;
        for index in 0..self.nodes.len() {
            if matches!(self.nodes[index].down, Some(Down::Swept | Down::Supervised)) {
                self.open(index)?;
                any = true;
            }
        }
        Ok(any)
    }

    /// One round of one daemon: a step, its effects handed to workers, and every worker
    /// polled. It answers whether anything happened.
    fn drive(&mut self, index: usize) -> Result<bool, WorldError> {
        let Some(step) = self.timed(|w| w.call(index, |k, now| k.step(now)))? else {
            return Ok(true);
        };
        if step.exit {
            self.exited(index)?;
            return Ok(true);
        }
        let mut progressed =
            !step.effects.is_empty() || !step.published.is_empty() || !step.interrupts.is_empty();
        // A cancel stopped these effects: their futures are dropped and the kernel told.
        for attempt in step.interrupts {
            self.nodes[index]
                .workers
                .retain(|w| w.request.attempt != attempt);
            if self.call(index, |k, _| k.effect_lost(attempt))?.is_none() {
                return Ok(true);
            }
        }
        for request in step.effects {
            let node = &mut self.nodes[index];
            // A resumed run must not share its busy claim with a worker the kernel lost.
            for lost in &node.lost {
                if lost.attempt.operation == request.attempt.operation
                    && lost.attempt.fence == request.attempt.fence
                {
                    node.observed.push(crate::invariants::Problem {
                        check: crate::invariants::Check::Invariant(
                            crate::invariants::Invariant::EffectsInFlightHoldBusyClaims,
                        ),
                        daemon: node.alias.clone(),
                        detail: format!(
                            "{} resumed at fence {} while a lost worker still presents it",
                            request.attempt.operation, request.attempt.fence
                        ),
                    });
                }
            }
            let key = node
                .kernel
                .as_ref()
                .and_then(|k| k.operation(request.attempt.operation))
                .map(|r| r.key.clone());
            // The fault fires at the boundary after effect_begun: a reconciliation writes
            // none, so its worker is never the one killed.
            let killed = request.kind == sw_kernel::RequestKind::Run
                && key
                    .as_ref()
                    .is_some_and(|key| node.fake.kills_worker(&request.capability, key));
            if killed {
                let attempt = request.attempt;
                if self.call(index, |k, _| k.effect_lost(attempt))?.is_none() {
                    return Ok(true);
                }
                self.nodes[index].lost.push(request);
                continue;
            }
            if self.killed_at_lookup(index, &request)
                || self.killed_at_run(index, &request, crate::runs::RunKill::BeforeDispatch)
            {
                return Ok(true);
            }
            if request.capability.as_str() == crate::exports::EXPORT {
                self.hand_export_source(index);
            }
            let future = request.clone().start();
            self.nodes[index].workers.push(Worker { request, future });
        }
        self.give_ways_fired(index)?;
        progressed |= self.poll(index)?;
        Ok(progressed)
    }

    /// Polls every worker of daemon `index` and returns each answer.
    fn poll(&mut self, index: usize) -> Result<bool, WorldError> {
        let mut context = Context::from_waker(Waker::noop());
        let mut done = Vec::new();
        let workers = std::mem::take(&mut self.nodes[index].workers);
        let mut pending = Vec::new();
        for mut worker in workers {
            // The world's executor holds every effect on a hung instance (S8).
            let fleet = &self.nodes[index].outside.fleet;
            if fleet.executor(&worker.request.provider) == crate::fleet::Executor::Hung {
                pending.push(worker);
                continue;
            }
            match worker.future.as_mut().poll(&mut context) {
                Poll::Ready(answer) => done.push((worker.request, answer)),
                Poll::Pending => pending.push(worker),
            }
        }
        self.nodes[index].workers = pending;
        let progressed = !done.is_empty();
        if self.export_cut() {
            // The power went inside an export while it wrote its files: the daemon died there,
            // and no answer of this poll left it.
            self.stop(index, Down::Swept)?;
            return Ok(true);
        }
        for (request, mut answer) in done {
            if self.killed_at_answer(index, &request)? {
                // The sweep kills between the provider's answer and its receipt: every
                // answer of this poll is lost with the daemon.
                return Ok(true);
            }
            if self.killed_at_run(index, &request, crate::runs::RunKill::AfterLanding) {
                // The provider performed the run and the daemon dies before recording it.
                return Ok(true);
            }
            self.lose_answer(index, &mut answer);
            match self.call(index, |k, now| k.effect_done(answer, now)) {
                Ok(Some(())) => {}
                Ok(None) => return Ok(true),
                // An answer for an attempt the kernel no longer runs is refused, and that
                // refusal is the kernel's to give.
                Err(WorldError::Kernel { source, .. }) if matches!(&*source, KernelError::Refused(r) if r.reason == reason::SW_EFFECT_STALE) =>
                    {}
                Err(other) => return Err(other),
            }
        }
        Ok(progressed)
    }

    /// Runs every live daemon until none has anything left at the current time, restarting
    /// any the sweep killed.
    pub fn run(&mut self) -> Result<(), WorldError> {
        for _ in 0..100_000 {
            let mut progressed = self.recover_swept()?;
            for index in 0..self.nodes.len() {
                if self.nodes[index].live() {
                    progressed |= self.drive(index)?;
                }
            }
            if !progressed {
                return Ok(());
            }
        }
        Err(action("the daemons never ran out of work"))
    }

    /// The earliest instant after now at which a live daemon or a provider has work.
    pub fn next_wake(&self) -> Option<Timestamp> {
        let kernels = self
            .nodes
            .iter()
            .filter(|n| n.live())
            .filter_map(|n| n.kernel.as_ref()?.next_wake());
        let fakes = self
            .nodes
            .iter()
            .flat_map(|n| std::iter::once(&n.fake).chain(n.outside.fleet.fakes()))
            .filter_map(Fake::next_ready);
        let timers = self
            .nodes
            .iter()
            .filter_map(|n| n.outside.timers.next_after(self.now));
        kernels
            .chain(fakes)
            .chain(timers)
            .filter(|&at| at > self.now)
            .min()
    }

    /// Moves the clock to `at` and tells every provider.
    pub fn set_clock(&mut self, at: Timestamp) {
        self.now = at;
        self.clock.set(at);
        for node in &self.nodes {
            node.fake.tick();
            for fake in node.outside.fleet.fakes() {
                fake.tick();
            }
        }
    }

    /// Moves the clock by `span`, running the daemons at each stored wake instant on the
    /// way and at the end.
    pub fn advance(&mut self, span: SignedDuration) -> Result<(), WorldError> {
        let end = self.now.checked_add(span).unwrap_or(self.now);
        loop {
            self.run()?;
            match self.next_wake() {
                Some(next) if next <= end => self.set_clock(next),
                _ => break,
            }
        }
        self.set_clock(end);
        self.run()
    }

    /// Whether `client` can reach daemon `index`: live and not partitioned from it.
    pub fn reachable(&self, client: &str, index: usize) -> bool {
        self.nodes[index].live()
            && !self
                .partitions
                .contains(&(client.to_owned(), self.nodes[index].alias.clone()))
    }

    pub fn client(&mut self, name: &str) -> &mut Client {
        self.clients.entry(name.to_owned()).or_default()
    }

    /// The daemon IDs by alias, for argument values.
    fn ids(&self) -> BTreeMap<String, String> {
        self.nodes
            .iter()
            .filter_map(|n| Some((n.alias.clone(), n.id?.to_string())))
            .collect()
    }

    /// Where a client sends a root Intent: the owner its arguments name, which must
    /// advertise unattended, else the daemon whose provider holds the machine they name,
    /// else the only daemon.
    pub fn authority(&self, arguments: &Map<String, Value>) -> Result<usize, WorldError> {
        if let Some(owner) = arguments.get("owner").and_then(Value::as_str) {
            let index = self
                .by_id(owner)
                .ok_or_else(|| action(format!("no daemon {owner}")))?;
            if !self.nodes[index].unattended {
                return Err(action(format!(
                    "{} does not advertise unattended, so it cannot own a workflow that outlives the client",
                    self.nodes[index].alias
                )));
            }
            return Ok(index);
        }
        if let Some(machine) = arguments.get("machine").and_then(Value::as_str)
            && let Some(index) = self
                .nodes
                .iter()
                .position(|n| n.fake.resource(machine).is_some())
        {
            return Ok(index);
        }
        if self.nodes.len() == 1 {
            return Ok(0);
        }
        Err(action("no daemon is the authority for these arguments"))
    }

    /// A client persists a root Intent with its authority and an expiry seven days on,
    /// then sends it. A client that cannot reach the authority keeps what it wrote as an
    /// unsent draft. With `drop`, the daemon accepts and the response never arrives. A kill
    /// that interrupts the submission is answered by the client's one retry by key once the
    /// daemon is back.
    pub fn submit(
        &mut self,
        client: &str,
        principal: &str,
        key: &str,
        capability: &str,
        arguments: &Map<String, Value>,
        drop: bool,
    ) -> Result<(), WorldError> {
        if !self.client(client).alive {
            return Err(action(format!("client {client} is not running")));
        }
        if !self.principals.iter().any(|p| p == principal) {
            return Err(action(format!(
                "{principal} is not a principal of this scenario"
            )));
        }
        let arguments = self.references(&Value::Object(arguments.clone()))?;
        let arguments = match resolve(&arguments, &self.ids()) {
            Value::Object(members) => members,
            _ => Map::new(),
        };
        let authority = self.authority(&arguments)?;
        let intent = Intent {
            principal: principal
                .parse()
                .map_err(|e| action(format!("principal {principal}: {e}")))?,
            delegation: None,
            parent: None,
            key: IntentKey::new(key).map_err(|e| action(format!("key {key}: {e}")))?,
            capability: sw_kernel::CapabilityName::new(capability)
                .map_err(|e| action(format!("capability {capability}: {e}")))?,
            arguments: Value::Object(arguments),
            expires: self.now.checked_add(RECEIPT_PERIOD).ok(),
            preconditions: Vec::new(),
            context: Default::default(),
        };
        if !self.reachable(client, authority) {
            self.client(client).drafts.push(intent);
            return Ok(());
        }
        let c = self.client(client);
        c.intents.insert(
            key.to_owned(),
            Persisted {
                intent: intent.clone(),
                authority,
                operation: None,
                outcome: None,
            },
        );
        c.order.push(key.to_owned());
        c.contacts.push((key.to_owned(), authority));
        self.root = Some(Root {
            node: authority,
            principal: intent.principal.clone(),
            key: intent.key.clone(),
        });
        let mut answer = self.post(client, crate::statechart::Cause::Submit, authority, &intent)?;
        if answer.is_none() && !drop {
            // The kill interrupted the submission: the daemon is restarted and the client
            // retries once by key.
            self.run()?;
            if self.reachable(client, authority) {
                answer = self.post(
                    client,
                    crate::statechart::Cause::SubmitRetry,
                    authority,
                    &intent,
                )?;
            }
        }
        if let Some(id) = self.lookup_key(authority, &intent.principal, &intent.key) {
            self.original.entry(key.to_owned()).or_insert(id);
        }
        if let Some(Ok(submitted)) = answer
            && !drop
            && let Some(record) = self.client(client).intents.get_mut(key)
        {
            record.operation = Some(operation_of(&submitted));
            record.outcome = Some(match submitted {
                Submitted::Existing { .. } => IntentOutcome::Existing,
                _ => IntentOutcome::New,
            });
        }
        self.run()
    }

    /// Sends a root Intent to daemon `index`: the answer, a refusal, or none when a kill
    /// stopped the daemon.
    pub fn send(
        &mut self,
        index: usize,
        intent: &Intent,
    ) -> Result<Option<Result<Submitted, Refusal>>, WorldError> {
        let sending = intent.clone();
        let sent = self.timed(|w| {
            w.call(index, |k, now| match k.submit(sending, now) {
                Ok(submitted) => Ok(Ok(submitted)),
                Err(KernelError::Refused(refusal)) => Ok(Err(refusal)),
                Err(other) => Err(other),
            })
        })?;
        self.record_post(index, intent, &sent);
        Ok(sent)
    }

    /// The Operation a root key names at daemon `index`.
    pub fn lookup_key(
        &self,
        index: usize,
        principal: &Principal,
        key: &IntentKey,
    ) -> Option<OperationId> {
        self.nodes[index]
            .kernel
            .as_ref()?
            .by_key(&Scope::root(principal.clone()), key)
    }

    /// The client resends a persisted root Intent by key to its authority. It answers the
    /// outcome, none when the authority could not be reached, and whether any daemon
    /// accepted a new Operation for the key.
    pub fn submit_same(
        &mut self,
        client: &str,
        key: &str,
    ) -> Result<(Option<IntentOutcome>, bool), WorldError> {
        let c = self.client(client);
        if !c.alive {
            return Err(action(format!("client {client} is not running")));
        }
        let Some(record) = c.intents.get(key).cloned() else {
            return Err(action(format!("client {client} persisted no Intent {key}")));
        };
        c.contacts.push((key.to_owned(), record.authority));
        if !self.reachable(client, record.authority) {
            return Ok((None, false));
        }
        let before = self.by_key(key).len();
        let Some(answer) = self.post(
            client,
            crate::statechart::Cause::Retry,
            record.authority,
            &record.intent,
        )?
        else {
            self.run()?;
            return Ok((None, false));
        };
        let outcome = match answer {
            Ok(Submitted::Existing { operation }) => {
                self.set_heard(client, key, operation, IntentOutcome::Existing);
                IntentOutcome::Existing
            }
            Ok(submitted) => {
                self.set_heard(client, key, operation_of(&submitted), IntentOutcome::New);
                IntentOutcome::New
            }
            Err(refusal) if refusal.reason == reason::SW_INTENT_EXPIRED => {
                if let Some(record) = self.client(client).intents.get_mut(key) {
                    record.outcome = Some(IntentOutcome::ReconciliationRequired);
                }
                IntentOutcome::ReconciliationRequired
            }
            Err(refusal) => return Err(action(format!("retry {key}: {refusal}"))),
        };
        self.run()?;
        Ok((Some(outcome), self.by_key(key).len() > before))
    }

    fn set_heard(
        &mut self,
        client: &str,
        key: &str,
        operation: OperationId,
        outcome: IntentOutcome,
    ) {
        if let Some(record) = self.client(client).intents.get_mut(key) {
            record.operation = Some(operation);
            record.outcome = Some(outcome);
        }
    }

    /// A child Intent under the Operation a root key names, from that Operation's principal
    /// to its authority.
    pub fn submit_child(
        &mut self,
        parent_key: &str,
        key: &str,
        capability: &str,
        arguments: &Map<String, Value>,
    ) -> Result<Option<Refusal>, WorldError> {
        let (index, parent) = self.one(parent_key)?;
        let arguments = resolve(&Value::Object(arguments.clone()), &self.ids());
        let intent = Intent {
            principal: parent.principal.clone(),
            delegation: parent.delegation.clone(),
            parent: Some(parent.id),
            key: IntentKey::new(key).map_err(|e| action(format!("key {key}: {e}")))?,
            capability: sw_kernel::CapabilityName::new(capability)
                .map_err(|e| action(format!("capability {capability}: {e}")))?,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let refused = match self.send(index, &intent)? {
            Some(Err(refusal)) => Some(refusal),
            Some(Ok(_)) | None => None,
        };
        self.run()?;
        Ok(refused)
    }

    /// Delivers an Intent to an existing Operation at daemon `index` from `by`: the
    /// answer, a refusal, or none when a kill stopped the daemon.
    pub fn deliver(
        &mut self,
        index: usize,
        to: OperationId,
        intent: sw_kernel::OperationIntent,
        by: &Principal,
    ) -> Result<Option<Result<Submitted, Refusal>>, WorldError> {
        self.call(index, |k, now| match k.deliver(to, intent, by, now) {
            Ok(submitted) => Ok(Ok(submitted)),
            Err(KernelError::Refused(refusal)) => Ok(Err(refusal)),
            Err(other) => Err(other),
        })
    }

    /// Every entry of daemon `index`'s log.
    pub fn entries(&self, index: usize) -> Vec<Entry> {
        let Some(kernel) = self.nodes[index].kernel.as_ref() else {
            return Vec::new();
        };
        kernel
            .reader()
            .and_then(|r| r.after(Seq::ZERO, usize::MAX))
            .map(|logged| logged.into_iter().filter_map(|l| l.entry.ok()).collect())
            .unwrap_or_default()
    }

    /// The last position of daemon `index`'s log.
    pub fn last_seq(&self, index: usize) -> Option<Seq> {
        self.entries(index).last().map(|e| e.seq)
    }

    /// The Operations accepted under `key` in any daemon's log, with their daemon.
    pub fn by_key(&self, key: &str) -> Vec<(usize, OperationId)> {
        let mut out = Vec::new();
        for index in 0..self.nodes.len() {
            for entry in self.entries(index) {
                if let Body::Accepted(accepted) = &entry.body
                    && accepted.key.as_str() == key
                {
                    out.push((index, entry.operation));
                }
            }
        }
        out
    }

    /// The single Operation accepted under `key`, with its record.
    pub fn one(&self, key: &str) -> Result<(usize, Operation), WorldError> {
        let found = self.by_key(key);
        let [(index, id)] = found.as_slice() else {
            return Err(action(format!(
                "{} Operations have key {key}, want one",
                found.len()
            )));
        };
        let record = self.nodes[*index]
            .kernel
            .as_ref()
            .and_then(|k| k.operation(*id))
            .cloned()
            .ok_or_else(|| action(format!("{key}'s daemon cannot show {id}")))?;
        Ok((*index, record))
    }

    /// The owner: the root Operation the last client submission named, at its authority.
    pub fn owner(&self) -> Result<(usize, Operation), WorldError> {
        let root = self
            .root
            .as_ref()
            .ok_or_else(|| action("no client has submitted a root Intent"))?;
        let id = self
            .lookup_key(root.node, &root.principal, &root.key)
            .ok_or_else(|| action(format!("the owner {} is not at its authority", root.key)))?;
        let record = self.nodes[root.node]
            .kernel
            .as_ref()
            .and_then(|k| k.operation(id))
            .cloned()
            .ok_or_else(|| action("the owner's record cannot be read"))?;
        Ok((root.node, record))
    }

    /// Notes which daemons hold a Lease of each kind.
    pub fn record_holders(&mut self) {
        let mut held: BTreeMap<ResourceKind, Vec<String>> = BTreeMap::new();
        for node in &self.nodes {
            let Some(kernel) = node.kernel.as_ref() else {
                continue;
            };
            for lease in kernel.leases().all() {
                let daemons = held.entry(lease.resource.kind).or_default();
                if !daemons.contains(&node.alias) {
                    daemons.push(node.alias.clone());
                }
            }
        }
        self.holders.push(held);
    }

    /// The daemons whose Lease tables hold a Lease of `kind`.
    pub fn lease_holders(&self, kind: ResourceKind) -> Vec<String> {
        self.nodes
            .iter()
            .filter(|n| {
                n.kernel
                    .as_ref()
                    .is_some_and(|k| k.leases().all().any(|l| l.resource.kind == kind))
            })
            .map(|n| n.alias.clone())
            .collect()
    }

    /// Notes each daemon's log position, for `children_started_since_suspend`.
    pub fn note_suspend(&mut self) {
        let last = self.armed().last.clone();
        for node in &self.nodes {
            let seq = last.get(&node.alias).copied().unwrap_or(Seq::ZERO);
            self.suspended.insert(node.alias.clone(), seq);
        }
    }

    /// Arms a kill at the boundary after the entry of kind `after` of the Operation keyed
    /// `key` on daemon `alias`.
    pub fn arm_kill(&mut self, alias: &str, key: Option<&str>, after: EntryKind) {
        self.armed().kills.push(ArmedKill {
            daemon: alias.to_owned(),
            key: key.map(str::to_owned),
            after,
            fires: Fires::KillDaemon,
        });
    }

    /// Arms a fault at the boundary after the entry of kind `after` of the Operation keyed
    /// `key` on daemon `alias`, which takes effect at that Operation's next boundary, or at
    /// its own when that entry admitted a steer or a queue.
    pub(crate) fn arm_next_kill(&mut self, alias: &str, key: &str, after: EntryKind, fires: Fires) {
        self.armed().next_kills.push(ArmedKill {
            daemon: alias.to_owned(),
            key: Some(key.to_owned()),
            after,
            fires,
        });
    }

    /// Arms a delay of daemon `alias`'s provider from the next boundary of the Operation
    /// keyed `key`.
    /// The sweep's boundary between a provider's answer to a reconcilable write's run and
    /// the receipt that records it: counted like a journal boundary, and when it is the one
    /// the sweep kills at, the daemon is stopped before the answer reaches its kernel.
    fn killed_at_answer(
        &mut self,
        index: usize,
        request: &EffectRequest,
    ) -> Result<bool, WorldError> {
        if request.class != sw_kernel::EffectClass::ReconcilableWrite
            || request.kind != sw_kernel::RequestKind::Run
        {
            return Ok(false);
        }
        let node = &self.nodes[index];
        let alias = node.alias.clone();
        let key = node
            .kernel
            .as_ref()
            .and_then(|k| k.operation(request.attempt.operation))
            .map(|r| r.key.as_str().to_owned())
            .unwrap_or_default();
        let signature = Signature {
            daemon: alias.clone(),
            capability: request.capability.to_string(),
            key,
            after: After::Answer,
        };
        let fire = {
            let mut armed = self.armed();
            let Some(sweep) = armed.sweep.as_mut() else {
                return Ok(false);
            };
            let at = sweep.seen;
            sweep.seen += 1;
            if sweep.at.is_none() {
                // An answer is a kill point of its own: no transaction holds it.
                let point = format!("{alias} answer {} {at}", request.attempt.operation);
                sweep
                    .passed
                    .push((signature.clone(), (point, sw_kernel::Seq::ZERO)));
            }
            let fire = sweep.at == Some(at);
            if fire {
                sweep.fired = Some(signature);
            }
            fire
        };
        if fire {
            self.stop(index, Down::Swept)?;
        }
        Ok(fire)
    }

    /// Loses the answer of the next run of `key` on every daemon: the provider performs the
    /// effect and the kernel hears that its outcome is unknown.
    pub fn arm_lost_answer(&mut self, key: &str) {
        for node in &mut self.nodes {
            node.lose_answers.push(key.to_owned());
        }
    }

    /// Replaces a run's answer with an unknown outcome when its key's answer is armed to be
    /// lost, using the arm up.
    fn lose_answer(&mut self, index: usize, answer: &mut sw_kernel::EffectDone) {
        if !matches!(answer.outcome, sw_kernel::EffectOutcome::Ran(Ok(_))) {
            return;
        }
        let node = &mut self.nodes[index];
        let Some(key) = node
            .kernel
            .as_ref()
            .and_then(|k| k.operation(answer.attempt.operation))
            .map(|r| r.key.as_str().to_owned())
        else {
            return;
        };
        let Some(armed) = node.lose_answers.iter().position(|k| *k == key) else {
            return;
        };
        node.lose_answers.remove(armed);
        answer.outcome = sw_kernel::EffectOutcome::Ran(Err(sw_kernel::EffectError {
            code: sw_kernel::Code::OutcomeUnknown,
            reason: reason::SW_OUTCOME_UNKNOWN,
            message: "the answer was lost on the way back".into(),
            chain: Vec::new(),
            retryable: false,
        }));
    }

    pub fn arm_delay(&mut self, alias: &str, key: &str, span: SignedDuration) {
        self.armed().delays.push(ArmedDelay {
            daemon: alias.to_owned(),
            key: key.to_owned(),
            span,
        });
    }

    /// Every invariant on every daemon, with what the world saw since the last check, and
    /// every statechart rule over the daemons' journals, the clients' ledger and the View
    /// pages.
    pub fn invariants(&mut self) -> Vec<crate::invariants::Problem> {
        let mut problems = crate::invariants::check(&mut self.nodes, self.now);
        problems.extend(
            self.statechart()
                .0
                .into_iter()
                .map(crate::invariants::Problem::from),
        );
        problems
    }

    /// Every statechart rule over what the world holds now, with how much each rule was
    /// checked against. A daemon that is down is read from its store.
    pub fn statechart(
        &mut self,
    ) -> (
        Vec<crate::statechart::Violation>,
        BTreeMap<crate::statechart::Rule, usize>,
    ) {
        let logs = self.logs();
        let mut pages = Vec::new();
        for node in &self.nodes {
            let Some(kernel) = &node.kernel else { continue };
            for (view, replaces) in node
                .views
                .iter()
                .map(|(v, r)| (v.as_str(), *r))
                .chain(std::iter::once((sw_kernel::notify::VIEW, true)))
            {
                let request = sw_kernel::ViewRequest {
                    view: view.to_owned(),
                    ..sw_kernel::ViewRequest::default()
                };
                let Ok(current) = kernel.view(request, self.now) else {
                    continue;
                };
                let previous = self
                    .pages
                    .insert((node.alias.clone(), view.to_owned()), current.clone());
                pages.push(crate::statechart::Page {
                    daemon: node.alias.clone(),
                    previous,
                    current,
                    replaces,
                });
            }
        }
        let clients = self.ledger();
        crate::statechart::checked(&crate::statechart::Input {
            logs: &logs,
            clients: Some(&clients),
            pages: &pages,
        })
    }

    /// Every daemon's log as the statechart rules read it. A daemon that is down is read
    /// from its store.
    pub fn logs(&self) -> Vec<crate::statechart::Log> {
        let mut logs = Vec::new();
        for node in &self.nodes {
            let logged = match &node.kernel {
                Some(kernel) => kernel.reader().and_then(|r| r.after(Seq::ZERO, usize::MAX)),
                None if node.path.exists() => sw_kernel::inspect::log(&node.path),
                None => continue,
            };
            if let Ok(logged) = logged {
                logs.push(crate::statechart::Log::new(node.alias.clone(), logged));
            }
        }
        logs
    }

    /// The model clients' ledger: their posts, their records and their drafts.
    pub fn ledger(&self) -> crate::statechart::Clients {
        let alias = |index: usize| {
            self.nodes
                .get(index)
                .map(|n| n.alias.clone())
                .unwrap_or_default()
        };
        let mut records = Vec::new();
        for (name, client) in &self.clients {
            for (key, p) in &client.intents {
                records.push(crate::statechart::Record {
                    client: name.clone(),
                    principal: p.intent.principal.clone(),
                    key: p.intent.key.clone(),
                    authority: alias(p.authority),
                    operation: p.operation,
                    reconcile: p.outcome == Some(IntentOutcome::ReconciliationRequired),
                    expires: p.intent.expires,
                });
                let _ = key;
            }
        }
        let persisted = |intent: &Intent| {
            self.clients.values().any(|c| {
                c.intents
                    .get(intent.key.as_str())
                    .is_some_and(|p| p.intent.principal == intent.principal)
            })
        };
        let drafts = self
            .clients
            .values()
            .flat_map(|c| c.drafts.iter())
            .filter(|d| !persisted(d))
            .map(|d| (d.principal.clone(), d.key.clone()))
            .collect();
        crate::statechart::Clients {
            posts: self.posts.clone(),
            records,
            drafts,
        }
    }

    /// Records a root Intent of a model client's key that reached daemon `index`.
    fn record_post(
        &mut self,
        index: usize,
        intent: &Intent,
        answer: &Option<Result<Submitted, Refusal>>,
    ) {
        use crate::statechart::{Answer, Cause};
        if intent.parent.is_some() {
            return;
        }
        let posting = self.posting.clone();
        let owner = self.clients.iter().find_map(|(name, c)| {
            let persisted = c
                .intents
                .get(intent.key.as_str())
                .filter(|p| p.intent.principal == intent.principal);
            let draft = c
                .drafts
                .iter()
                .any(|d| d.key == intent.key && d.principal == intent.principal);
            (persisted.is_some() || draft).then(|| (name.clone(), persisted.map(|p| p.authority)))
        });
        let (client, authority, cause) = match (posting, owner) {
            (Some((client, cause)), owner) => {
                let authority = self
                    .clients
                    .get(&client)
                    .and_then(|c| c.intents.get(intent.key.as_str()))
                    .filter(|p| p.intent.principal == intent.principal)
                    .map(|p| p.authority)
                    .or(owner.and_then(|(_, a)| a));
                (client, authority, cause)
            }
            (None, Some((client, authority))) => (client, authority, Cause::Unasked),
            (None, None) => return,
        };
        let draft = authority.is_none()
            && self
                .clients
                .get(&client)
                .is_some_and(|c| c.drafts.iter().any(|d| d.key == intent.key));
        let epoch = self.nodes[index]
            .kernel
            .as_ref()
            .and_then(|k| k.reader().ok())
            .and_then(|r| r.last().ok().flatten())
            .map(|c| c.epoch);
        let answer = match answer {
            Some(Ok(Submitted::Existing { operation })) => Answer::Existing(*operation),
            Some(Ok(submitted)) => Answer::New(operation_of(submitted)),
            Some(Err(refusal)) => Answer::Refused(refusal.reason.as_str().to_owned()),
            None => Answer::Lost,
        };
        let post = crate::statechart::Post {
            client,
            principal: intent.principal.clone(),
            key: intent.key.clone(),
            daemon: self.nodes[index].alias.clone(),
            authority: authority.map(|a| self.nodes[a].alias.clone()),
            draft,
            cause,
            at: self.now,
            expires: intent.expires,
            epoch,
            answer,
        };
        self.posts.push(post);
    }

    /// Sends a model client's root Intent to daemon `index` for `cause`, recording it.
    pub fn post(
        &mut self,
        client: &str,
        cause: crate::statechart::Cause,
        index: usize,
        intent: &Intent,
    ) -> Result<Option<Result<Submitted, Refusal>>, WorldError> {
        self.posting = Some((client.to_owned(), cause));
        let answer = self.send(index, intent);
        self.posting = None;
        answer
    }

    /// Whether the sweep's kill has fired in this run.
    pub fn sweep_fired(&self) -> bool {
        self.armed()
            .sweep
            .as_ref()
            .is_some_and(|s| s.fired.is_some())
    }
}

/// The Operation a submission answered with.
pub fn operation_of(submitted: &Submitted) -> OperationId {
    match submitted {
        Submitted::Accepted { operation, .. }
        | Submitted::Existing { operation }
        | Submitted::Asked { operation, .. }
        | Submitted::Delivered { operation } => *operation,
    }
}

/// The policy a scenario's daemons read: the shipped default, the setup's file as the
/// user layer, and the saved approvals the setup lists; nothing else is granted.
fn policy(scenario: &Scenario) -> Result<Policy, WorldError> {
    let mut layers =
        vec![Layer::shipped("scenario").map_err(|e| WorldError::Policy(e.to_string()))?];
    if let Some(file) = &scenario.setup.policy {
        // The file names a path relative to the core-platform folder: fixtures/... .
        let base = scenario.base.parent().unwrap_or(&scenario.base);
        let path = base.join(file);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| WorldError::Policy(format!("{}: {e}", path.display())))?;
        layers.push(
            Layer::parse(file.clone(), &text).map_err(|e| WorldError::Policy(e.to_string()))?,
        );
    }
    let mut patterns = Vec::new();
    for saved in &scenario.setup.saved_approvals {
        if !scenario.setup.principals.contains(&saved.principal) {
            return Err(WorldError::Policy(format!(
                "saved approval for {}, who is not a principal of this scenario",
                saved.principal
            )));
        }
        patterns.push(SavedPattern {
            scope: saved.scope,
            principal: saved.principal.clone(),
            action: saved.action.clone(),
            resources: saved.resources.clone(),
            context: Default::default(),
        });
    }
    let saved = Saved::new("scenario saved_approvals", patterns)
        .map_err(|e| WorldError::Policy(e.to_string()))?;
    // The setup's ceilings, each a rule file of layer ceiling written inline.
    let mut ceilings = BTreeMap::new();
    if let Some(written) = &scenario.setup.ceilings {
        let named: BTreeMap<String, Value> = crate::install::typed(written)
            .ok_or_else(|| WorldError::Policy("ceilings name rule files by name".into()))?;
        for (name, layer) in named {
            let source = format!("ceilings/{name}.yaml");
            let parsed = Layer::parse(source, &layer.to_string())
                .map_err(|e| WorldError::Policy(format!("ceiling {name}: {e}")))?;
            ceilings.insert(name, parsed);
        }
    }
    let evaluator = sw_digest::digest::<sw_digest::Fold>(r#"{"evaluator":"forge-scenario"}"#)
        .map_err(|e| WorldError::Policy(e.to_string()))?;
    Ok(Policy {
        layers,
        ceilings,
        saved,
        evaluator,
    })
}

impl World {
    /// Hands daemon `index`'s log reader, identity, build and clock to the export whose run
    /// starts next (crate::exports).
    fn hand_export_source(&mut self, index: usize) {
        let now = self.now;
        let node = &mut self.nodes[index];
        let (Some(kernel), Some(daemon)) = (node.kernel.as_ref(), node.id) else {
            return;
        };
        if let Ok(reader) = kernel.reader() {
            node.outside.exports.hand(crate::exports::Source {
                reader,
                daemon,
                build: node.build.clone(),
                now,
            });
        }
    }
}
