//! The deterministic fake provider kind (rust-r2.md, "The provider crates"; moved from
//! `sw_scenario::fake`): resources with a state and a Generation, an allocator whose
//! answers are found by attempt, remote work that takes time on the clock, fault points, and
//! a truth ledger of every real effect.
//!
//! The ledger belongs to the provider's world, not the daemon's. It lives in this value,
//! outside every kernel and store, so a daemon kill does not touch it and a restarted daemon
//! cannot read it. The invariants about effects compare it with the receipts the journal
//! holds; the kernel's receipts alone never satisfy them.
//!
//! The kind serves all eight verbs: inventory, allocate, start, stop, run, capture, restore
//! and delete ([`captures`]). It serves nothing org-specific: the harness simulates the managed guest's
//! lifecycle program and a workspace's checkout over the fake's [`World`] (K1 phase 5).
//! Every call is work keyed by its Operation:
//! the provider performs it at its ready time on the clock it was built with, and an answer
//! polled at or after that time returns it. So a reconcilable write's reconcile read finds
//! an effect whose daemon died before the answer, an idempotent write asked again finds the
//! work it already has, and a repeatable read asked again is ready when the first ask would
//! have been.
//!
//! With `faults`, the instance takes the conformance suite's fault points and S8's
//! `hang_listing` and `expire_credentials`, the scenario world's read delays and worker
//! kills, and [`broken`] gives the four broken variants the suite must fail.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

#[cfg(feature = "faults")]
pub mod broken;
mod calls;
pub mod captures;
mod economics;
mod effects;
mod guest;
mod ready;
mod state;
mod state_ops;
mod world;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;
use serde::Deserialize;
use sw_compute::{
    Allocation, Clock, Constraints, Factory, Instance, InstanceConfig, InstanceId, Isolation,
    MachineState, Persistence, ProcessRunner, ProviderError, ProviderKind, ProviderRefusal,
    Resource, Verb, reason,
};
use sw_kernel_types::{Chain, ProviderClass, SchemaDoc};

pub use economics::EconomicsFault;
pub use ready::READY_STEP;
pub use state::{
    Attempts, Deletes, EffectFilter, Lookups, Profile, REMOTE_ALLOCATION, REMOTE_BUILD,
    REMOTE_WRITE, Seed, TrueEffect, TruthLedger, WorkerFault,
};
pub use world::{Tree, World};

/// The machine state a fake's configuration names: `running` and `stopped`, `paused` or
/// `suspended` for a machine suspended by the provider, and any other word moving.
pub fn state(word: &str) -> MachineState {
    match word {
        "running" => MachineState::Running,
        "stopped" => MachineState::Stopped,
        "paused" | "suspended" => MachineState::Paused {
            native: word.to_owned(),
        },
        other => MachineState::Moving {
            native: other.to_owned(),
        },
    }
}

/// The lifecycle actions the fake takes on a machine in `state`: a start and a stop of a
/// stopped or running machine, and neither of one the provider holds in any other state.
pub(crate) fn actions(
    state: &MachineState,
) -> std::collections::BTreeSet<sw_compute::LifecycleAction> {
    match state {
        MachineState::Stopped | MachineState::Running => sw_compute::LifecycleAction::both(),
        MachineState::Paused { .. } | MachineState::Moving { .. } | MachineState::Broken { .. } => {
            std::collections::BTreeSet::new()
        }
    }
}

use state::State;

/// The fake provider of one instance. Clones share it: the handlers a registry holds, the
/// instance's traits and the world's handle are the same provider.
#[derive(Debug, Clone)]
pub struct Fake(Arc<Mutex<State>>);

impl Fake {
    /// A provider named `name` reading `clock`, holding `seeds`.
    pub fn new(name: &str, profile: Profile, clock: Arc<dyn Clock>, seeds: &[Seed]) -> Fake {
        Fake(Arc::new(Mutex::new(State::new(
            name, profile, clock, seeds,
        ))))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic inside a fake call poisons nothing the provider relies on.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn name(&self) -> String {
        self.lock().name.clone()
    }

    /// Reads the clock and performs every piece of work now due.
    pub fn tick(&self) {
        self.lock().tick();
    }

    /// The earliest instant after now at which work becomes due or a delay ends while work
    /// waits.
    pub fn next_ready(&self) -> Option<Timestamp> {
        self.lock().next_ready()
    }

    /// Keys writes by attempt, or forgets attempts as a provider without them would.
    pub fn key_attempts(&self, attempts: Attempts) {
        self.lock().attempts = attempts;
    }

    /// Answers lookups from the record of attempts or from the listing alone.
    pub fn look_up(&self, lookups: Lookups) {
        self.lock().lookups = lookups;
    }

    /// Deletes a stopped or broken machine only, or any machine it holds.
    pub fn delete_from(&self, deletes: Deletes) {
        self.lock().deletes = deletes;
    }

    /// The class the instance declares, which a handler over it answers for every attempt.
    pub fn class(&self) -> ProviderClass {
        self.lock().class.clone()
    }

    /// Declares the provider's class: the kind may be either (ownership design, decision
    /// 3), so the sweep checks both promises.
    pub fn declare(&self, class: ProviderClass) {
        self.lock().class = class;
    }

    /// The fake kind's authoritative class: the fake is its own one-link chain, and it
    /// answers every attempt from its own record of them.
    pub fn authoritative() -> ProviderClass {
        // The kind's name is never empty, so the chain always holds; a chain that did not
        // would make no promise.
        Chain::new([KIND]).map_or(ProviderClass::EvidenceOnly, |chain| {
            ProviderClass::Authoritative { chain }
        })
    }

    /// The truth ledger, as it stands.
    pub fn ledger(&self) -> TruthLedger {
        self.lock().ledger.clone()
    }

    /// Calls `call` after each effect the ledger records, in place of any earlier call, so
    /// a harness waiting for a count is woken by the effect. It runs under the fake's lock:
    /// it must not call the fake.
    pub fn on_effect(&self, call: impl Fn() + Send + Sync + 'static) {
        self.lock().on_effect(Arc::new(call));
    }

    /// How many repeatable reads the provider served.
    pub fn reads(&self) -> u64 {
        self.lock().reads
    }

    /// Serves one read of `resource` that no Operation's work keys, as a run's own script
    /// reads a log (S13): it counts as a read and changes nothing, so the ledger records no
    /// effect. Answers the reads served so far.
    pub fn read(&self, resource: &str) -> u64 {
        let mut state = self.lock();
        let _ = resource;
        state.reads += 1;
        state.reads
    }

    /// The resource named `name`, as the provider holds it.
    pub fn resource(&self, name: &str) -> Option<Resource> {
        self.lock().resources.get(name).cloned()
    }

    /// Every resource the provider holds, by name: what a harness keeps across a process it
    /// restarts, as the provider's own world outlives a daemon.
    pub fn resources(&self) -> Vec<Resource> {
        self.lock().resources.values().cloned().collect()
    }

    /// Replaces the resources the provider holds with `resources`, as they stood when a
    /// harness kept them.
    pub fn restore(&self, resources: Vec<Resource>) {
        let mut state = self.lock();
        for resource in &resources {
            state.last_generation = state.last_generation.max(resource.generation.0);
        }
        state.resources = resources.into_iter().map(|r| (r.name.clone(), r)).collect();
        state.last_id = state.last_id.max(state.resources.len() as u64);
    }

    /// Measures machine `name` idle since `since`, or in use with none, as a kind that
    /// measures idleness reports it in its inventory. Answers whether the machine exists.
    pub fn idle(&self, name: &str, since: Option<Timestamp>) -> bool {
        match self.lock().resources.get_mut(name) {
            Some(resource) => {
                resource.idle_since = since;
                true
            }
            None => false,
        }
    }

    /// Attaches a host [`ProcessRunner`] so commands executed under a configured `guest_root`
    /// run against a real temporary directory on disk.
    pub fn set_process_runner(&self, runner: Arc<dyn ProcessRunner>) {
        self.lock().process = Some(runner);
    }

    /// Sets the default host directory backing the fake guest's `$HOME` (or per-machine
    /// `<root>/<machine>` subdirectories when present).
    pub fn set_guest_root(&self, root: impl Into<PathBuf>) {
        self.lock().guest_root = Some(root.into());
    }

    /// Sets an explicit host directory backing one machine's guest `$HOME`.
    pub fn set_machine_guest_root(&self, machine: impl Into<String>, root: impl Into<PathBuf>) {
        self.lock()
            .machine_guest_roots
            .insert(machine.into(), root.into());
    }

    /// The instance over this provider: every verb, the readiness checklist, and the fault
    /// points in a build with `faults`.
    pub fn instance(&self, id: InstanceId, factory: &Factory) -> Instance {
        let mut instance = Instance::new(id, factory);
        let shared = Arc::new(self.clone());
        instance.inventory = Some(shared.clone());
        instance.allocator = Some(shared.clone());
        instance.lifecycle = Some(shared.clone());
        instance.executor = Some(shared.clone());
        instance.ready = Some(shared.clone());
        instance.captures = Some(shared.clone());
        instance.economics = Some(shared.clone());
        instance.preview = Some(shared.clone());
        #[cfg(feature = "faults")]
        {
            instance.faults = Some(shared);
        }
        instance
    }
}

#[cfg(feature = "faults")]
impl Fake {
    /// Makes the provider unreachable for `span` from now, as a runtime daemon restarting
    /// is (S16): a write asked meanwhile reaches it and its answer is lost, and every lookup
    /// fails until the span ends.
    pub fn unreachable_for(&self, span: jiff::SignedDuration) {
        let mut state = self.lock();
        state.sync();
        state.unreachable_until = state.now.checked_add(span).ok();
    }

    /// Makes the next write asked commit `span` later than it would, as a request a provider
    /// accepts and finishes only later does (S16's delayed commit).
    pub fn delay_next_commit(&self, span: jiff::SignedDuration) {
        self.lock().next_commit_delay = Some(span);
    }

    /// Makes every call wait until `span` from now: a read, an effect and a reconcile read
    /// alike.
    pub fn delay(&self, span: jiff::SignedDuration) {
        let mut state = self.lock();
        state.sync();
        let until = state.now.checked_add(span).unwrap_or(state.now);
        state.delayed_until = Some(state.delayed_until.map_or(until, |u| u.max(until)));
    }

    /// Arms a worker fault.
    pub fn kill_workers(&self, fault: WorkerFault) {
        self.lock().workers.push(fault);
    }

    /// Whether the worker of this effect is killed before its next entry. A one-time fault
    /// is used up.
    pub fn kills_worker(
        &self,
        capability: &sw_kernel_types::CapabilityName,
        key: &sw_kernel_types::IntentKey,
    ) -> bool {
        let mut state = self.lock();
        let matched = state.workers.iter().position(|f| {
            f.capability
                .as_deref()
                .is_none_or(|c| c == capability.as_str())
                && f.key.as_deref().is_none_or(|k| k == key.as_str())
        });
        match matched {
            Some(i) => {
                if !state.workers[i].every {
                    state.workers.remove(i);
                }
                true
            }
            None => false,
        }
    }
}

#[cfg(feature = "faults")]
impl sw_compute::Faults for Fake {
    fn inject(&self, fault: sw_compute::Fault) {
        let mut state = self.lock();
        match fault.kind {
            sw_compute::FaultKind::HangListing => state.hang_listing = true,
            sw_compute::FaultKind::ExpireCredentials { error } => state.expired = Some(error),
            _ => state.faults.push(fault),
        }
    }

    fn clear(&self) {
        let mut state = self.lock();
        state.faults.clear();
        state.hang_listing = false;
        state.expired = None;
        state.sim.economics_fault = None;
    }

    fn measure_idle(&self, resource: &str, since: Option<Timestamp>) -> bool {
        self.idle(resource, since)
    }

    fn effects(&self, action: &sw_compute::Action) -> Option<usize> {
        let ledger = &self.lock().ledger;
        let action = action.as_str();
        // A create the provider names itself is an allocation in the ledger.
        Some(
            ledger
                .effects()
                .iter()
                .filter(|e| e.action == action || (action == "create" && e.action == "allocate"))
                .count(),
        )
    }
}

/// The kind's name.
pub const KIND: &str = "fake";

/// An instance's configuration: its profile and the resources it holds at the start.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    resources: Vec<SeedConfig>,
    /// What a machine's guest checks out: each repository's path, the branch requested, the
    /// branch selected, its commit and source (crate::world).
    #[serde(default)]
    repositories: Option<Vec<serde_json::Value>>,
    /// A start the host refuses, with the reason and message it fails with.
    #[serde(default)]
    start_failure: Option<StartFailure>,
    /// What commands in a running machine's guest print (crate::guest).
    #[serde(default)]
    guest: Vec<crate::guest::Answer>,
    /// Optional host directory backing real filesystem execution for guest commands (crate::guest).
    #[serde(default)]
    guest_root: Option<String>,
    /// Each machine's repositories as files (crate::world).
    #[serde(default)]
    checkouts: Vec<crate::world::TreeConfig>,
    /// The class the instance declares: `evidence_only` unless it says `authoritative`,
    /// which the kind allows.
    #[serde(default)]
    class: Option<String>,
    /// A transition the provider cannot say what became of, once: its action, and how many
    /// lookups of its attempt answer unknown before the record answers again.
    #[serde(default)]
    cannot_say: Option<CannotSayConfig>,
    #[serde(default)]
    billing_model: Option<String>,
    #[serde(default)]
    server_ttl_exempt: Option<bool>,
    #[serde(default)]
    account_scope: Option<String>,
    #[serde(default)]
    post_delete_stale_reads: Option<u32>,
    /// Optional standing fault applied to `Economics::observe` (crate::economics).
    #[serde(default)]
    economics_fault: Option<EconomicsFault>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CannotSayConfig {
    action: String,
    #[serde(default = "one")]
    lookups: u32,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StartFailure {
    reason: String,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedConfig {
    name: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    generation: Option<u64>,
    #[serde(default)]
    guest_root: Option<String>,
    #[serde(default)]
    metadata: std::collections::BTreeMap<String, String>,
}

const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{"profile":{"type":"string"},"resources":{"type":"array"},"repositories":{"type":"array"},"start_failure":{"type":"object"},"guest":{"type":"array"},"guest_root":{"type":"string"},"checkouts":{"type":"array"},"class":{"enum":["authoritative","evidence_only"]},"cannot_say":{"type":"object"},"billing_model":{"enum":["local_free","included_pool","payg"]},"server_ttl_exempt":{"type":"boolean"},"account_scope":{"type":"string"},"post_delete_stale_reads":{"type":"integer","minimum":0},"economics_fault":{"type":"object"}}}"#;

fn configuration_error(id: &InstanceId, problem: impl std::fmt::Display) -> ProviderError {
    ProviderError::from(ProviderRefusal::new(
        reason::SW_PROVIDER_CONFIGURATION,
        format!("the {id} instance's configuration: {problem}"),
    ))
}

/// Builds a fake instance from its configuration.
pub(crate) fn build(
    factory: &Factory,
    config: &InstanceConfig,
    deps: &sw_compute::Deps,
) -> Result<(Fake, Instance), ProviderError> {
    let parsed: Configuration = serde_json::from_value(config.configuration.clone())
        .map_err(|e| configuration_error(&config.id, e))?;
    let profile = match parsed.profile.as_deref() {
        None | Some("instant") => Profile::Instant,
        Some("remote") => Profile::Remote,
        Some(other) => {
            return Err(configuration_error(
                &config.id,
                format!("no profile {other}"),
            ));
        }
    };
    let mut machine_guest_roots = std::collections::BTreeMap::new();
    let mut seed_metadata = std::collections::BTreeMap::new();
    let seeds: Vec<Seed> = parsed
        .resources
        .into_iter()
        .map(|s| {
            if let Some(root) = s.guest_root {
                machine_guest_roots.insert(s.name.clone(), PathBuf::from(root));
            }
            if !s.metadata.is_empty() {
                seed_metadata.insert(s.name.clone(), s.metadata);
            }
            Seed {
                name: s.name,
                state: s.state.as_deref().map_or(MachineState::Stopped, state),
                generation: s.generation.unwrap_or(1),
            }
        })
        .collect();
    let fake = Fake::new(config.id.as_str(), profile, deps.clock.clone(), &seeds);
    {
        let mut state = fake.lock();
        for (name, metadata) in seed_metadata {
            if let Some(resource) = state.resources.get_mut(&name) {
                resource.metadata = metadata;
            }
        }
        state.process = deps.process.clone();
        state.repositories = parsed.repositories;
        state.start_failure = parsed.start_failure.map(|f| (f.reason, f.message));
        state.cannot_say = parsed.cannot_say.map(|c| crate::state::CannotSay {
            action: c.action,
            lookups: c.lookups,
        });
        state.guest = parsed.guest;
        state.guest_root = parsed.guest_root.map(PathBuf::from);
        state.machine_guest_roots = machine_guest_roots;
        for checkout in parsed.checkouts {
            state.trees.add(checkout);
        }
        if let Some(model) = parsed.billing_model.as_deref() {
            state.sim.billing_model = economics::parse_billing_model(model).ok_or_else(|| {
                configuration_error(&config.id, format!("unknown billing_model {model}"))
            })?;
        }
        if let Some(exempt) = parsed.server_ttl_exempt {
            state.sim.server_ttl_exempt = exempt;
        }
        if let Some(scope) = parsed.account_scope {
            state.sim.account_scope_override = Some(Some(scope));
        }
        if let Some(polls) = parsed.post_delete_stale_reads {
            state.sim.post_delete_stale_reads = polls;
        }
        if let Some(fault) = parsed.economics_fault {
            state.sim.economics_fault = Some(fault);
        }
    }
    let class = match parsed.class.as_deref() {
        Some("authoritative") => Fake::authoritative(),
        _ => ProviderClass::EvidenceOnly,
    };
    fake.declare(class.clone());
    let mut instance = fake.instance(config.id.clone(), factory);
    instance.class = class;
    Ok((fake, instance))
}

/// What a harness is told of each fake its factory builds.
pub type Built = Arc<dyn Fn(&InstanceId, &Fake) + Send + Sync>;

/// The fake kind's factory, telling `built` of each provider it builds, so a harness reaches
/// the provider behind an instance: to keep its world across a process it restarts.
pub fn factory_with(built: Built) -> Result<Factory, FactoryError> {
    let mut factory = factory()?;
    factory.build = Arc::new(move |factory, config, deps| {
        let (fake, instance) = build(factory, config, deps)?;
        built(&config.id, &fake);
        Ok(instance)
    });
    Ok(factory)
}

/// The fake kind's factory whose providers outlive their instances: an instance built again
/// under the same ID reaches the provider the first one built, as a kind's process restarted
/// over a real provider does. The plain [`factory`] builds a new provider every time, so a
/// second instance knows nothing of the first, as a kind that keeps its work in memory.
pub fn factory_keeping_providers() -> Result<Factory, FactoryError> {
    let providers: Arc<Mutex<std::collections::BTreeMap<InstanceId, Fake>>> = Arc::default();
    let mut factory = factory()?;
    factory.build = Arc::new(move |factory, config, deps| {
        let mut providers = providers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(fake) = providers.get(&config.id) {
            let mut instance = fake.instance(config.id.clone(), factory);
            instance.class = fake.class();
            return Ok(instance);
        }
        let (fake, instance) = build(factory, config, deps)?;
        providers.insert(config.id.clone(), fake);
        Ok(instance)
    });
    Ok(factory)
}

/// The fake under another kind's name, telling `built` of each provider it builds: a world
/// whose machines are named `<kind>/<name>` as a real kind's are, as an evaluation's task
/// files name them, while every effect stays the fake's.
pub fn factory_as(kind: &str, built: Built) -> Result<Factory, FactoryError> {
    let mut factory = factory_with(built)?;
    factory.kind = ProviderKind::new(kind)?;
    Ok(factory)
}

/// The fake kind's factory.
pub fn factory() -> Result<Factory, FactoryError> {
    Ok(Factory {
        kind: ProviderKind::new(KIND)?,
        schema: SchemaDoc::parse(SCHEMA)?,
        verbs: [
            Verb::Inventory,
            Verb::Allocate,
            Verb::Start,
            Verb::Stop,
            Verb::Run,
            Verb::Capture,
            Verb::Restore,
            Verb::Delete,
        ]
        .into(),
        constraints: Constraints {
            architectures: vec!["arm64".into(), "x86_64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: Some(16384),
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            // The fake binds whatever channel a create names, as the Docker kind does, so
            // the broker channel line and the access family's tests run over it.
            channel: true,
        },
        class: Fake::authoritative(),
        build: Arc::new(|factory, config, deps| build(factory, config, deps).map(|(_, i)| i)),
    })
}

/// Why the fake's factory could not be described.
#[derive(Debug, thiserror::Error)]
pub enum FactoryError {
    #[error(transparent)]
    Identity(#[from] sw_compute::InvalidIdentity),
    #[error(transparent)]
    Schema(#[from] sw_kernel_types::RegistryError),
}
