//! `forged-harness` (rust-r2.md, "forged" and "The harness and the gate package"): the same
//! composition plus the fake kind with its fault points, an option for a manual clock, and a
//! private control socket named by `--control`. Instances of every kind are configured
//! under `instances` in `forge.yaml`, the fake's like any other, and the machines family
//! registers over them as it does in `forged`. Each fake instance is given the harness's
//! simulation of managed guest lifecycle program ([`lifecycle`]) and of a workspace's checkout
//! ([`checkout`]) over the fake's world, since no kind fills either (K1 phase 5). The control
//! routes read and move the clock,
//! arm and clear the fake's faults, among them holding or failing a machine lifecycle's
//! stage, read its truth ledger with every stage's runs, or wait until it reaches a count,
//! and append lines to a fake
//! machine's log, which the raw output channel serves for every fake instance. For the
//! recurring Operations of commit 11 the control socket measures a fake machine idle for the
//! idle sweep. The universal pipelines observer reads override rows set through `/pipelines`.
//! The contract's socket serves only the contract.
//!
//! An evaluation's world (`forge-eval`, agents.md "Evaluation and release gates") is set
//! before the daemon reads anything: the fake instances' machines, the checkouts a
//! repositories stage reports and a start the host refuses are each instance's
//! configuration in `forge.yaml`, and `harness-world.json` beside it names the daemon kills
//! to arm. A kill stops the process at its journal
//! boundary, as a process loss does, after the harness keeps each fake's machines and the
//! kills already fired in `harness-kept.json` beside the store: the provider's world outlives
//! the daemon, so the process the evaluation starts again on the same store finds the
//! machines as the killed one left them. `/roots` lists the root Operations an agent run
//! started, which its export is made of.

mod checkout;
mod ledger;
mod lifecycle;
mod logs;

pub use logs::Logs;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{Action, Clock, Factory, Fault, FaultKind, Instance, ManualClock};
use sw_core::{Composer, Daemon};
use sw_family_machines::stages::Stage;
use sw_family_workspace::Checkout as _;

use crate::SwdError;
use crate::flags::Flags;
use crate::serve::Extras;

/// A kill the world arms: the process stops after the first entry of `after`'s kind that an
/// Operation of `capability` appends.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kill {
    pub capability: String,
    pub after: sw_kernel::EntryKind,
}

/// What `harness-world.json` beside `forge.yaml` sets before the daemon reads anything.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct World {
    #[serde(default)]
    kills: Vec<Kill>,
    #[serde(default)]
    fixture_owner: bool,
    /// A world with no work VPN: the daemon composes no VPN family, as Go's evaluation
    /// world composed none.
    #[serde(default)]
    without_vpn: bool,
    /// Another kind the fake answers as, so an instance of that kind is a fake whose
    /// machines are named `<kind>/<name>`: the evaluation's `apple`, as its task files and
    /// Go's world name the machines.
    #[serde(default)]
    fake_as: Option<String>,
    /// The compiled test bundles (crate::test_bundles), which the module lifecycle gates
    /// start; an evaluation's world has none, so its tool lists are as they were.
    #[serde(default)]
    test_bundles: bool,
    /// The live kill gate's one death: where the process dies (crate::death).
    #[serde(default)]
    die: Option<crate::death::Death>,
    /// Each journal boundary is appended to `harness-boundaries.jsonl` beside the store, for
    /// the gate's dry run.
    #[serde(default)]
    record_boundaries: bool,
    /// One socket answer the docker or firecracker kind loses, with the process alive
    /// (crate::death).
    #[serde(default)]
    lose: Option<crate::death::Lose>,
    /// The signal watcher waits until the control socket releases it (crate::signals).
    #[serde(default)]
    hold_signals: bool,
}

/// What a kill keeps for the process that follows: each fake's machines, and the kills that
/// fired, by their place in the world's list.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    #[serde(default)]
    machines: BTreeMap<String, Vec<sw_compute::Resource>>,
    #[serde(default)]
    fired: Vec<usize>,
}

/// The fakes the factory built, by instance ID.
type Providers = Arc<std::sync::Mutex<BTreeMap<String, sw_provider_fake::Fake>>>;

/// What the harness simulates over one fake: managed guest lifecycle program and a workspace's
/// checkout, which the control socket holds and releases.
#[derive(Debug, Clone)]
struct Simulated {
    lifecycle: lifecycle::Lifecycle,
    checkout: checkout::Checkout,
}

impl Simulated {
    fn new(fake: &sw_provider_fake::Fake) -> Self {
        Self {
            lifecycle: lifecycle::Lifecycle::new(fake.clone()),
            checkout: checkout::Checkout::new(fake.clone()),
        }
    }

    /// Lets every held stage and command go.
    fn release(&self) {
        self.lifecycle.release();
        self.checkout.release();
    }
}

fn locked<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The exit status of a process the world killed, as a shell reports SIGKILL.
pub const KILLED: i32 = 137;

/// The line `forged-harness` writes to standard error once its store is open and its contract
/// socket bound, before its control socket is bound: from then on a connection to the
/// contract socket waits in its backlog until the daemon answers it, which it does only once
/// the control socket is bound too. A wiring row (daemon/swd/tests/harness) waits on this
/// line, then on that answer, never on a clock.
pub const READY: &str = "swd-harness: ready";

/// The kernel's hook over the world's kills.
struct KillHook {
    kills: Vec<Kill>,
    kept: Kept,
    path: std::path::PathBuf,
    providers: Providers,
}

fn write_kept(path: &std::path::Path, kept: &mut Kept, providers: &Providers) {
    kept.machines = locked(providers)
        .iter()
        .map(|(id, fake)| (id.clone(), fake.resources()))
        .collect();
    match serde_json::to_vec(kept) {
        Ok(text) =>
        {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the harness keeps its world across restarts and kills"
            )]
            if let Err(error) = std::fs::write(path, text) {
                tracing::error!(%error, "the harness could not keep its world");
            }
        }
        Err(error) => tracing::error!(%error, "the harness could not keep its world"),
    }
}

impl sw_kernel::faults::FaultHook for KillHook {
    fn at(&mut self, boundary: &sw_kernel::faults::Boundary) -> sw_kernel::faults::FaultAction {
        let matched = self.kills.iter().enumerate().find(|(i, k)| {
            !self.kept.fired.contains(i)
                && k.capability == boundary.capability.as_str()
                && k.after == boundary.after
        });
        let Some((i, _)) = matched else {
            return sw_kernel::faults::FaultAction::Continue;
        };
        self.kept.fired.push(i);
        write_kept(&self.path, &mut self.kept, &self.providers);
        tracing::warn!(capability = %boundary.capability, after = %boundary.after, seq = boundary.seq.get(), "harness.kill");
        // A process loss: nothing more is written or answered, as SIGKILL leaves it. The
        // transaction that reached the boundary is durable; the evaluation starts the
        // harness again on the same store.
        std::process::exit(KILLED)
    }
}

/// The harness's additions.
#[derive(Debug)]
pub struct Harness {
    /// Fake pipeline observations set through `/pipelines`.
    pipelines: crate::pipelines::PipelineOverride,
    /// The manual clock, when the harness runs on one.
    manual: std::sync::Mutex<Option<Arc<ManualClock>>>,
    /// The instances that take fault points, by ID, for the control socket.
    fakes: std::sync::Mutex<BTreeMap<String, Instance>>,
    /// The fake machines' logs, which every fake instance's raw output reads.
    logs: Arc<Logs>,
    store: std::path::PathBuf,
    /// The world `harness-world.json` set, and what an earlier process's kill kept.
    kills: Vec<Kill>,
    kept: Kept,
    fixture_owner: bool,
    providers: Providers,
    /// The simulations over each fake, by instance ID.
    simulated: std::sync::Mutex<BTreeMap<String, Simulated>>,
    /// Whether the world has a work VPN family.
    vpn: bool,
    /// Another kind the fake answers as.
    fake_as: Option<String>,
    /// Why `harness-world.json` did not read, which stops the harness at its start.
    refused: Option<String>,
    /// Whether the world compiles in the test bundles, and what the control socket reads
    /// and moves of them.
    test_bundles: bool,
    switches: Arc<crate::test_bundles::Switches>,
    /// The live kill gate's death and whether boundaries are recorded.
    die: Option<crate::death::Death>,
    record_boundaries: bool,
    lose: Option<crate::death::Lose>,
    /// The module host the composition registered.
    modules: std::sync::Mutex<Option<Arc<sw_extensions::Modules>>>,
    /// Whether the control socket holds the peer routes, as a peer that accepts a connection
    /// and never answers, and how many requests wait on it.
    held: Arc<Held>,
    /// Moved on after each effect any fake records, for a ledger read that waits.
    effected: Arc<tokio::sync::watch::Sender<u64>>,
}

/// The peer routes' hold.
#[derive(Debug)]
pub struct Held {
    held: tokio::sync::watch::Sender<bool>,
    waiting: std::sync::atomic::AtomicUsize,
}

impl Default for Held {
    fn default() -> Self {
        Self {
            held: tokio::sync::watch::Sender::new(false),
            waiting: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Harness {
    /// The harness over `store`, with the world `harness-world.json` beside `config` sets.
    pub fn new(store: std::path::PathBuf, config: &std::path::Path) -> Self {
        let pipelines = crate::pipelines::PipelineOverride::default();
        let path = config
            .parent()
            .map(|dir| dir.join("harness-world.json"))
            .unwrap_or_default();
        // A world that does not read stops the harness at its start (`kinds`), rather than
        // run an evaluation in a world it was not given.
        let (world, refused) = match std::fs::read(&path) {
            Err(_) => (World::default(), None),
            Ok(text) => match serde_json::from_slice::<World>(&text) {
                Ok(world) => (world, None),
                Err(e) => (World::default(), Some(format!("{}: {e}", path.display()))),
            },
        };
        crate::signals::HELD.send_replace(world.hold_signals);
        let kept: Kept = std::fs::read(Self::kept_path(&store))
            .ok()
            .and_then(|text| serde_json::from_slice(&text).ok())
            .unwrap_or_default();
        Self {
            store,
            pipelines,
            manual: std::sync::Mutex::default(),
            fakes: std::sync::Mutex::default(),
            logs: Arc::default(),
            kills: world.kills,
            fixture_owner: world.fixture_owner,
            kept,
            providers: Arc::default(),
            simulated: std::sync::Mutex::default(),
            vpn: !world.without_vpn,
            fake_as: world.fake_as,
            refused,
            test_bundles: world.test_bundles,
            die: world.die,
            record_boundaries: world.record_boundaries,
            lose: world.lose,
            switches: Arc::default(),
            modules: std::sync::Mutex::default(),
            held: Arc::default(),
            effected: Arc::new(tokio::sync::watch::Sender::new(0)),
        }
    }

    fn kept_path(store: &std::path::Path) -> std::path::PathBuf {
        store.with_file_name("harness-kept.json")
    }

    /// The simulations over the fake behind `instance`, none when no fake is.
    fn simulated(&self, instance: &Instance) -> Option<Simulated> {
        let id = instance.id.to_string();
        let fake = locked(&self.providers).get(&id).cloned()?;
        Some(
            locked(&self.simulated)
                .entry(id)
                .or_insert_with(|| Simulated::new(&fake))
                .clone(),
        )
    }
}

impl Extras for Harness {
    fn command(&self) -> &'static str {
        "swd-harness"
    }

    fn owner_principal(&self) -> Result<sw_kernel::Principal, SwdError> {
        if self.fixture_owner {
            return Ok(sw_kernel::Principal::Person("dev-user@host-linux".into()));
        }
        crate::serve::Shipped.owner_principal()
    }

    /// A gate never checks a real service with the tokens of whoever runs it.
    fn observe_accounts_at_start(&self) -> bool {
        false
    }

    /// A world with no AWS profile reads no AWS session, as Go's evaluation world read none.
    fn follow_aws_session(&self, configured: bool) -> bool {
        configured
    }

    /// A gate never refreshes the host's Git mirrors from GitLab.
    fn follow_mirrors(&self) -> bool {
        false
    }

    /// A gate never binds the loopback ports a person's machines use.
    fn serve_web_proxy(&self) -> bool {
        false
    }

    /// A gate exposes only the provider instances its fixture config names.
    fn auto_enroll_hostdir(&self) -> bool {
        false
    }

    /// A gate reaches a work VPN gateway only when its configuration names a placement,
    /// over the fake gateway the test serves.
    fn follow_vpn(&self, configured: bool) -> bool {
        configured
    }

    fn vpn_family(&self) -> bool {
        self.vpn
    }

    fn bundles(&self) -> Vec<sw_extensions::Compiled> {
        if !self.test_bundles {
            return Vec::new();
        }
        match crate::test_bundles::bundles(&self.switches) {
            Ok(bundles) => bundles,
            Err(error) => {
                tracing::error!(%error, "the harness's test bundles do not build");
                Vec::new()
            }
        }
    }

    fn extensions(&self, extensions: &sw_extensions::Extensions) {
        *locked(&self.modules) = Some(extensions.modules().clone());
    }

    /// `workflow.remote.v1`, a composite whose one child wakes a machine at the authority its
    /// arguments name, carried there under a proxy: the gates' remote child.
    fn register(&self, composer: &mut Composer) -> Result<(), SwdError> {
        composer.adapter("harness");
        composer.capability(remote_workflow().map_err(|e| SwdError::Failed(e.to_string()))?);
        Ok(())
    }

    /// Holds every peer request while the control socket says so.
    fn peer_gate(&self) -> Option<sw_federation::PeerGate> {
        let held = self.held.clone();
        Some(Arc::new(move || {
            let held = held.clone();
            Box::pin(async move {
                let mut watch = held.held.subscribe();
                if *watch.borrow() {
                    use std::sync::atomic::Ordering;
                    held.waiting.fetch_add(1, Ordering::SeqCst);
                    let _ = watch.wait_for(|h| !*h).await;
                    held.waiting.fetch_sub(1, Ordering::SeqCst);
                }
            })
        }))
    }

    /// The fake LocalAPI the gate serves with `--localapi`; never the host's `tailscaled`,
    /// whose node is the person's.
    fn localapi(&self, flags: &Flags) -> sw_federation::Endpoint {
        sw_federation::Endpoint::Socket(
            flags
                .localapi
                .clone()
                .unwrap_or_else(|| std::path::PathBuf::from("/nonexistent/harness-localapi.sock")),
        )
    }

    /// The roots the fake tailnet's certificates are signed by, from `--peer-roots`.
    fn peer_roots(&self, flags: &Flags) -> Result<Vec<u8>, SwdError> {
        match &flags.peer_roots {
            None => Ok(Vec::new()),
            Some(path) => std::fs::read(path)
                .map_err(|e| SwdError::Flags(format!("--peer-roots {}: {e}", path.display()))),
        }
    }

    fn clock(&self, flags: &Flags) -> Result<Arc<dyn Clock>, SwdError> {
        match &flags.manual_clock {
            None => Ok(Arc::new(sw_compute::SystemClock)),
            Some(at) => {
                let at: Timestamp = at
                    .parse()
                    .map_err(|e| SwdError::Flags(format!("--manual-clock: {e}")))?;
                let clock = Arc::new(ManualClock::new(at));
                *self
                    .manual
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(clock.clone());
                Ok(clock)
            }
        }
    }

    fn kinds(&self) -> Result<Vec<Factory>, SwdError> {
        if let Some(why) = &self.refused {
            return Err(SwdError::Failed(format!("the harness's world: {why}")));
        }
        let providers = self.providers.clone();
        let kept = self.kept.machines.clone();
        let effected = self.effected.clone();
        let built: sw_provider_fake::Built = Arc::new(move |id, fake| {
            // The provider's world outlives a killed process: the machines it held then.
            if let Some(machines) = kept.get(id.as_str()) {
                fake.restore(machines.clone());
            }
            let effected = effected.clone();
            fake.on_effect(move || effected.send_modify(|n| *n += 1));
            locked(&providers).insert(id.to_string(), fake.clone());
        });
        let factory = |kind: Option<&str>| {
            match kind {
                None => sw_provider_fake::factory_with(built.clone()),
                Some(kind) => sw_provider_fake::factory_as(kind, built.clone()),
            }
            .map_err(|e| SwdError::Failed(e.to_string()))
        };
        let mut kinds = vec![factory(None)?];
        if let Some(kind) = self.fake_as.as_deref() {
            kinds.push(factory(Some(kind))?);
        }
        Ok(kinds)
    }

    /// The live kill gates' deaths after an answer, their lost answer and their killed bundle
    /// process: the kinds they reach, the docker kind's bundle and the compiled-in firecracker
    /// kind, are wrapped where they are registered.
    fn factory(&self, factory: Factory, session: Option<&sw_bundle::Session>) -> Factory {
        let armed = matches!(
            self.die,
            Some(
                crate::death::Death::Answer { .. }
                    | crate::death::Death::EngineAnswer { .. }
                    | crate::death::Death::InFlight { .. }
                    | crate::death::Death::Process { .. }
            )
        ) || self.lose.is_some();
        if armed && matches!(factory.kind.as_str(), "docker" | "firecracker") {
            return crate::death::dying(
                factory,
                self.die.as_ref(),
                self.lose.as_ref(),
                session.cloned(),
            );
        }
        factory
    }

    fn faults(&self) -> sw_kernel::faults::Faults {
        let mut hooks: Vec<Box<dyn sw_kernel::faults::FaultHook>> = Vec::new();
        if !self.kills.is_empty() {
            hooks.push(Box::new(KillHook {
                kills: self.kills.clone(),
                kept: self.kept.clone(),
                path: Self::kept_path(&self.store),
                providers: self.providers.clone(),
            }));
        }
        let at_boundary = matches!(self.die, Some(crate::death::Death::Boundary { .. }));
        if at_boundary || self.record_boundaries {
            hooks.push(Box::new(crate::death::BoundaryHook {
                death: self.die.clone().filter(|_| at_boundary),
                record: self
                    .record_boundaries
                    .then(|| self.store.with_file_name("harness-boundaries.jsonl")),
                reached: 0,
            }));
        }
        sw_kernel::faults::Faults {
            hook: match hooks.len() {
                0 => None,
                1 => hooks.pop(),
                _ => Some(Box::new(crate::death::Hooks(hooks))),
            },
            planted: sw_kernel::faults::Planted::default(),
            // A breach of a Commit invariant panics a debug harness, as it panics a test.
            ..sw_kernel::faults::Faults::default()
        }
    }

    /// A fake's lifecycle is the harness's simulation. Any other instance's is the program the
    /// composition gives it, which dies after its answer when the live kill gate arms that.
    fn program(
        &self,
        instance: &Instance,
        composed: Option<sw_family_machines::Program>,
    ) -> Option<sw_family_machines::Program> {
        match self.simulated(instance) {
            Some(simulated) => Some(sw_family_machines::Program {
                provisioner: Arc::new(simulated.lifecycle),
                ready: None,
            }),
            None => composed.map(|program| crate::death::dying_program(self.die.as_ref(), program)),
        }
    }

    /// A fake's checkout is the harness's simulation over the fake's files.
    fn checkout(&self, instance: &Instance) -> Option<Arc<dyn sw_family_workspace::Checkout>> {
        self.simulated(instance)
            .map(|s| Arc::new(s.checkout) as Arc<dyn sw_family_workspace::Checkout>)
    }

    fn configured(&self, instance: &Instance, composer: &mut Composer) {
        if instance.faults.is_some() {
            locked(&self.fakes).insert(instance.id.to_string(), instance.clone());
            composer.output(instance.id.clone(), self.logs.clone());
        }
    }

    fn pipeline_override(&self) -> Option<crate::pipelines::PipelineOverride> {
        Some(self.pipelines.clone())
    }

    /// Persist fake provider machines and Generations into `harness-kept.json` on clean
    /// shutdown (SIGTERM / give-way) so restarting `swd-harness` on the same `--store` preserves
    /// the provider world just as a fault-kill restart does.
    fn on_exit(&self, _exit: &sw_core::Exit) {
        if locked(&self.providers).is_empty() {
            return;
        }
        let mut kept = self.kept.clone();
        write_kept(&Self::kept_path(&self.store), &mut kept, &self.providers);
    }

    /// The control routes, and [`READY`] on standard error: the root asks for them once the
    /// store is open and the contract's socket bound.
    fn control(&self, daemon: &Daemon, _clock: &Arc<dyn Clock>) -> Option<axum::Router> {
        eprintln!("{READY}");
        let state = Control {
            daemon: daemon.clone(),
            clock: locked(&self.manual).clone(),
            fakes: Arc::new(locked(&self.fakes).clone()),
            simulated: Arc::new(locked(&self.simulated).clone()),
            store: Arc::new(self.store.clone()),
            logs: self.logs.clone(),
            pipelines: self.pipelines.clone(),
            switches: self.switches.clone(),
            modules: locked(&self.modules).clone(),
            held: self.held.clone(),
            effected: self.effected.clone(),
        };
        Some(
            axum::Router::new()
                .route("/clock", get(read_clock))
                .route("/clock/advance", post(advance))
                .route("/faults", post(inject).delete(clear))
                .route("/ledger", get(ledger::read))
                .route("/entries", post(write_entry))
                .route("/output", post(append_output))
                .route("/pipelines", post(set_pipelines))
                .route("/idle", post(measure_idle))
                .route("/roots", get(roots))
                .route("/checkout", get(read_checkout))
                .route("/bundles", get(read_bundles))
                .route("/bundles/release", post(release_bundles))
                .route("/peers/hold", get(read_hold).post(hold_peers))
                .route("/signals/release", post(release_signals))
                .with_state(state),
        )
    }
}

/// What the control routes reach.
#[derive(Clone)]
struct Control {
    daemon: Daemon,
    clock: Option<Arc<ManualClock>>,
    fakes: Arc<BTreeMap<String, sw_compute::Instance>>,
    simulated: Arc<BTreeMap<String, Simulated>>,
    store: Arc<std::path::PathBuf>,
    logs: Arc<Logs>,
    pipelines: crate::pipelines::PipelineOverride,
    switches: Arc<crate::test_bundles::Switches>,
    modules: Option<Arc<sw_extensions::Modules>>,
    held: Arc<Held>,
    effected: Arc<tokio::sync::watch::Sender<u64>>,
}

type Answer = (StatusCode, Json<Value>);

/// Whether the peer routes are held, and how many requests wait.
async fn read_hold(State(control): State<Control>) -> Answer {
    (
        StatusCode::OK,
        Json(json!({
            "held": *control.held.held.borrow(),
            "waiting": control.held.waiting.load(std::sync::atomic::Ordering::SeqCst),
        })),
    )
}

/// Lets the held signal watcher run.
async fn release_signals() -> StatusCode {
    crate::signals::HELD.send_replace(false);
    StatusCode::OK
}

/// Holds or releases the peer routes: `{"held": true}` or `{"held": false}`.
async fn hold_peers(State(control): State<Control>, Json(body): Json<Value>) -> Answer {
    let held = body.get("held").and_then(Value::as_bool).unwrap_or(false);
    control.held.held.send_replace(held);
    read_hold(State(control)).await
}

/// The gates' remote child: `workflow.remote.v1` takes `{"authority", "machine"}` and its one
/// child, keyed `wake`, is `machine.start.v1` of that machine at that authority, which the
/// kernel carries there under a proxy; the composite succeeds when the child did.
fn remote_workflow() -> Result<sw_kernel::CapabilityDecl, Box<dyn std::error::Error>> {
    use sw_kernel::{
        CapabilityDecl, CapabilityName, ChildSpec, Composite, Dispatched, Effect, IntentKey,
        SchemaDoc, WaitPolicy,
    };
    const INPUT: &str = r#"{"type":"object","required":["authority","machine"],"additionalProperties":false,"properties":{"authority":{"type":"string"},"machine":{"type":"string"}}}"#;
    let start = CapabilityName::new(sw_names::MACHINE_START_V1)?;
    let key = IntentKey::new("wake")?;
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(REMOTE_WORKFLOW)?,
        SchemaDoc::parse(INPUT)?,
        SchemaDoc::parse(r#"{"type":"object"}"#)?,
        Effect::IdempotentWrite(Arc::new(Composed)),
        "harness",
    );
    decl.composite = Some(Composite {
        plan: Arc::new(move |arguments: &Value, _: &[Dispatched]| {
            let authority = arguments
                .get("authority")
                .and_then(Value::as_str)
                .and_then(|a| a.parse().ok());
            let machine = arguments.get("machine").cloned().unwrap_or(Value::Null);
            vec![ChildSpec {
                key: Some(key.clone()),
                capability: start.clone(),
                arguments: json!({"machine": machine}),
                background: false,
                after: Vec::new(),
                authority,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    decl.describe = sw_kernel::describe::Describe {
        summary: "Wake a machine at another daemon through one remote child, machine.start.v1 carried there under a proxy, and compose its outcome.".into(),
        use_when: Some(
            "A gate proves a composite whose child runs at another authority: its proxy, its wait and its settlement.".into(),
        ),
        avoid_when: Some(
            "Waking a machine on this daemon: send machine.start.v1 directly.".into(),
        ),
        example: Some(json!({"authority": "dmn_01JBQB3C4D5E6F7G8H9J0K1M2N", "machine": "fake/int-9313"})),
        arguments: sw_kernel::describe::arguments(&[
            (
                "authority",
                "The daemon ID the child runs at, as its daemon View names it.",
            ),
            (
                "machine",
                "The machine to wake there, as that daemon's machines View names it.",
            ),
        ]),
        ..Default::default()
    };
    Ok(decl)
}

/// The capability the gates' remote child runs under.
pub const REMOTE_WORKFLOW: &str = "workflow.remote.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the capability the gates' remote child runs under, which the harness alone registers; no registry row gives it

/// The remote workflow's own effect, once its child settled: it composes the child's outcome.
struct Composed;

impl sw_kernel::Execute for Composed {
    fn execute<'a>(
        &'a self,
        call: sw_kernel::EffectCall<'a>,
    ) -> sw_kernel::EffectFuture<'a, Result<sw_kernel::Receipt, sw_kernel::EffectError>> {
        let children: Vec<Value> = call
            .children
            .iter()
            .map(|c| json!({"key": c.key, "operation": c.operation.to_string(), "state": c.state.as_str(), "child": c.output.get("child")}))
            .collect();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("children".into(), Value::Array(children));
            Ok(sw_kernel::Receipt {
                provider: "harness".into(),
                native: json!({}),
                output,
                summary: "The remote wake settled.".into(),
                resource_generation: None,
            })
        })
    }
}

/// The test bundles' stand-in process, the late answers of detached runs and how each
/// supervised process stands.
async fn read_bundles(State(control): State<Control>) -> Answer {
    use std::sync::atomic::Ordering;
    let late: Vec<String> = control
        .modules
        .as_ref()
        .map(|m| m.late().iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    let supervision: BTreeMap<String, String> = control
        .modules
        .as_ref()
        .map(|m| {
            m.supervision()
                .into_iter()
                .map(|(bundle, at)| (bundle, format!("{at:?}")))
                .collect()
        })
        .unwrap_or_default();
    (
        StatusCode::OK,
        Json(json!({
            "spawned": control.switches.spawned.load(Ordering::SeqCst),
            "running": control.switches.running.load(Ordering::SeqCst),
            "late": late,
            "supervision": supervision,
        })),
    )
}

/// Releases every wedged test handler.
async fn release_bundles(State(control): State<Control>) -> Answer {
    (
        StatusCode::OK,
        Json(json!({"released": control.switches.release()})),
    )
}

fn refused(status: StatusCode, message: impl Into<String>) -> Answer {
    (status, Json(json!({"error": message.into()})))
}

async fn read_clock(State(control): State<Control>) -> Answer {
    (
        StatusCode::OK,
        Json(json!({"now": control.daemon.now(), "manual": control.clock.is_some()})),
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Advance {
    seconds: u64,
    /// The host sleeps through the move: the wall clock moves and its awake time does not,
    /// so the driver reads a sleep and logs daemon.woke (F52).
    #[serde(default)]
    asleep: bool,
}

async fn advance(State(control): State<Control>, Json(body): Json<Advance>) -> Answer {
    let Some(clock) = &control.clock else {
        return refused(StatusCode::CONFLICT, "the harness runs on the system clock");
    };
    let span = SignedDuration::from_secs(i64::try_from(body.seconds).unwrap_or(i64::MAX));
    let now = if body.asleep {
        clock.doze(span)
    } else {
        clock.advance(span)
    };
    control.daemon.tick();
    (StatusCode::OK, Json(json!({"now": now})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inject {
    instance: String,
    kind: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    error: Option<String>,
    /// The machine lifecycle stage `hold_stage` and `fail_stage` name.
    #[serde(default)]
    stage: Option<String>,
}

async fn inject(State(control): State<Control>, Json(body): Json<Inject>) -> Answer {
    let Some(faults) = control
        .fakes
        .get(&body.instance)
        .and_then(|i| i.faults.clone())
    else {
        return refused(
            StatusCode::NOT_FOUND,
            format!("no fake instance {} takes faults", body.instance),
        );
    };
    let armed = Json(json!({"armed": body.kind}));
    // A held or failing stage and a held checkout are the harness's simulations' own, not
    // the fake's: no kind runs a stage or keeps a checkout.
    let simulated = control.simulated.get(&body.instance);
    let kind = match body.kind.as_str() {
        "hang_before" => FaultKind::HangBefore,
        "hang_after" => FaultKind::HangAfter,
        "lose_answer" => FaultKind::LoseAnswer,
        "fail_read" => FaultKind::FailRead,
        "hang_listing" => FaultKind::HangListing,
        "hold_checkout" => {
            if let Some(simulated) = simulated {
                simulated.checkout.hold_commands();
            }
            return (StatusCode::OK, armed);
        }
        "expire_credentials" => FaultKind::ExpireCredentials {
            error: body
                .error
                .clone()
                .unwrap_or_else(|| "the credentials expired".into()),
        },
        "hold_stage" | "fail_stage" => {
            let stage: Stage = match body.stage.as_deref().map(str::parse) {
                Some(Ok(stage)) => stage,
                Some(Err(e)) => return refused(StatusCode::BAD_REQUEST, e.to_string()),
                None => {
                    return refused(
                        StatusCode::BAD_REQUEST,
                        format!("{} names a stage", body.kind),
                    );
                }
            };
            if let Some(simulated) = simulated {
                if body.kind == "hold_stage" {
                    simulated.lifecycle.hold(stage);
                } else {
                    simulated.lifecycle.fail(
                        stage,
                        body.error
                            .clone()
                            .unwrap_or_else(|| format!("the {stage} stage failed")),
                    );
                }
            }
            return (StatusCode::OK, armed);
        }
        other => return refused(StatusCode::BAD_REQUEST, format!("no fault {other}")),
    };
    let action = Action::named(body.action.clone().unwrap_or_else(|| "inventory".into()));
    let mut fault = Fault::once(kind, action);
    fault.resource = body.resource.clone();
    faults.inject(fault);
    (StatusCode::OK, armed)
}

#[derive(Debug, Deserialize)]
struct Which {
    instance: String,
}

async fn clear(State(control): State<Control>, Query(which): Query<Which>) -> Answer {
    match control
        .fakes
        .get(&which.instance)
        .and_then(|i| i.faults.clone())
    {
        Some(faults) => {
            faults.clear();
            if let Some(simulated) = control.simulated.get(&which.instance) {
                simulated.release();
            }
            (StatusCode::OK, Json(json!({"cleared": which.instance})))
        }
        None => refused(
            StatusCode::NOT_FOUND,
            format!("no fake instance {}", which.instance),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutPath {
    instance: String,
    machine: String,
    repository: String,
    path: String,
}

/// One file of a fake machine's checkout as it is now, or null when it is absent: what a
/// workspace step left, read without a step.
async fn read_checkout(
    State(control): State<Control>,
    Query(which): Query<CheckoutPath>,
) -> Answer {
    let Some(checkout) = control
        .simulated
        .get(&which.instance)
        .map(|s| s.checkout.clone())
    else {
        return refused(
            StatusCode::NOT_FOUND,
            format!("no fake instance {} keeps checkouts", which.instance),
        );
    };
    let repository = match sw_compute::GuestPath::new(which.repository.clone()) {
        Ok(r) => r,
        Err(e) => return refused(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let read = checkout
        .read(
            &which.machine,
            &repository,
            sw_family_workspace::ReadAt::Tree,
            vec![which.path.clone()],
            1 << 20,
        )
        .await;
    match read {
        Ok(sw_family_workspace::Reached::Answered(contents)) => {
            let content = contents
                .files
                .get(&which.path)
                .cloned()
                .flatten()
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            (
                StatusCode::OK,
                Json(json!({"path": which.path, "content": content})),
            )
        }
        Ok(sw_family_workspace::Reached::AtRest { state }) => refused(
            StatusCode::CONFLICT,
            format!("{} is {state}", which.machine),
        ),
        Err(e) => refused(StatusCode::NOT_FOUND, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Append {
    machine: String,
    component: String,
    lines: Vec<String>,
}

/// Appends lines to a fake machine's log, as a service in the guest would write them.
async fn append_output(State(control): State<Control>, Json(body): Json<Append>) -> Answer {
    let lines = control
        .logs
        .append(&body.machine, &body.component, body.lines);
    (StatusCode::OK, Json(json!({"lines": lines})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPipelines {
    pipelines: Vec<Value>,
}

/// What the universal pipelines observer reports from now on.
async fn set_pipelines(State(control): State<Control>, Json(body): Json<SetPipelines>) -> Answer {
    let count = body.pipelines.len();
    control.pipelines.set(body.pipelines);
    (StatusCode::OK, Json(json!({"pipelines": count})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Idle {
    instance: String,
    machine: String,
    /// When the machine is idle from; absent marks it in use.
    #[serde(default)]
    since: Option<Timestamp>,
}

/// Measures a fake machine idle, as a kind that measures idleness reports it.
async fn measure_idle(State(control): State<Control>, Json(body): Json<Idle>) -> Answer {
    let Some(faults) = control
        .fakes
        .get(&body.instance)
        .and_then(|i| i.faults.clone())
    else {
        return refused(
            StatusCode::NOT_FOUND,
            format!("no fake instance {}", body.instance),
        );
    };
    if faults.measure_idle(&body.machine, body.since) {
        (
            StatusCode::OK,
            Json(json!({"machine": body.machine, "idle_since": body.since})),
        )
    } else {
        refused(
            StatusCode::NOT_FOUND,
            format!("{} holds no machine {}", body.instance, body.machine),
        )
    }
}

#[derive(Debug, Deserialize)]
struct Roots {
    principal: String,
    #[serde(default)]
    after: u64,
}

/// The root Operations a principal started after a log position, in acceptance order, with
/// the grant that delegated to it: what an agent run's export is made of.
async fn roots(State(control): State<Control>, Query(query): Query<Roots>) -> Answer {
    let principal = match query.principal.parse() {
        Ok(principal) => principal,
        Err(e) => return refused(StatusCode::BAD_REQUEST, format!("principal: {e}")),
    };
    match control
        .daemon
        .roots(principal, sw_kernel::Seq::new(query.after))
        .await
    {
        Ok(roots) => (
            StatusCode::OK,
            Json(json!({"roots": roots.iter().map(ToString::to_string).collect::<Vec<_>>()})),
        ),
        Err(e) => refused(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewerEntry {
    operation: String,
    kind: String,
    #[serde(default)]
    payload: Map<String, Value>,
}

/// Writes an entry of a kind this build does not know into the store, as a newer build
/// would (S10's `write_newer_entry`). The daemon reads it at its next start.
async fn write_entry(State(control): State<Control>, Json(body): Json<NewerEntry>) -> Answer {
    let operation = match body.operation.parse() {
        Ok(operation) => operation,
        Err(e) => return refused(StatusCode::BAD_REQUEST, format!("operation: {e}")),
    };
    let epoch = control.daemon.info().epoch.get();
    match sw_kernel::faults::write_entry(
        &control.store,
        operation,
        epoch,
        &body.kind,
        &body.payload,
        control.daemon.now(),
    ) {
        Ok(seq) => (StatusCode::OK, Json(json!({"seq": seq.get()}))),
        Err(e) => refused(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::{
        Deps, InstanceConfig, InstanceId, LifecycleAction, MachineState, OperationContext,
        ProviderKind, SystemClock, TransitionRequest,
    };

    #[tokio::test]
    async fn clean_exit_persists_harness_kept_world_and_next_harness_restores_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = dir.path().join("swd.db");
        let config = dir.path().join("forge.yaml");
        std::fs::write(&config, "").expect("config");

        let build_fake = |harness: &Harness| {
            let kinds = harness.kinds().expect("kinds");
            let factory = kinds.into_iter().next().expect("fake factory");
            let deps = Deps {
                clock: Arc::new(SystemClock),
                process: None,
                http: None,
                secrets: None,
            };
            let inst_cfg = InstanceConfig {
                id: InstanceId::new("fake").expect("id"),
                kind: ProviderKind::new("fake").expect("kind"),
                configuration: json!({"resources": [{"name": "int-9313"}]}),
            };
            let instance = (factory.build)(&factory, &inst_cfg, &deps).expect("build fake");
            let fake = locked(&harness.providers)
                .get("fake")
                .cloned()
                .expect("fake registered");
            (instance, fake)
        };

        // Day 1: wake machine to Running at Generation 2, then exit cleanly (SIGTERM / GaveWay).
        let day1 = Harness::new(store.clone(), &config);
        let (inst1, fake1) = build_fake(&day1);
        let initial = fake1
            .resources()
            .into_iter()
            .find(|r| r.name == "int-9313")
            .expect("seeded int-9313");
        assert_eq!(initial.state, MachineState::Stopped);
        let attempt = sw_kernel::faults::attempt(
            sw_kernel::OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
            sw_kernel::RestartCount::ZERO,
            1,
        );
        let op = OperationContext::new(
            attempt,
            sw_kernel::DaemonIdentity::alone(sw_kernel::DaemonId::from_parts(
                Timestamp::UNIX_EPOCH,
                1,
            )),
            sw_kernel::CapabilityName::new("machine.start.v1").expect("cap"),
            None,
        );
        inst1
            .lifecycle
            .as_ref()
            .expect("lifecycle")
            .transition(
                &op,
                TransitionRequest {
                    resource: initial.name.clone(),
                    action: LifecycleAction::Start,
                    generation: Some(initial.generation),
                    force: false,
                },
            )
            .await
            .expect("start int-9313");

        let before = fake1.resources();
        let before_row = before
            .iter()
            .find(|r| r.name == "int-9313")
            .expect("int-9313");
        assert_eq!(before_row.state, MachineState::Running);
        assert!(before_row.generation.0 >= 2);

        day1.on_exit(&sw_core::Exit::GaveWay);
        assert!(
            Harness::kept_path(&store).is_file(),
            "clean exit must persist harness-kept.json"
        );

        // Day 2: new Harness on the same store restores Running state and exact Generation.
        let day2 = Harness::new(store.clone(), &config);
        let (_inst2, fake2) = build_fake(&day2);
        let after = fake2.resources();
        let after_row = after
            .iter()
            .find(|r| r.name == "int-9313")
            .expect("int-9313");
        assert_eq!(after_row.state, MachineState::Running);
        assert_eq!(after_row.generation, before_row.generation);
    }
}
