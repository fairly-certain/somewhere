//! An effect's answer that the store cannot commit, because its volume is full, does not
//! strand its Operation (F159). The kernel's fault seam makes the volume read full: every
//! transaction that appends to the log fails as SQLite fails one on a full disk. A start's
//! effect answers while the volume is full, then the volume is freed. The driver keeps the
//! answer and offers it again, so the start settles in place with no restart, its effect
//! ran once and its provider was never asked to look it up.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, json};
use sw_compute::{
    Deps, InstanceConfig, InstanceId, InstanceRegistry, Lifecycle, LifecycleAction, ManualClock,
    OperationContext, ProviderKind, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Exit, Open, Started, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Disposition, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, LeaseDecl, Mode, OperationId,
    OperationState, Principal, Receipt, Reconcilable, ResourceKind, RngIds, SchemaDoc, Submitted,
    Terminal,
};
use tokio::sync::{Notify, Semaphore};

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const MACHINE_INPUT: &str =
    r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#;
const ANY: &str = r#"{"type":"object"}"#;

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("default"),
            Layer::parse("user", RULES).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

/// A start over the fake's lifecycle whose effect answers only when the test opens its
/// gate, counting each effect and each lookup.
struct Gated {
    lifecycle: Arc<dyn Lifecycle>,
    gate: Arc<Semaphore>,
    effects: Arc<AtomicUsize>,
    /// Told each time an effect begins.
    began: Arc<Notify>,
    lookups: Arc<AtomicUsize>,
}

fn request(call: &EffectCall<'_>) -> TransitionRequest {
    TransitionRequest {
        resource: call.arguments["machine"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        action: LifecycleAction::Start,
        generation: None,
        force: false,
    }
}

impl Execute for Gated {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let request = request(&call);
        Box::pin(async move {
            self.effects.fetch_add(1, Ordering::SeqCst);
            self.began.notify_one();
            if let Ok(permit) = self.gate.acquire().await {
                permit.forget();
            }
            let done = self.lifecycle.transition(&op, request).await?;
            Ok(Receipt {
                provider: "local".into(),
                native: done.native,
                output: Map::new(),
                summary: "started".into(),
                resource_generation: Some(done.resource.generation.0),
            })
        })
    }
}

impl Reconcilable for Gated {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let request = request(&call);
        Box::pin(async move {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Ok(self.lifecycle.reconcile(&at, &request).await?)
        })
    }
}

/// The store's volume as the kernel's fault seam reads it: full while the flag holds.
struct Volume(Arc<AtomicBool>);

impl sw_kernel::faults::FaultHook for Volume {
    fn at(&mut self, _: &sw_kernel::faults::Boundary) -> sw_kernel::faults::FaultAction {
        sw_kernel::faults::FaultAction::Continue
    }

    fn full(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What both opens of one store share: its directory, the provider instance, whose fake
/// keeps its work in memory, and the seams.
struct World {
    dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    local: sw_compute::Instance,
    full: Arc<AtomicBool>,
    gate: Arc<Semaphore>,
    effects: Arc<AtomicUsize>,
    began: Arc<Notify>,
    lookups: Arc<AtomicUsize>,
}

fn world() -> World {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-10T09:00:00Z".parse().expect("an instant"),
    ));
    let mut instances = InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("the fake kind"))
        .expect("register");
    let local = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("fake").expect("a kind"),
                configuration: json!({"resources": [{"name": "local/m-0001"}]}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure")
        .clone();
    World {
        dir,
        clock,
        local,
        full: Arc::new(AtomicBool::new(false)),
        gate: Arc::new(Semaphore::new(0)),
        effects: Arc::new(AtomicUsize::new(0)),
        began: Arc::new(Notify::new()),
        lookups: Arc::new(AtomicUsize::new(0)),
    }
}

/// Opens the world's store with its driver, as one start of the daemon.
fn open(world: &World, seed: u64) -> Started {
    let mut start = CapabilityDecl::new(
        CapabilityName::new("machine.start.v1").expect("a name"),
        SchemaDoc::parse(MACHINE_INPUT).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::ReconcilableWrite(Arc::new(Gated {
            lifecycle: world.local.lifecycle.clone().expect("a lifecycle"),
            gate: world.gate.clone(),
            effects: world.effects.clone(),
            began: world.began.clone(),
            lookups: world.lookups.clone(),
        })),
        "local",
    );
    start.leases = vec![LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    )];
    start.resource = Some("/machine".into());
    start.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            0,
            json!({"machine": "local/m-0001"}),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic: 0 },
            json!({"machine": "local/m-0001"}),
        ),
    ]);
    let mut composer = Composer::new();
    composer.capability(start).instance(world.local.clone());
    let composition = composer.compose(1).expect("compose");
    let mut kernel = KernelConfig {
        build: "forge 2026.11.10-test".into(),
        ..KernelConfig::default()
    };
    kernel.faults.hook = Some(Box::new(Volume(world.full.clone())));
    driver::open(
        &composition,
        Open {
            path: &world.dir.path().join("swd.db"),
            policy: policy(),
            kernel,
            ids: Box::new(RngIds::seeded(seed)),
            clock: world.clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open")
}

/// Submits the start and lets its effect answer while the volume reads full: the
/// Operation still runs, since nothing of the answer committed.
async fn answered_into_a_full_volume(world: &World, daemon: &Daemon) -> OperationId {
    let intent = Intent {
        principal: "example@mac".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new("start-f158").expect("a key"),
        capability: CapabilityName::new("machine.start.v1").expect("a name"),
        arguments: json!({"machine": "local/m-0001"}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let id = match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the effect's start
    tokio::time::timeout(WAIT, world.began.notified())
        .await
        .expect("the effect never began");
    assert_eq!(world.effects.load(Ordering::SeqCst), 1);
    // The driver counts the effect in flight once it has stepped past its spawn.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver counting the effect in flight
    tokio::time::timeout(WAIT, async {
        while daemon.load().in_flight.values().sum::<usize>() == 0 {
            state(daemon, id).await;
        }
    })
    .await
    .expect("the driver never counted the effect in flight");
    world.full.store(true, Ordering::Release);
    world.gate.add_permits(1);
    // The driver takes the effect's answer and offers it to the full volume, which refuses
    // the write: the effect is then no longer in flight. Each read is a round trip that the
    // driver answers after every input sent before it, so the loop waits on the driver.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver taking the effect's answer
    tokio::time::timeout(WAIT, async {
        while daemon.load().in_flight.values().sum::<usize>() > 0 {
            state(daemon, id).await;
        }
    })
    .await
    .expect("the driver never took the effect's answer");
    // The tick makes the driver offer the held answer again before it answers the read.
    daemon.tick();
    assert_eq!(
        state(daemon, id).await,
        OperationState::Live(sw_kernel::Live::Running),
        "nothing of the answer commits on a full volume"
    );
    id
}

/// How long a wait on the daemon may last before the test fails. It bounds a hang; no test
/// waits it out, since each wait ends at the event it waits for.
const WAIT: Duration = Duration::from_secs(60);

/// Ticks the driver until the Operation settles, reading it again at each commit.
async fn settles(daemon: &Daemon, id: OperationId) -> Option<OperationState> {
    let mut changes = daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            daemon.tick();
            let now = state(daemon, id).await;
            if matches!(now, OperationState::Settled(_)) {
                return now;
            }
            changes.changed().await.expect("the feed");
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the Operation's settlement, which each caller asserts
    tokio::time::timeout(WAIT, settle).await.ok()
}

async fn state(daemon: &Daemon, id: OperationId) -> OperationState {
    daemon
        .operation(id)
        .await
        .expect("read")
        .expect("recorded")
        .record
        .state
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_the_full_volume_refused_settles_in_place_once_space_is_freed() {
    let world = world();
    let Started { daemon, thread, .. } = open(&world, 11);
    let id = answered_into_a_full_volume(&world, &daemon).await;

    // Space is freed. The daemon is neither restarted nor reopened.
    world.full.store(false, Ordering::Release);
    assert_eq!(
        settles(&daemon, id).await,
        Some(OperationState::Settled(Terminal::Succeeded)),
        "the start settles in place once space is freed"
    );
    assert_eq!(world.effects.load(Ordering::SeqCst), 1, "one effect");
    assert_eq!(
        world.lookups.load(Ordering::SeqCst),
        0,
        "the provider was never asked again: its answer was kept"
    );
    assert!(!thread.is_finished(), "the driver still runs");
}

/// A held answer lives in the driver's memory only. A process that stops with one held
/// loses it, and the next open recovers the write by its effect class: a lookup, which
/// finds the effect ran, and no second effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_held_when_the_process_stops_is_recovered_by_a_lookup_at_the_next_open() {
    let world = world();
    let Started { daemon, thread, .. } = open(&world, 11);
    let id = answered_into_a_full_volume(&world, &daemon).await;
    daemon.stop();
    assert_eq!(thread.join().expect("the driver"), Exit::Stopped);
    drop(daemon);

    world.full.store(false, Ordering::Release);
    let Started { daemon, .. } = open(&world, 12);
    assert_eq!(
        settles(&daemon, id).await,
        Some(OperationState::Settled(Terminal::Succeeded))
    );
    assert_eq!(world.effects.load(Ordering::SeqCst), 1, "no second effect");
    assert_eq!(
        world.lookups.load(Ordering::SeqCst),
        1,
        "the reopen asked the provider once"
    );
}
