//! Core's entry points through the real driver loop on a manual clock, over the fake kind
//! (rust-r2.md, commit 2): a submit settles; an effect that never ends on one instance
//! leaves another instance's writes and every View answering; a panicking effect ends
//! `SW_EFFECT_PANICKED`; a full queue refuses `busy`; and a worker past its timeout is
//! given up so its Operation recovers by its effect class.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, InstanceRegistry, Lifecycle, LifecycleAction,
    ManualClock, OperationContext, ProviderKind, TransitionRequest, resource_of,
};
use sw_core::{Composer, CoreError, Daemon, DriverConfig, Exit, Open, Started, driver, reason};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Code, Disposition, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, LeaseDecl, Mode, OperationId,
    OperationIntent, OperationState, Principal, Receipt, Reconcilable, ResourceKind, RngIds,
    SchemaDoc, Submitted, Terminal, ViewDecl, ViewRequest,
};

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const MACHINE_INPUT: &str =
    r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#;
const ANY: &str = r#"{"type":"object"}"#;
const MACHINES: usize = 1000;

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

fn name(text: &str) -> CapabilityName {
    CapabilityName::new(text).expect("a capability name")
}

/// `machine.start.v1` over an instance's lifecycle.
struct Start {
    lifecycle: Arc<dyn Lifecycle>,
    instance: InstanceId,
}

fn receipt(instance: &InstanceId, outcome: &Receipt) -> Receipt {
    let mut output = Map::new();
    if let Some(resource) = resource_of(outcome) {
        output.insert(
            "machine".into(),
            json!({"name": resource.name, "state": resource.state, "id": resource.id}),
        );
    }
    Receipt {
        provider: instance.to_string(),
        native: outcome.native.clone(),
        output,
        summary: "started".into(),
        resource_generation: outcome.resource_generation,
    }
}

impl Execute for Start {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let request = TransitionRequest {
            resource: call.arguments["machine"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            action: LifecycleAction::Start,
            generation: None,
            force: false,
        };
        Box::pin(async move {
            let done = self.lifecycle.transition(&op, request).await?;
            Ok(receipt(&self.instance, &done.receipt(&self.instance)))
        })
    }
}

impl Reconcilable for Start {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let request = TransitionRequest {
            resource: call.arguments["machine"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            action: LifecycleAction::Start,
            generation: None,
            force: false,
        };
        Box::pin(async move { Ok(self.lifecycle.reconcile(&at, &request).await?) })
    }
}

/// An effect that never ends, as a hung provider's call.
struct Hang;

impl Execute for Hang {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        if call.arguments["ends"] == json!(true) {
            return Box::pin(async { panic!("it ran, so it had a permit") });
        }
        Box::pin(std::future::pending())
    }
}

/// An effect that panics.
struct Panic;

impl Execute for Panic {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async { panic!("the provider's client panicked") })
    }
}

/// An effect that fails with an oversized 3,200-byte error message and empty output.
struct HugeError;

impl Execute for HugeError {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                sw_kernel::Reason::new("SW_TEST_HUGE_ERROR"),
                "x".repeat(3200),
            ))
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    clock: Arc<ManualClock>,
    daemon: Daemon,
    thread: std::thread::JoinHandle<Exit>,
}

fn rig(config: DriverConfig) -> Rig {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let deps = Deps::clock(clock.clone());
    let mut instances = InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("the fake kind"))
        .expect("register");
    let machines: Vec<Value> = (0..MACHINES)
        .map(|i| json!({"name": format!("local/m-{i:04}")}))
        .collect();
    for (id, configuration) in [
        ("local", json!({"resources": machines})),
        ("stuck", json!({})),
    ] {
        instances
            .configure(
                &InstanceConfig {
                    id: InstanceId::new(id).expect("an ID"),
                    kind: ProviderKind::new("fake").expect("a kind"),
                    configuration,
                },
                &deps,
            )
            .expect("configure");
    }
    let local = instances
        .get(&InstanceId::new("local").expect("an ID"))
        .expect("local")
        .clone();
    let stuck = instances
        .get(&InstanceId::new("stuck").expect("an ID"))
        .expect("stuck")
        .clone();

    let mut composer = Composer::new();
    let mut start = CapabilityDecl::new(
        name("machine.start.v1"),
        SchemaDoc::parse(MACHINE_INPUT).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::ReconcilableWrite(Arc::new(Start {
            lifecycle: local.lifecycle.clone().expect("a lifecycle"),
            instance: local.id.clone(),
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
    start.publishes = vec!["machines".into(), "operation".into()];
    // The fake keeps its work by attempt: an interrupted start it never received is absent,
    // and one whose effect ran is completed.
    start.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            0,
            json!({"machine": "local/m-0000"}),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic: 0 },
            json!({"machine": "local/m-0000"}),
        ),
    ]);
    let mut hang = CapabilityDecl::new(
        name("stuck.write.v1"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::IdempotentWrite(Arc::new(Hang)),
        "stuck",
    );
    hang.timeout = SignedDuration::from_mins(1);
    let panics = CapabilityDecl::new(
        name("panic.run.v1"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::NonReplayable(Arc::new(Panic)),
        "local",
    );
    let huge_err = CapabilityDecl::new(
        name("huge.error.v1"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::IdempotentWrite(Arc::new(HugeError)),
        "local",
    );
    let demo_poll = CapabilityDecl::new(
        name("demo.poll.v1"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::RepeatableRead(Arc::new(Hang)),
        "local",
    )
    .recurring(sw_kernel::Recurrence {
        interval: SignedDuration::from_mins(5),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("demo".into())),
        budget: sw_kernel::SourceBudget {
            capacity: 10,
            refill: sw_kernel::Rate {
                tokens_per_hour: 600.0,
            },
        },
    });
    composer
        .capability(start)
        .capability(hang)
        .capability(panics)
        .capability(huge_err)
        .capability(demo_poll)
        .fold(ViewDecl {
            fold: FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: name("machine.start.v1"),
            rows: "/machine".into(),
            completeness: None,
            source: None,
            updates: Vec::new(),
            resources: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        })
        .instance(local)
        .instance(stuck);
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                build: "forge 2026.11.7-test".into(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(7)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: config,
        },
    )
    .expect("open");
    Rig {
        _dir: dir,
        clock,
        daemon,
        thread,
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@mac".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: name(capability),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

/// How long a wait on the daemon may last before the test fails. It bounds a hang; no test
/// waits it out, since each wait ends at the event it waits for.
const WAIT: Duration = Duration::from_secs(60);

/// Waits until the Operation settles, reading it again at each commit the driver publishes,
/// and answers its state.
async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            let read = daemon.operation(id).await.expect("read").expect("recorded");
            if read.record.settled() {
                return read.record.state;
            }
            changes.changed().await.expect("the feed");
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the Operation's settlement
    tokio::time::timeout(WAIT, settle)
        .await
        .unwrap_or_else(|_| panic!("{id} never settled"))
}

/// Waits until the driver has taken what was sent to it and its log stands still across two
/// round trips. It waits on what the daemon did, never on elapsed real time (F175, as F164's
/// family tests): each read of the log is a round trip that the driver answers after every
/// input sent before it. The driver answers a round trip as it takes it, before the step that
/// follows, so the two must have a step of the driver between them. Effects in flight are
/// not waited for: the tests that use it leave a worker hung on purpose.
async fn at_rest(daemon: &Daemon) {
    let rest = async {
        let mut last = None;
        loop {
            daemon.tick();
            let position = daemon
                .log_reader()
                .await
                .expect("a reader")
                .last()
                .expect("the log's last position");
            let load = daemon.load();
            let idle = load.queue_depth == 0;
            let steps = load.steps.count;
            if idle && last.is_some_and(|(p, s)| p == position && steps > s) {
                return;
            }
            if !idle || last.is_none_or(|(p, _)| p != position) {
                last = idle.then_some((position, steps));
            }
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the daemon coming to rest
    tokio::time::timeout(WAIT, rest)
        .await
        .expect("the daemon never came to rest");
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
async fn a_submit_settles_through_the_real_loop_on_a_manual_clock() {
    let rig = rig(DriverConfig::default());
    let id = accepted(
        &rig.daemon,
        intent(
            "wake-1",
            "machine.start.v1",
            json!({"machine": "local/m-0001"}),
        ),
    )
    .await;
    assert_eq!(
        settled(&rig.daemon, id).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let again = rig
        .daemon
        .submit(intent(
            "wake-1",
            "machine.start.v1",
            json!({"machine": "local/m-0001"}),
        ))
        .await
        .expect("a retry");
    assert_eq!(again, Submitted::Existing { operation: id });
    let page = rig
        .daemon
        .view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the machines View");
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["current"]["state"], "running");
    let target = sw_core::resolve(
        &page,
        "local/m-0001",
        None,
        &InstanceId::new("local").expect("an ID"),
        rig.daemon.info().id,
    )
    .expect("resolved");
    assert!(matches!(
        target,
        sw_core::Target::Local {
            resource: Some(_),
            ..
        }
    ));
    assert_eq!(
        rig.clock.now().to_string(),
        "2026-11-07T09:00:00Z",
        "the clock never moved"
    );
    let schema = rig
        .daemon
        .schema(&name("machine.start.v1"))
        .expect("a schema");
    assert_eq!(schema.input["required"], json!(["machine"]));
    rig.daemon
        .deliver(
            rig.daemon.info().lifetime,
            OperationIntent::GiveWay {
                key: IntentKey::new("give-way-test").expect("a key"),
            },
            "example@mac".parse().expect("a principal"),
        )
        .await
        .expect("give-way");
    rig.daemon.tick();
    assert_eq!(rig.thread.join().expect("the driver"), Exit::GaveWay);
    let after = rig
        .daemon
        .submit(intent(
            "wake-2",
            "machine.start.v1",
            json!({"machine": "local/m-0002"}),
        ))
        .await
        .expect_err("refused after the driver stopped");
    assert_eq!(
        after.refusal().map(|r| r.reason.clone()),
        Some(reason::SW_DAEMON_STOPPED)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_never_ending_effect_leaves_another_instances_writes_and_every_view_answering() {
    let rig = rig(DriverConfig::default());
    // More hung writes than the stuck instance's bulkhead holds.
    let mut hung = Vec::new();
    for i in 0..6 {
        hung.push(
            accepted(
                &rig.daemon,
                intent(&format!("stuck-{i}"), "stuck.write.v1", json!({})),
            )
            .await,
        );
    }
    let mut ids = Vec::new();
    for i in 0..MACHINES {
        let machine = format!("local/m-{i:04}");
        ids.push(
            accepted(
                &rig.daemon,
                intent(
                    &format!("wake-{i}"),
                    "machine.start.v1",
                    json!({"machine": machine}),
                ),
            )
            .await,
        );
    }
    for id in &ids {
        assert_eq!(
            settled(&rig.daemon, *id).await,
            OperationState::Settled(Terminal::Succeeded)
        );
    }
    let page = rig
        .daemon
        .view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the machines View answers");
    assert_eq!(page.rows.len(), MACHINES);
    for id in &hung {
        assert!(
            matches!(state(&rig.daemon, *id).await, OperationState::Live(_)),
            "a hung write is still running"
        );
    }
    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_effect_ends_forge_effect_panicked() {
    let rig = rig(DriverConfig::default());
    let id = accepted(&rig.daemon, intent("panics", "panic.run.v1", json!({}))).await;
    match settled(&rig.daemon, id).await {
        OperationState::Settled(Terminal::Failed(why)) => {
            assert_eq!(why, reason::SW_EFFECT_PANICKED)
        }
        other => panic!("the panicking effect ended {other:?}"),
    }
    let next = accepted(
        &rig.daemon,
        intent(
            "after-panic",
            "machine.start.v1",
            json!({"machine": "local/m-0003"}),
        ),
    )
    .await;
    assert_eq!(
        settled(&rig.daemon, next).await,
        OperationState::Settled(Terminal::Succeeded),
        "the driver goes on after a panic"
    );
    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_queue_refuses_busy_and_nothing_waits_without_end() {
    let rig = rig(DriverConfig {
        queue: 0,
        bulkhead: 4,
        ..DriverConfig::default()
    });
    let refused = rig
        .daemon
        .submit(intent(
            "wake-busy",
            "machine.start.v1",
            json!({"machine": "local/m-0004"}),
        ))
        .await
        .expect_err("busy");
    let refusal = refused.refusal().expect("a refusal");
    assert_eq!(refusal.code, Code::BudgetExceeded);
    assert_eq!(refusal.reason, reason::SW_DAEMON_BUSY);
    assert!(refusal.retryable);
    rig.daemon.stop();

    let rig = rig_small();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..400 {
        let daemon = rig.daemon.clone();
        tasks.spawn(async move {
            let machine = format!("local/m-{i:04}");
            daemon
                .submit(intent(
                    &format!("burst-{i}"),
                    "machine.start.v1",
                    json!({"machine": machine}),
                ))
                .await
        });
    }
    let (mut admitted, mut busy) = (0, 0);
    while let Some(answer) = tasks.join_next().await {
        match answer.expect("the task") {
            Ok(_) => admitted += 1,
            Err(CoreError::Refused(r)) if r.reason == reason::SW_DAEMON_BUSY => busy += 1,
            Err(other) => panic!("a burst answered {other:?}"),
        }
    }
    eprintln!("a burst of 400 into a queue of 8: {admitted} admitted, {busy} refused busy");
    assert_eq!(admitted + busy, 400);
    assert!(admitted > 0);
    rig.daemon.stop();
}

fn rig_small() -> Rig {
    rig(DriverConfig {
        queue: 8,
        bulkhead: 4,
        ..DriverConfig::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_past_its_timeout_is_given_up_and_its_operation_recovers_by_class() {
    let rig = rig(DriverConfig::default());
    let id = accepted(
        &rig.daemon,
        intent("stuck-timeout", "stuck.write.v1", json!({})),
    )
    .await;
    assert!(matches!(
        state(&rig.daemon, id).await,
        OperationState::Live(_)
    ));
    // Each minute past the timeout gives the worker up; the idempotent write runs again with
    // a restart counted, until the restart limit faults it.
    for _ in 0..8 {
        rig.clock.advance(SignedDuration::from_secs(61));
        rig.daemon.tick();
        at_rest(&rig.daemon).await;
    }
    let read = rig
        .daemon
        .operation(id)
        .await
        .expect("read")
        .expect("recorded");
    assert!(
        read.record.restarts.get() >= 1,
        "restarts: {:?}",
        read.record.restarts
    );
    match read.record.state {
        OperationState::Settled(Terminal::Faulted(_)) => {}
        other => panic!(
            "the hung write ended {other:?} after {} restarts",
            read.record.restarts.get()
        ),
    }
    let _ = Timestamp::UNIX_EPOCH;
    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_effect_error_settles_with_artifact_and_give_way_exits_cleanly() {
    let rig = rig(DriverConfig::default());
    let id = accepted(
        &rig.daemon,
        intent("huge-err-1", "huge.error.v1", json!({})),
    )
    .await;
    let _ = settled(&rig.daemon, id).await;

    let read = rig
        .daemon
        .operation(id)
        .await
        .expect("read")
        .expect("recorded");
    assert!(
        matches!(
            read.record.state,
            OperationState::Settled(Terminal::Failed(_))
        ),
        "expected Failed, got {:?}",
        read.record.state
    );
    let result = read.record.result.as_ref().expect("result");
    assert!(!result.artifacts.is_empty(), "expected retained artifact");
    let ev = result.artifacts[0].reference;
    let body = rig
        .daemon
        .log_reader()
        .await
        .expect("log reader")
        .artifact(ev)
        .expect("artifact read")
        .expect("artifact present");
    assert_eq!(
        body["error"]["message"].as_str(),
        Some("x".repeat(3200).as_str()),
        "artifact must preserve full 3,200-byte error message"
    );

    // Give-way must exit Exit::GaveWay immediately without hanging on a zombie in kernel.running.
    let lifetime = rig.daemon.info().lifetime;
    let daemon_principal = Principal::Daemon(rig.daemon.info().id);
    rig.daemon
        .deliver(
            lifetime,
            OperationIntent::GiveWay {
                key: IntentKey::new("gw-huge-err").expect("key"),
            },
            daemon_principal,
        )
        .await
        .expect("deliver give-way");
    let exit = rig.thread.join().expect("driver thread joined cleanly");
    assert_eq!(exit, Exit::GaveWay);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_schedules_advances_revision_when_payload_changes_across_upgrade() {
    let rig = rig(DriverConfig::default());
    let read_v1 = sw_compose::StartRead {
        name: "demo".into(),
        capability: name("demo.poll.v1"),
        arguments: json!({"v": 1}),
    };
    let read_v2 = sw_compose::StartRead {
        name: "demo".into(),
        capability: name("demo.poll.v1"),
        arguments: json!({"v": 2}),
    };

    let first = rig.daemon.submit_schedules(&[read_v1]).await;
    let first_id = match &first[0].1 {
        Ok(Submitted::Accepted { operation, .. }) => *operation,
        other => panic!("expected first schedule accepted, got {other:?}"),
    };

    // Upgrading the schedule's payload collides with schedule-demo (SW_INTENT_PAYLOAD_MISMATCH);
    // submit_schedules must cancel the superseded op and advance to schedule-demo-r1.
    let second = rig
        .daemon
        .submit_schedules(std::slice::from_ref(&read_v2))
        .await;
    let second_id = match &second[0].1 {
        Ok(Submitted::Accepted { operation, .. }) => *operation,
        other => panic!("expected upgraded schedule accepted on -r1, got {other:?}"),
    };
    assert_ne!(first_id, second_id);

    // A subsequent restart with the same upgraded payload finds schedule-demo-r1 cleanly.
    let third = rig.daemon.submit_schedules(&[read_v2]).await;
    match &third[0].1 {
        Ok(Submitted::Existing { operation }) => assert_eq!(*operation, second_id),
        other => panic!("expected existing upgraded schedule, got {other:?}"),
    }
}

/// Six writes that never end leave a bulkhead of four full, and one of eight with room: the
/// seventh write on the same instance runs only in the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_with_its_own_bulkhead_runs_more_at_once() {
    for (own, runs) in [(None, false), (Some(8), true)] {
        let rig = rig(DriverConfig {
            bulkheads: own.map(|n| ("stuck".to_owned(), n)).into_iter().collect(),
            ..DriverConfig::default()
        });
        for i in 0..6 {
            let hung = intent(&format!("stuck-{i}"), "stuck.write.v1", json!({}));
            accepted(&rig.daemon, hung).await;
        }
        let ends = intent("seventh", "stuck.write.v1", json!({"ends": true}));
        let seventh = accepted(&rig.daemon, ends).await;
        // The effect of another instance settles after the seventh had its chance to start.
        let other = intent(
            "other",
            "machine.start.v1",
            json!({"machine": "local/m-0001"}),
        );
        settled(&rig.daemon, accepted(&rig.daemon, other).await).await;
        if runs {
            settled(&rig.daemon, seventh).await;
        } else {
            assert!(matches!(
                state(&rig.daemon, seventh).await,
                OperationState::Live(_)
            ));
        }
        rig.daemon.stop();
    }
}
