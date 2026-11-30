//! Integration and unit tests for canonical `plan.apply.v1` (`sw.plan.v1` Composite DAG executor).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_family_work::PLAN_APPLY;
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, Intent, IntentKey, KernelConfig, OperationState, Principal, Receipt, RngIds,
    SchemaDoc, Submitted, TerminalKind,
};
use tokio::sync::Notify;

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

struct ProducerStep {
    runs: Arc<AtomicUsize>,
    output: Value,
}

impl Execute for ProducerStep {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        let mut out = self.output.as_object().cloned().unwrap_or_default();
        let arg_len = call.arguments.to_string().len();
        if arg_len <= 512 {
            out.insert("received".into(), call.arguments.clone());
        } else {
            out.insert("received_bytes".into(), json!(arg_len));
        }
        out.insert("context".into(), json!(call.context.as_str()));
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"ok": true}),
                output: out,
                summary: "step ok".into(),
                resource_generation: None,
            })
        })
    }
}

struct GateStep {
    runs: Arc<AtomicUsize>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl Execute for GateStep {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let runs = self.runs.clone();
        let started = self.started.clone();
        let release = self.release.clone();
        let ctx = call.context.as_str().to_owned();
        Box::pin(async move {
            runs.fetch_add(1, Ordering::SeqCst);
            started.notify_waiters();
            release.notified().await;
            let mut out = Map::new();
            out.insert("context".into(), json!(ctx));
            out.insert("ok".into(), json!(true));
            Ok(Receipt {
                provider: "test".into(),
                native: json!({"ok": true}),
                output: out,
                summary: "gated step ok".into(),
                resource_generation: None,
            })
        })
    }
}

async fn wait_settled(
    daemon: &sw_core::Daemon,
    op: sw_kernel::OperationId,
) -> sw_kernel::Operation {
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {op} did not settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_validates_dag_and_resolves_producer_outputs_across_waves() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let runs_a = Arc::new(AtomicUsize::new(0));
    let runs_b = Arc::new(AtomicUsize::new(0));
    let runs_c = Arc::new(AtomicUsize::new(0));

    let mut composer = Composer::new();
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.produce.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: runs_a.clone(),
            output: json!({"commit": "deadbeef42", "nested": {"port": 5173}}),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.middle.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::RepeatableRead(Arc::new(ProducerStep {
            runs: runs_b.clone(),
            output: json!({"artifact": "bundle-7"}),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.consume.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: runs_c.clone(),
            output: json!({"deployed": true}),
        })),
        "test",
    ));

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Rejects unknown version, missing deps, self-edge, cycle, and non-upstream reference before dispatching anything.
    for (name, bad_plan) in [
        (
            "bad-version",
            json!({"version": "sw.plan.v99", "plan_id": "p1", "steps": []}),
        ),
        (
            "missing-dep",
            json!({
                "version": "sw.plan.v1",
                "plan_id": "p2",
                "steps": [{
                    "id": "s1",
                    "capability": "test.produce.v1",
                    "effect_class": "idempotent_write",
                    "after": ["ghost"],
                    "arguments": {}
                }]
            }),
        ),
        (
            "self-edge",
            json!({
                "version": "sw.plan.v1",
                "plan_id": "p3",
                "steps": [{
                    "id": "s1",
                    "capability": "test.produce.v1",
                    "effect_class": "idempotent_write",
                    "after": ["s1"],
                    "arguments": {}
                }]
            }),
        ),
        (
            "cycle",
            json!({
                "version": "sw.plan.v1",
                "plan_id": "p4",
                "steps": [
                    {"id": "a", "capability": "test.produce.v1", "effect_class": "idempotent_write", "after": ["b"], "arguments": {}},
                    {"id": "b", "capability": "test.produce.v1", "effect_class": "idempotent_write", "after": ["a"], "arguments": {}}
                ]
            }),
        ),
        (
            "non-upstream-ref",
            json!({
                "version": "sw.plan.v1",
                "plan_id": "p5",
                "steps": [
                    {"id": "a", "capability": "test.produce.v1", "effect_class": "idempotent_write", "after": [], "arguments": {}},
                    {"id": "b", "capability": "test.consume.v1", "effect_class": "idempotent_write", "after": [], "arguments": {"rev": {"$from": "a", "path": "/commit"}}}
                ]
            }),
        ),
    ] {
        let err = daemon
            .submit(Intent {
                principal: me.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new(format!("bad-{name}")).expect("key"),
                capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
                arguments: bad_plan,
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect_err(&format!("{name} must be refused at admission"));
        let sw_core::CoreError::Refused(refusal) = err else {
            panic!("{name}: expected refusal, got {err:?}");
        };
        assert_eq!(
            refusal.reason.as_str(),
            "SW_WORK_PLAN_INVALID",
            "{name}: {refusal:?}"
        );
    }
    assert_eq!(runs_a.load(Ordering::SeqCst), 0);

    // 2. Executes multi-wave DAG resolving `$from`, `from`, and `bindings` JSON Pointers cleanly.
    let submitted = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("dag-ok").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "wave-dag",
                "steps": [
                    {
                        "id": "consume",
                        "capability": "test.consume.v1",
                        "effect_class": "idempotent_write",
                        "after": ["produce", "middle"],
                        "arguments": {
                            "commit": {"$from": "produce", "path": "/commit"},
                            "port": {"from": "produce", "path": "/nested/port"}
                        },
                        "bindings": {
                            "bundle": {"from": "middle", "path": "/artifact"}
                        }
                    },
                    {
                        "id": "middle",
                        "capability": "test.middle.v1",
                        "effect_class": "repeatable_read",
                        "after": ["produce"],
                        "arguments": {"rev": {"$from": "produce", "path": "/commit"}}
                    },
                    {
                        "id": "produce",
                        "capability": "test.produce.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {"seed": "alpha"}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit dag");

    let rec = wait_settled(&daemon, submitted.operation()).await;
    let res = rec.result.expect("result");
    assert_eq!(res.state, TerminalKind::Succeeded, "err={:?}", res.error);
    assert_eq!(runs_a.load(Ordering::SeqCst), 1);
    assert_eq!(runs_b.load(Ordering::SeqCst), 1);
    assert_eq!(runs_c.load(Ordering::SeqCst), 1);
    let steps = res.output["steps"].as_array().expect("steps");
    let consume = steps
        .iter()
        .find(|s| s["id"] == "consume")
        .expect("consume");
    assert_eq!(consume["output"]["received"]["commit"], json!("deadbeef42"));
    assert_eq!(consume["output"]["received"]["port"], json!(5173));
    assert_eq!(consume["output"]["received"]["bundle"], json!("bundle-7"));

    // 3. Missing JSON pointer on settled producer fails closed with step/producer/pointer error.
    let bad_ptr = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("dag-missing-ptr").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "missing-ptr-plan",
                "steps": [
                    {"id": "p", "capability": "test.produce.v1", "effect_class": "idempotent_write", "after": [], "arguments": {}},
                    {"id": "c", "capability": "test.consume.v1", "effect_class": "idempotent_write", "after": ["p"], "arguments": {"x": {"$from": "p", "path": "/does/not/exist"}}}
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit missing ptr");
    let failed = wait_settled(&daemon, bad_ptr.operation()).await;
    let err = failed.result.expect("res").error.expect("error");
    assert_eq!(err.reason.as_str(), "SW_WORK_PLAN_BINDING_FAILED");
    assert!(err.message.contains("/does/not/exist"), "{err:?}");

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_context_scopes_plan_id_lease_and_rejects_same_context_duplicate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let runs = Arc::new(AtomicUsize::new(0));
    let started_notify = Arc::new(Notify::new());
    let release_notify = Arc::new(Notify::new());

    let mut composer = Composer::new();
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.gate.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(GateStep {
            runs: runs.clone(),
            started: started_notify.clone(),
            release: release_notify.clone(),
        })),
        "test",
    ));
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(22)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let plan_args = json!({
        "version": "sw.plan.v1",
        "plan_id": "shared-deploy",
        "steps": [{
            "id": "hold",
            "capability": "test.gate.v1",
            "effect_class": "idempotent_write",
            "after": [],
            "arguments": {}
        }]
    });

    // Submit in "default" context and wait until its child is running inside GateStep.
    let op_default = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-default-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: plan_args.clone(),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("default accepted");
    let mut reached_first = false;
    for _ in 0..50_000 {
        if runs.load(Ordering::SeqCst) >= 1 {
            reached_first = true;
            break;
        }
        if let Some(read) = daemon.operation(op_default.operation()).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            panic!("op_default settled prematurely: {:?}", read.record.result);
        }
        tokio::task::yield_now().await;
    }
    assert!(reached_first, "op_default never reached GateStep");

    // Concurrent duplicate apply with the SAME plan_id in the SAME ("default") context rejects!
    let dup = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-default-2").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: plan_args.clone(),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect_err("same-context duplicate plan_id must reject");
    let sw_core::CoreError::Refused(refusal) = dup else {
        panic!("expected refusal, got {dup:?}");
    };
    assert_eq!(refusal.code, Code::LeaseHeld, "{refusal:?}");

    // Concurrent apply with the IDENTICAL plan_id in Context "work" succeeds without contention!
    let work_ctx: ContextId = "work".parse().expect("ctx");
    let op_work = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("apply-work-1").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: plan_args,
            expires: None,
            preconditions: Vec::new(),
            context: work_ctx,
        })
        .await
        .expect("work context accepted concurrently");
    assert!(matches!(op_work, Submitted::Accepted { .. }));
    let mut reached_second = false;
    for _ in 0..50_000 {
        if runs.load(Ordering::SeqCst) >= 2 {
            reached_second = true;
            break;
        }
        if let Some(read) = daemon.operation(op_work.operation()).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            panic!("op_work settled prematurely: {:?}", read.record.result);
        }
        tokio::task::yield_now().await;
    }
    assert!(reached_second, "op_work never reached GateStep");

    release_notify.notify_waiters();
    let r1 = wait_settled(&daemon, op_default.operation()).await;
    let r2 = wait_settled(&daemon, op_work.operation()).await;
    assert_eq!(r1.result.expect("r1").state, TerminalKind::Succeeded);
    assert_eq!(r2.result.expect("r2").state, TerminalKind::Succeeded);

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_survives_crash_restart_without_rerunning_settled_non_replayable_step() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("crash.db");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));

    let oneshot_runs = Arc::new(AtomicUsize::new(0));
    let wave2_runs = Arc::new(AtomicUsize::new(0));
    let wave2_started = Arc::new(Notify::new());
    let wave2_release = Arc::new(Notify::new());

    let compose_with = |oneshot_runs: Arc<AtomicUsize>,
                        wave2_runs: Arc<AtomicUsize>,
                        gate: Option<(Arc<Notify>, Arc<Notify>)>| {
        let mut composer = Composer::new();
        sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
            .expect("register work");
        composer.adapter("test");
        let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new("test.oneshot.v1").expect("cap"),
            any.clone(),
            any.clone(),
            Effect::NonReplayable(Arc::new(ProducerStep {
                runs: oneshot_runs,
                output: json!({"migration_id": "mig-001"}),
            })),
            "test",
        ));
        let wave2_effect = match gate {
            Some((started, release)) => Effect::IdempotentWrite(Arc::new(GateStep {
                runs: wave2_runs,
                started,
                release,
            })),
            None => Effect::IdempotentWrite(Arc::new(ProducerStep {
                runs: wave2_runs,
                output: json!({"final": true}),
            })),
        };
        composer.capability(CapabilityDecl::new(
            CapabilityName::new("test.wave2.v1").expect("cap"),
            any.clone(),
            any,
            wave2_effect,
            "test",
        ));
        composer.compose(1).expect("compose")
    };

    // Build a > 2 KiB plan payload to also exercise spilled parent argument hydration across restart.
    let padding = "x".repeat(3000);
    let plan_args = json!({
        "version": "sw.plan.v1",
        "plan_id": "crash-resume-plan",
        "steps": [
            {
                "id": "migrate",
                "capability": "test.oneshot.v1",
                "effect_class": "non_replayable",
                "after": [],
                "arguments": {"note": padding}
            },
            {
                "id": "finish",
                "capability": "test.wave2.v1",
                "effect_class": "idempotent_write",
                "after": ["migrate"],
                "arguments": {"mig": {"$from": "migrate", "path": "/migration_id"}}
            }
        ]
    });

    // Epoch 1: let `migrate` (NonReplayable) settle, pause inside `finish`, then crash/stop daemon.
    let comp1 = compose_with(
        oneshot_runs.clone(),
        wave2_runs.clone(),
        Some((wave2_started.clone(), wave2_release.clone())),
    );
    let started1 = driver::open(
        &comp1,
        Open {
            path: &db_path,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(33)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open epoch 1");
    let me = Principal::Daemon(started1.daemon.info().id);
    let op = started1
        .daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("crash-plan-key").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: plan_args,
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();

    // Wait until wave 2 has begun (meaning wave 1 NonReplayable already settled in SQLite).
    let mut reached_wave2 = false;
    for _ in 0..50_000 {
        if wave2_runs.load(Ordering::SeqCst) >= 1 {
            reached_wave2 = true;
            break;
        }
        if let Some(read) = started1.daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            panic!(
                "plan settled prematurely before wave 2: {:?}",
                read.record.result
            );
        }
        tokio::task::yield_now().await;
    }
    assert!(reached_wave2, "wave 2 never started");
    assert_eq!(oneshot_runs.load(Ordering::SeqCst), 1);

    // Simulate daemon crash mid-wave-2 by stopping epoch 1 without letting wave 2 finish.
    started1.daemon.stop();
    let _ = started1.thread.join();
    drop(started1.daemon);
    // Let the orphaned epoch-1 future exit cleanly after epoch 1's driver is already gone.
    wave2_release.notify_waiters();

    // Epoch 2: reopen from the same SQLite database. `migrate` MUST NOT re-execute!
    let comp2 = compose_with(oneshot_runs.clone(), wave2_runs.clone(), None);
    let started2 = driver::open(
        &comp2,
        Open {
            path: &db_path,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(34)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open epoch 2");
    let settled = wait_settled(&started2.daemon, op).await;
    let res = settled.result.expect("result");
    assert_eq!(res.state, TerminalKind::Succeeded, "err={:?}", res.error);
    assert_eq!(
        oneshot_runs.load(Ordering::SeqCst),
        1,
        "settled NonReplayable step must NEVER re-execute across daemon restart"
    );
    let steps = res.output["steps"].as_array().expect("steps");
    let fin = steps.iter().find(|s| s["id"] == "finish").expect("finish");
    assert_eq!(fin["output"]["received"]["mig"], json!("mig-001"));

    started2.daemon.stop();
    let _ = started2.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_hydrates_spilled_child_output_over_2kib_for_downstream_json_pointer_bindings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T02:00:00Z".parse().expect("ts"),
    ));
    let prod_runs = Arc::new(AtomicUsize::new(0));
    let cons_runs = Arc::new(AtomicUsize::new(0));
    let mut composer = Composer::new();
    composer.adapter("test");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    // Producer returns a >3 KiB JSON object that core/kernel spills out of ResultRecorded.output
    // into a whole-document retained artifact (selector: None).
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.large.v1").expect("cap"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: prod_runs.clone(),
            output: json!({
                "blob": "x".repeat(3500),
                "nested": {"token": "tok-spilled-42"}
            }),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.consume.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: cons_runs.clone(),
            output: json!({"consumed": true}),
        })),
        "test",
    ));
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("spilled.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(88)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    let op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("spilled-plan-key").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-spilled-output",
                "steps": [
                    {
                        "id": "produce",
                        "capability": "test.large.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {}
                    },
                    {
                        "id": "consume",
                        "capability": "test.consume.v1",
                        "effect_class": "idempotent_write",
                        "after": ["produce"],
                        "arguments": {
                            "tok": {"$from": "produce", "path": "/nested/token"}
                        }
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();

    let settled = wait_settled(&daemon, op).await;
    let res = settled.result.expect("result");
    assert_eq!(res.state, TerminalKind::Succeeded, "err={:?}", res.error);
    assert_eq!(prod_runs.load(Ordering::SeqCst), 1);
    assert_eq!(cons_runs.load(Ordering::SeqCst), 1);
    let steps: Vec<Value> = if let Some(inline) = res.output.get("steps").and_then(Value::as_array)
    {
        inline.clone()
    } else {
        let artifact_ref = res
            .artifacts
            .last()
            .expect("spilled plan output artifact")
            .reference
            .to_string();
        let page = daemon
            .view(sw_kernel::ViewRequest {
                view: "evidence".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: Some(64 * 1024),
                },
                offset: 0,
                principal: Some(me),
                delegation: None,
                arguments: BTreeMap::from([
                    ("ref".into(), artifact_ref),
                    ("selector".into(), "/steps".into()),
                ]),
                context: ContextId::default(),
            })
            .await
            .expect("read spilled plan steps evidence");
        page.rows
            .into_iter()
            .map(|row| row.get("value").cloned().unwrap_or(row))
            .flat_map(|v| match v {
                Value::Array(items) => items,
                other => vec![other],
            })
            .collect()
    };
    let cons = steps
        .iter()
        .find(|s| s["id"] == "consume")
        .expect("consume");
    assert_eq!(cons["output"]["received"]["tok"], json!("tok-spilled-42"));

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_runs_reverse_topological_cleanups_on_cancel_and_failure_and_validates_effect_class()
 {
    use std::sync::{Mutex, PoisonError};
    use sw_kernel::{OperationIntent, reason::SW_EFFECT_FAILED};

    struct RecordCleanup {
        log: Arc<Mutex<Vec<String>>>,
    }
    impl Execute for RecordCleanup {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let label = call.arguments["label"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            let log = self.log.clone();
            Box::pin(async move {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(label.clone());
                let mut out = Map::new();
                out.insert("cleaned".into(), json!(label));
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: out,
                    summary: format!("cleaned {label}"),
                    resource_generation: None,
                })
            })
        }
    }

    struct FailingStep;
    impl Execute for FailingStep {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
                Err(EffectError::new(
                    Code::Failed,
                    SW_EFFECT_FAILED,
                    "step 3 exploded",
                ))
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T03:00:00Z".parse().expect("ts"),
    ));
    let cleanup_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let prod_runs = Arc::new(AtomicUsize::new(0));
    let gate_runs = Arc::new(AtomicUsize::new(0));
    let gate_started = Arc::new(Notify::new());
    let gate_release = Arc::new(Notify::new());

    let mut composer = Composer::new();
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.step.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: prod_runs.clone(),
            output: json!({"token": "ok"}),
        })),
        "test",
    ));
    let mut gate_decl = CapabilityDecl::new(
        CapabilityName::new("test.hang.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(GateStep {
            runs: gate_runs.clone(),
            started: gate_started.clone(),
            release: gate_release.clone(),
        })),
        "test",
    );
    gate_decl.interruptible = true;
    composer.capability(gate_decl);
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.fail.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(FailingStep)),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.cleanup.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(RecordCleanup {
            log: cleanup_log.clone(),
        })),
        "test",
    ));

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("cleanup.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(55)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. 3-step plan cancelled while step3 hangs: MUST run c2 THEN c1 in exact reverse order!
    let started_wait = gate_started.notified();
    tokio::pin!(started_wait);
    let op_cancel = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("cancel-3-step").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-cancel-rev",
                "steps": [
                    {
                        "id": "step1",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c1"}}
                    },
                    {
                        "id": "step2",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step1"],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c2"}}
                    },
                    {
                        "id": "step3",
                        "capability": "test.hang.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step2"],
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit cancel plan")
        .operation();

    if gate_runs.load(Ordering::SeqCst) == 0 {
        started_wait.await;
    }
    assert_eq!(gate_runs.load(Ordering::SeqCst), 1, "step3 must be running");

    daemon
        .deliver(
            op_cancel,
            OperationIntent::Cancel {
                key: IntentKey::new("do-cancel-plan").expect("key"),
            },
            me.clone(),
        )
        .await
        .expect("deliver cancel");

    let cancelled = wait_settled(&daemon, op_cancel).await;
    assert_eq!(
        cancelled.result.expect("res").state,
        TerminalKind::Cancelled
    );
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["c2".to_owned(), "c1".to_owned()],
        "cancellation MUST execute ALL completed cleanups in exact reverse topological order"
    );

    // 2. 3-step plan where step3 FAILS: MUST run c2 THEN c1 in exact reverse order BEFORE settling Failed!
    cleanup_log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let op_fail = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("fail-3-step").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-fail-rev",
                "steps": [
                    {
                        "id": "step1",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c1"}}
                    },
                    {
                        "id": "step2",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step1"],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c2"}}
                    },
                    {
                        "id": "step3",
                        "capability": "test.fail.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step2"],
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit fail plan")
        .operation();

    let failed = wait_settled(&daemon, op_fail).await;
    let fail_res = failed.result.expect("res");
    assert_eq!(fail_res.state, TerminalKind::Failed);
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["c2".to_owned(), "c1".to_owned()],
        "step failure MUST execute ALL completed cleanups in exact reverse topological order before settling Failed"
    );

    // 3. effect_class mismatch fails closed with SW_WORK_PLAN_INVALID in BOTH diff and apply modes (0 step runs)!
    let runs_before = prod_runs.load(Ordering::SeqCst);
    for mode in ["diff", "apply"] {
        let op_bad_cls = daemon
            .submit(Intent {
                principal: me.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new(format!("bad-effect-class-{mode}")).expect("key"),
                capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
                arguments: json!({
                    "version": "sw.plan.v1",
                    "plan_id": format!("plan-bad-cls-{mode}"),
                    "mode": mode,
                    "steps": [{
                        "id": "step1",
                        "capability": "test.step.v1",
                        "effect_class": "repeatable_read",
                        "after": [],
                        "arguments": {}
                    }]
                }),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await
            .expect("submit bad class")
            .operation();
        let bad_res = wait_settled(&daemon, op_bad_cls).await.result.expect("res");
        assert_eq!(bad_res.state, TerminalKind::Failed, "mode={mode}");
        assert_eq!(
            bad_res.error.expect("err").reason.as_str(),
            "SW_WORK_PLAN_INVALID",
            "mode={mode}"
        );
    }
    assert_eq!(
        prod_runs.load(Ordering::SeqCst),
        runs_before,
        "effect_class mismatch must prevent step execution"
    );

    // 4. `:cleanup:` in user plan_id MUST NOT bypass effect_class preflight!
    let op_bypass = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("bad-effect-class-cleanup-bypass").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "evil:cleanup:bypass",
                "mode": "apply",
                "steps": [{
                    "id": "step1",
                    "capability": "test.step.v1",
                    "effect_class": "repeatable_read",
                    "after": [],
                    "arguments": {}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit bypass attempt")
        .operation();
    let bypass_res = wait_settled(&daemon, op_bypass).await.result.expect("res");
    assert_eq!(bypass_res.state, TerminalKind::Failed);
    assert_eq!(
        bypass_res.error.expect("err").reason.as_str(),
        "SW_WORK_PLAN_INVALID",
        ":cleanup: in plan_id must NEVER bypass effect_class preflight"
    );
    assert_eq!(
        prod_runs.load(Ordering::SeqCst),
        runs_before,
        "bypass attempt must execute 0 steps"
    );

    // 5. Independent compensations on cancellation: even if c2 (`test.fail.v1`) FAILS, c1 MUST still run!
    cleanup_log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let gate_before = gate_runs.load(Ordering::SeqCst);
    let started_wait2 = gate_started.notified();
    tokio::pin!(started_wait2);
    let op_cancel_indep = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("cancel-indep-cleanup").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-cancel-indep",
                "steps": [
                    {
                        "id": "step1",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c1-survived"}}
                    },
                    {
                        "id": "step2",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step1"],
                        "arguments": {},
                        "cleanup": {"capability": "test.fail.v1", "arguments": {}}
                    },
                    {
                        "id": "step3",
                        "capability": "test.hang.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step2"],
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit indep cancel plan")
        .operation();
    if gate_runs.load(Ordering::SeqCst) == gate_before {
        started_wait2.await;
    }
    daemon
        .deliver(
            op_cancel_indep,
            OperationIntent::Cancel {
                key: IntentKey::new("do-cancel-indep").expect("key"),
            },
            me,
        )
        .await
        .expect("deliver indep cancel");
    let cancelled_indep = wait_settled(&daemon, op_cancel_indep).await;
    assert_eq!(
        cancelled_indep.result.expect("res").state,
        TerminalKind::Cancelled
    );
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["c1-survived".to_owned()],
        "failing cleanup c2 must NEVER prevent earlier upstream cleanup c1 from running"
    );

    gate_release.notify_waiters();
    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_apply_cancel_drains_live_step_cleanup_is_child_only_and_128_char_step_id_rolls_back()
{
    use std::sync::PoisonError;
    use sw_kernel::OperationIntent;

    struct RecordCleanup {
        log: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl Execute for RecordCleanup {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let label = call.arguments["label"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(label);
            Box::pin(async move {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "cleanup ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    struct FailingStep;
    impl Execute for FailingStep {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
                Err(EffectError::new(
                    Code::Failed,
                    sw_kernel::reason::SW_EFFECT_FAILED,
                    "step failed",
                ))
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let cleanup_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let gate_runs = Arc::new(AtomicUsize::new(0));
    let gate_started = Arc::new(Notify::new());
    let gate_release = Arc::new(Notify::new());

    let mut composer = Composer::new();
    sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
        .expect("register work");
    composer.adapter("test");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.step.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(ProducerStep {
            runs: Arc::new(AtomicUsize::new(0)),
            output: json!({"ok": true}),
        })),
        "test",
    ));
    // Non-interruptible gated step: parent cancel MUST drain it before dispatching cleanup!
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.drain.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(GateStep {
            runs: gate_runs.clone(),
            started: gate_started.clone(),
            release: gate_release.clone(),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.fail.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(FailingStep)),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.cleanup.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(RecordCleanup {
            log: cleanup_log.clone(),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.nonreplayable_cleanup.v1").expect("cap"),
        any.clone(),
        any,
        Effect::NonReplayable(Arc::new(RecordCleanup {
            log: cleanup_log.clone(),
        })),
        "test",
    ));

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("r5-work.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(71)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Direct root invocation of `work.cleanup.v1` is refused fail-closed at admission!
    let root_err = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("direct-work-cleanup").expect("key"),
            capability: CapabilityName::new("work.cleanup.v1").expect("cap"),
            arguments: json!({
                "plan_id": "forged:cleanup",
                "steps": [{
                    "id": "rollback-0",
                    "capability": "test.cleanup.v1",
                    "effect_class": "idempotent_write",
                    "arguments": {"label": "forged"}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect_err("direct root work.cleanup.v1 must be refused");
    let sw_core::CoreError::Refused(refusal) = root_err else {
        panic!("expected refusal, got {root_err:?}");
    };
    assert_eq!(refusal.reason.as_str(), "SW_WORK_PLAN_INVALID");

    // 2. Undeclared `NonReplayable` step.cleanup is refused fail-closed at preflight!
    let nr_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("nr-cleanup-refused").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-nr-cleanup",
                "steps": [{
                    "id": "s1",
                    "capability": "test.step.v1",
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {},
                    "cleanup": {"capability": "test.nonreplayable_cleanup.v1", "arguments": {"label": "bad"}}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();
    let nr_res = wait_settled(&daemon, nr_op).await.result.expect("res");
    assert_eq!(nr_res.state, TerminalKind::Failed);
    assert_eq!(
        nr_res.error.expect("err").reason.as_str(),
        "SW_WORK_PLAN_INVALID"
    );

    // 3. Cancel `plan.apply.v1` while non-interruptible `step2` (`test.drain.v1`) is in flight:
    //    must drain `step2` FIRST before dispatching `work.cleanup.v1` (which then rolls back step2 AND step1!).
    let wait_started = gate_started.notified();
    tokio::pin!(wait_started);
    let op_drain = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("cancel-drain-live-step").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-drain-live",
                "steps": [
                    {
                        "id": "step1",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c1"}}
                    },
                    {
                        "id": "step2",
                        "capability": "test.drain.v1",
                        "effect_class": "idempotent_write",
                        "after": ["step1"],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "c2"}}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();
    if gate_runs.load(Ordering::SeqCst) == 0 {
        wait_started.await;
    }
    daemon
        .deliver(
            op_drain,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-live-step").expect("key"),
            },
            me.clone(),
        )
        .await
        .expect("deliver cancel");
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "cleanup MUST NOT start while live owned step2 is still draining"
    );
    gate_release.notify_waiters();
    let drained = wait_settled(&daemon, op_drain).await;
    assert_eq!(drained.result.expect("res").state, TerminalKind::Cancelled);
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["c2".to_owned(), "c1".to_owned()],
        "after step2 drains and succeeds, both c2 and c1 must run in reverse order"
    );

    // 4. 128-char `step.id` works cleanly for BOTH failure rollback (`cleanup:{idx}`) AND cancel rollback (`rollback-{idx}`).
    cleanup_log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let long_id_1 = "a".repeat(128);
    let long_id_2 = "b".repeat(128);
    let op_long_fail = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("long-step-id-fail").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-long-id-fail",
                "steps": [
                    {
                        "id": long_id_1,
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "long-fail-c1"}}
                    },
                    {
                        "id": long_id_2,
                        "capability": "test.fail.v1",
                        "effect_class": "idempotent_write",
                        "after": [long_id_1],
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit 128-char fail plan")
        .operation();
    let long_fail_res = wait_settled(&daemon, op_long_fail)
        .await
        .result
        .expect("res");
    assert_eq!(long_fail_res.state, TerminalKind::Failed);
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["long-fail-c1".to_owned()]
    );

    cleanup_log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let gate_before = gate_runs.load(Ordering::SeqCst);
    let wait_started_2 = gate_started.notified();
    tokio::pin!(wait_started_2);
    let op_long_cancel = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("long-step-id-cancel").expect("key"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": "sw.plan.v1",
                "plan_id": "plan-long-id-cancel",
                "steps": [
                    {
                        "id": long_id_1,
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "long-cancel-c1"}}
                    },
                    {
                        "id": long_id_2,
                        "capability": "test.drain.v1",
                        "effect_class": "idempotent_write",
                        "after": [long_id_1],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup.v1", "arguments": {"label": "long-cancel-c2"}}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit 128-char cancel plan")
        .operation();
    if gate_runs.load(Ordering::SeqCst) == gate_before {
        wait_started_2.await;
    }
    daemon
        .deliver(
            op_long_cancel,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-long-id").expect("key"),
            },
            me,
        )
        .await
        .expect("cancel");
    gate_release.notify_waiters();
    let long_cancel_res = wait_settled(&daemon, op_long_cancel)
        .await
        .result
        .expect("res");
    assert_eq!(long_cancel_res.state, TerminalKind::Cancelled);
    assert_eq!(
        cleanup_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        vec!["long-cancel-c2".to_owned(), "long-cancel-c1".to_owned()]
    );

    daemon.stop();
    let _ = started.thread.join();
}
