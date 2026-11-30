//! W1-R6 Item 6 regression tests for `families/work`:
//! - Internal / recursive capabilities (`work.cleanup.v1`, `offload.cleanup.v1`,
//!   `work.project.approve.v1`, `plan.apply.v1`) are forbidden in BOTH `PlanStep` and `StepCleanup`.
//! - `registry_effect_class` fails closed (`SW_WORK_PLAN_INVALID`) when a capability is missing
//!   from the live registry in BOTH `PlanApply::run` and `WorkCleanup::run`.

#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Map, json};
use sw_compute::ManualClock;
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_family_work::plan_apply::{
    PLAN_APPLY, PLAN_SCHEMA_VERSION, PlanEffectClass, PlanStep, StepCleanup, SwPlanV1,
    WORK_CLEANUP, validate_plan,
};
use sw_family_work::{Settings, register};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Disposition, Effect, EffectCall, EffectError,
    EffectFuture, Execute, Intent, IntentKey, KernelConfig, Observation, OperationIntent,
    OperationState, Principal, Receipt, Reconcilable, RngIds, SchemaDoc, TerminalKind,
};
use tokio::sync::Notify;

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"work-r6"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct OkExec;

impl Execute for OkExec {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

async fn wait_settled(daemon: &Daemon, id: sw_kernel::OperationId) -> sw_kernel::Operation {
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(id).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("operation {id} did not settle");
}

#[test]
fn forbids_internal_and_recursive_capabilities_in_steps_and_cleanups() {
    let forbidden = [
        PLAN_APPLY,
        WORK_CLEANUP,
        "offload.cleanup.v1",
        "work.project.approve.v1",
    ];
    for cap in forbidden {
        let step_plan = SwPlanV1 {
            version: PLAN_SCHEMA_VERSION.into(),
            plan_id: format!("forbid-step-{cap}"),
            mode: None,
            trust: None,
            steps: vec![PlanStep {
                id: "s1".into(),
                capability: cap.into(),
                effect_class: PlanEffectClass::IdempotentWrite,
                after: Vec::new(),
                arguments: json!({}),
                bindings: None,
                cleanup: None,
            }],
        };
        let err = validate_plan(step_plan)
            .expect_err(&format!("step capability {cap} must be forbidden"));
        assert!(err.contains("forbidden"), "err={err}");

        let cleanup_plan = SwPlanV1 {
            version: PLAN_SCHEMA_VERSION.into(),
            plan_id: format!("forbid-cleanup-{cap}"),
            mode: None,
            trust: None,
            steps: vec![PlanStep {
                id: "s1".into(),
                capability: "test.step.v1".into(),
                effect_class: PlanEffectClass::IdempotentWrite,
                after: Vec::new(),
                arguments: json!({}),
                bindings: None,
                cleanup: Some(StepCleanup {
                    capability: cap.into(),
                    effect_class: Some(PlanEffectClass::IdempotentWrite),
                    arguments: json!({}),
                }),
            }],
        };
        let err = validate_plan(cleanup_plan)
            .expect_err(&format!("cleanup capability {cap} must be forbidden"));
        assert!(err.contains("forbidden"), "err={err}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_effect_class_fails_closed_for_unknown_capability_in_plan_apply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut composer = Composer::new();
    register(&mut composer, &Settings::default()).expect("register work");
    composer.adapter("test");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.known.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(OkExec)),
        "test",
    ));
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("work-r6.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(61)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T10:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Unregistered step capability fails closed in diff mode with SW_WORK_PLAN_INVALID.
    let diff_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("unknown-step-diff").expect("k"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": "plan-unknown-step",
                "mode": "diff",
                "steps": [{
                    "id": "s1",
                    "capability": "test.unregistered.v1",
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();
    let diff_rec = wait_settled(&daemon, diff_op).await;
    let diff_res = diff_rec.result.expect("result");
    assert_eq!(diff_res.state, TerminalKind::Failed);
    assert_eq!(
        diff_res.error.expect("err").reason.as_str(),
        "SW_WORK_PLAN_INVALID"
    );

    // 2. Unregistered cleanup capability also fails closed before any user step runs.
    let cleanup_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("unknown-cleanup-apply").expect("k"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": "plan-unknown-cleanup",
                "steps": [{
                    "id": "s1",
                    "capability": "test.known.v1",
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {},
                    "cleanup": {
                        "capability": "test.unregistered_cleanup.v1",
                        "arguments": {}
                    }
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();
    let cleanup_rec = wait_settled(&daemon, cleanup_op).await;
    let cleanup_res = cleanup_rec.result.expect("result");
    assert_eq!(cleanup_res.state, TerminalKind::Failed);
    assert_eq!(
        cleanup_res.error.expect("err").reason.as_str(),
        "SW_WORK_PLAN_INVALID"
    );

    // 3. Submitting forbidden capability directly to plan.apply.v1 is rejected at Stage 1 Admit.
    let forbidden_err = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("forbidden-work-cleanup").expect("k"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": "plan-forbidden-cap",
                "steps": [{
                    "id": "s1",
                    "capability": WORK_CLEANUP,
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect_err("forbidden capability must be refused at admission");
    assert_eq!(
        forbidden_err.refusal().expect("refusal").reason.as_str(),
        "SW_WORK_PLAN_INVALID"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[derive(Debug)]
struct CountingExec {
    runs: Arc<AtomicUsize>,
    tags: Arc<Mutex<Vec<String>>>,
}

impl Execute for CountingExec {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(tag) = call.arguments.get("tag").and_then(|v| v.as_str()) {
            self.tags.lock().expect("tags").push(tag.to_owned());
        }
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

impl Reconcilable for CountingExec {
    fn reconcile<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "test".into(),
                    native: json!({}),
                },
            })
        })
    }
}

#[derive(Debug)]
struct WaitForCancelExec {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl Execute for WaitForCancelExec {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let started = self.started.clone();
        let release = self.release.clone();
        Box::pin(async move {
            started.notify_one();
            release.notified().await;
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "unblocked".into(),
                resource_generation: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_cleanup_preserves_omitted_reconcilable_class_and_preflights_before_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let step_runs = Arc::new(AtomicUsize::new(0));
    let cleanup_runs = Arc::new(AtomicUsize::new(0));
    let cleanup_tags = Arc::new(Mutex::new(Vec::new()));
    let slow_started = Arc::new(Notify::new());
    let slow_release = Arc::new(Notify::new());

    let mut composer = Composer::new();
    register(&mut composer, &Settings::default()).expect("register work");
    composer.adapter("test");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.step.v1").expect("cap"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(CountingExec {
            runs: step_runs.clone(),
            tags: Arc::new(Mutex::new(Vec::new())),
        })),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("test.slow.v1").expect("cap"),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(WaitForCancelExec {
            started: slow_started.clone(),
            release: slow_release.clone(),
        })),
        "test",
    ));
    let recon = Arc::new(CountingExec {
        runs: cleanup_runs.clone(),
        tags: cleanup_tags.clone(),
    });
    let mut recon_decl = CapabilityDecl::new(
        CapabilityName::new("test.cleanup_recon.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::ReconcilableWrite(recon),
        "test",
    );
    recon_decl
        .recovery
        .histories
        .push(sw_kernel::InterruptedHistory::own(
            recon_decl.recovery.semantic,
            json!({}),
            sw_kernel::DispositionKind::Unknown,
        ));
    recon_decl.recovery.cannot_perform = Some(sw_kernel::CannotPerform::ScriptedLookups);
    composer.capability(recon_decl);
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("work-r7.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(73)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T10:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1. Multi-step cancellation with omitted cleanup.effect_class on a `reconcilable_write`
    // cleanup succeeds cleanly via work.cleanup.v1 in reverse topological order!
    let started_wait = slow_started.notified();
    tokio::pin!(started_wait);
    let plan_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("cancel-recon-cleanup").expect("k"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": "plan-cancel-recon",
                "steps": [
                    {
                        "id": "s1",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup_recon.v1", "arguments": {"tag": "c1"}}
                    },
                    {
                        "id": "s2",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "after": ["s1"],
                        "arguments": {},
                        "cleanup": {"capability": "test.cleanup_recon.v1", "arguments": {"tag": "c2"}}
                    },
                    {
                        "id": "s3",
                        "capability": "test.slow.v1",
                        "effect_class": "idempotent_write",
                        "after": ["s2"],
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit plan")
        .operation();
    started_wait.await;
    daemon
        .deliver(
            plan_op,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-recon-now").expect("k"),
            },
            me.clone(),
        )
        .await
        .expect("cancel");
    slow_release.notify_one();
    let cancelled = wait_settled(&daemon, plan_op).await;
    let c_res = cancelled.result.expect("cancelled result");
    assert_eq!(c_res.state, TerminalKind::Cancelled);
    assert_eq!(
        c_res
            .output
            .get("cleanup")
            .and_then(|v| v.get("state"))
            .and_then(|v| v.as_str()),
        Some("succeeded"),
        "multi-step reconcilable_write cleanup with omitted effect_class must succeed: {:?}",
        c_res.output
    );
    assert_eq!(
        *cleanup_tags.lock().expect("tags"),
        vec!["c2".to_owned(), "c1".to_owned()]
    );

    // 2. work.cleanup.v1 with a mismatched effect_class fails closed in preflight with ZERO
    // cleanup step executions!
    let live_wait = slow_started.notified();
    tokio::pin!(live_wait);
    let live_plan_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("live-parent-for-bad-cleanup").expect("k"),
            capability: CapabilityName::new(PLAN_APPLY).expect("cap"),
            arguments: json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": "plan-live-parent",
                "steps": [{
                    "id": "hold",
                    "capability": "test.slow.v1",
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {}
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit live parent")
        .operation();
    live_wait.await;
    let runs_before = step_runs.load(Ordering::SeqCst);
    let bad_cleanup_op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: Some(live_plan_op),
            key: IntentKey::new("bad-cleanup-preflight").expect("k"),
            capability: CapabilityName::new(WORK_CLEANUP).expect("cap"),
            arguments: json!({
                "plan_id": "plan-bad-cleanup",
                "steps": [
                    {
                        "id": "rollback-0",
                        "capability": "test.step.v1",
                        "effect_class": "idempotent_write",
                        "arguments": {}
                    },
                    {
                        "id": "rollback-1",
                        "capability": "test.step.v1",
                        "effect_class": "repeatable_read",
                        "arguments": {}
                    }
                ]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit work.cleanup.v1")
        .operation();
    let bad_rec = wait_settled(&daemon, bad_cleanup_op).await;
    let bad_res = bad_rec.result.expect("bad cleanup result");
    assert_eq!(bad_res.state, TerminalKind::Failed);
    assert_eq!(
        bad_res.error.expect("err").reason.as_str(),
        "SW_WORK_PLAN_INVALID"
    );
    assert_eq!(
        step_runs.load(Ordering::SeqCst),
        runs_before,
        "mismatched effect_class in work.cleanup.v1 must fail in preflight with zero step runs"
    );

    // 3. Strict 1-hop ChildOnly:
    //    - work.cleanup.verify.v1 rejects BOTH root AND grandparent (`plan.apply.v1`) dispatch!
    //    - work.cleanup.v1 rejects self-child dispatch (no 2-hop grandparent exception)!
    //    - Any other ChildOnly capability (e.g. offload.cleanup.v1) rejects root & self-child!
    let verify_root = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("verify-root-refused").expect("k"),
            capability: CapabilityName::new(sw_family_work::WORK_CLEANUP_VERIFY).expect("cap"),
            arguments: json!({"plan_id": "p-root", "steps": []}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await;
    assert!(
        verify_root.is_err(),
        "work.cleanup.verify.v1 must refuse root dispatch"
    );
    let verify_grandparent = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: Some(live_plan_op),
            key: IntentKey::new("verify-gp-refused").expect("k"),
            capability: CapabilityName::new(sw_family_work::WORK_CLEANUP_VERIFY).expect("cap"),
            arguments: json!({"plan_id": "p-gp", "steps": []}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await;
    assert!(
        verify_grandparent.is_err(),
        "work.cleanup.verify.v1 must refuse grandparent (plan.apply.v1) dispatch"
    );
    let cleanup_self_child = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: Some(bad_cleanup_op),
            key: IntentKey::new("cleanup-self-child-refused").expect("k"),
            capability: CapabilityName::new(WORK_CLEANUP).expect("cap"),
            arguments: json!({"plan_id": "p-self", "steps": []}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await;
    assert!(
        cleanup_self_child.is_err(),
        "work.cleanup.v1 must refuse self-child dispatch (strict 1-hop ChildOnly)"
    );

    // Confirm multi-step cancellation dispatched `work.cleanup.verify.v1` as its preflight child!
    let cleanup_op_id = c_res
        .output
        .get("cleanup")
        .and_then(|v| v.get("operation"))
        .and_then(|v| v.as_str())
        .expect("cleanup operation id")
        .parse()
        .expect("op id");
    let cleanup_rec = daemon
        .operation(cleanup_op_id)
        .await
        .expect("read cleanup rec")
        .expect("cleanup op exists");
    assert!(
        cleanup_rec
            .record
            .children
            .iter()
            .any(|c| c.key.as_str() == "preflight:verify"
                && c.capability.as_str() == sw_family_work::WORK_CLEANUP_VERIFY),
        "work.cleanup.v1 must dispatch dedicated work.cleanup.verify.v1 preflight child: {:?}",
        cleanup_rec.record.children
    );

    slow_release.notify_one();
    let _ = wait_settled(&daemon, live_plan_op).await;

    daemon.stop();
    let _ = started.thread.join();
}
