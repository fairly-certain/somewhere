//! Expiry pruning, deterministic reopen pruning, and empty-source bounding tests for
//! notifications.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use super::tests::{fields, finished, pipeline_router, test_cursor};
use super::*;
use crate::context::ContextId;
use crate::entry::ResultRecorded;
use crate::fold::Budget;
use crate::principal::CapabilityName;
use crate::state::TerminalKind;

#[test]
fn prune_expired_removes_expired_rows_across_contexts_and_keeps_live_previous() {
    let mut router = pipeline_router(Some(SignedDuration::from_secs(60)));
    let capability = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let other_ctx: ContextId = "ctx-b".parse().unwrap();
    let op1: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S1".parse().unwrap();
    let op2: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S2".parse().unwrap();
    let op3: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S3".parse().unwrap();
    let op4: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S4".parse().unwrap();
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let read = |id: u32, status: &str| ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(json!({"pipelines": [{"project": "p", "pipeline": id, "status": status}]})),
    };
    let rows_fn = |result: &ResultRecorded| {
        let output = Value::Object(result.output.clone());
        move |pointer: &str| {
            output
                .pointer(pointer)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        }
    };

    // Default context: expired op1 (t=0), live op2 transitioning running->success (t=30, t=40).
    let r1 = read(1, "running");
    router.result_in_context(
        op1,
        &ContextId::default(),
        &capability,
        &r1,
        &rows_fn(&r1),
        at(0),
    );
    let r2a = read(2, "running");
    router.result_in_context(
        op2,
        &ContextId::default(),
        &capability,
        &r2a,
        &rows_fn(&r2a),
        at(30),
    );
    let r2b = read(2, "success");
    router.result_in_context(
        op2,
        &ContextId::default(),
        &capability,
        &r2b,
        &rows_fn(&r2b),
        at(40),
    );

    // Non-default context: expired op3 (t=0), live op4 transitioning running->success (t=35, t=45).
    let r3 = read(3, "running");
    router.result_in_context(op3, &other_ctx, &capability, &r3, &rows_fn(&r3), at(0));
    let r4a = read(4, "running");
    router.result_in_context(op4, &other_ctx, &capability, &r4a, &rows_fn(&r4a), at(35));
    let r4b = read(4, "success");
    router.result_in_context(op4, &other_ctx, &capability, &r4b, &rows_fn(&r4b), at(45));

    // Folding a new read at t=70 prunes both contexts before applying (age 70 > 60).
    let r5 = read(5, "running");
    router.result_in_context(
        op2,
        &ContextId::default(),
        &capability,
        &r5,
        &rows_fn(&r5),
        at(70),
    );
    assert!(
        router.fold.get(&"gitlab:p:pipeline:1".to_owned()).is_none(),
        "expired default row must be pruned"
    );
    assert!(
        router
            .fold_for(&other_ctx)
            .unwrap()
            .get(&"gitlab:p:pipeline:3".to_owned())
            .is_none(),
        "expired non-default context row must be pruned"
    );
    // Live row in non-default context keeps its previous value intact.
    let live_ctx_row = router
        .fold_for(&other_ctx)
        .unwrap()
        .get(&"gitlab:p:pipeline:4".to_owned())
        .expect("live non-default row kept");
    assert!(
        live_ctx_row.previous.is_some(),
        "previous must not be cleared"
    );
    // Empty expired sources are retired.
    let default_cov = router.fold.coverage(at(70));
    assert!(default_cov.iter().all(|c| c.source != op1.to_string()));
    let other_cov = router.fold_for(&other_ctx).unwrap().coverage(at(70));
    assert!(other_cov.iter().all(|c| c.source != op3.to_string()));

    // Verify alert still fires on live row with preserved `previous`.
    let page = router
        .view_in_context(
            test_cursor(),
            Budget::default(),
            0,
            &BTreeMap::new(),
            &other_ctx,
            at(70),
        )
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["subject"], "gitlab:p:pipeline:4");
    assert_eq!(page.rows[0]["alert"], true);
    assert_eq!(page.rows[0]["previous"]["status"], "running");
}

#[test]
fn expired_notifications_prune_deterministically_on_reopen_and_match_log() {
    use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, ViewRequest};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    struct Scripted(std::sync::Mutex<Vec<Value>>);
    impl Execute for Scripted {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let next = self
                .0
                .lock()
                .unwrap()
                .drain(..1)
                .next()
                .unwrap_or_else(|| json!({"pipelines": []}));
            Box::pin(async move {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: next.as_object().cloned().unwrap_or_default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let allow_all = || {
        Policy {
        layers: vec![
            Layer::shipped("test").unwrap(),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow, when: {principal: '*', action: '*'}, effect: allow}\n",
            )
            .unwrap(),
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
        .unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    }
    };

    let make_registry = |outputs: Vec<Value>| {
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                schema.clone(),
                schema.clone(),
                Effect::RepeatableRead(Arc::new(Scripted(std::sync::Mutex::new(outputs)))),
                "test",
            ))
            .unwrap();
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new("other.tick.v1").unwrap(),
                schema.clone(),
                schema,
                Effect::RepeatableRead(Arc::new(Scripted(std::sync::Mutex::new(vec![])))),
                "test",
            ))
            .unwrap();
        builder.build().unwrap()
    };

    let make_config = || KernelConfig {
        notifications: vec![NotificationRule {
            id: "pipeline-finished".into(),
            source: RuleSource::Capability(
                CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            ),
            key: "gitlab:{project}:pipeline:{pipeline}".into(),
            rows: "/pipelines".into(),
            alert_when: finished(),
            keep: Vec::new(),
            show: Vec::new(),
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_secs(60)),
        }],
        ..KernelConfig::default()
    };

    let run_read = |kernel: &mut Kernel, cap: &str, key: &str, output: Value, now: Timestamp| {
        let sub = kernel
            .submit(
                Intent {
                    principal: "person@test".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(key).unwrap(),
                    capability: CapabilityName::new(cap).unwrap(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                now,
            )
            .unwrap();
        let step = kernel.step(now).unwrap();
        let req = step
            .effects
            .into_iter()
            .find(|r| r.attempt.operation == sub.operation())
            .expect("effect dispatched");
        kernel
            .effect_done(
                crate::effect::EffectDone {
                    attempt: req.attempt,
                    outcome: crate::effect::EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: output.as_object().cloned().unwrap_or_default(),
                        summary: "ok".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .unwrap();
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(vec![]),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(1)),
        at(0),
    )
    .unwrap();
    // Row `1` at t=0 (expires after t=60).
    run_read(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "r1",
        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]}),
        at(0),
    );
    // Row `2` at t=50 then updated at t=55 (has `previous`, stays live at t=100).
    run_read(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "r2",
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "running"}]}),
        at(50),
    );
    run_read(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "r3",
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "success"}]}),
        at(55),
    );
    // Advance committed `last_entry_at` to t=100 via an unrelated intent without folding notifications.
    let _ = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("tick").unwrap(),
                capability: CapabilityName::new("other.tick.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(100),
        )
        .unwrap();
    drop(kernel);

    // Reopen much later (wall-clock t=1000): pruning must use replayed_last_at (t=100), NOT t=1000.
    let reopened = Kernel::open(
        &path,
        make_registry(vec![]),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(2)),
        at(1000),
    )
    .unwrap()
    .0;
    let page = reopened
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(100),
        )
        .unwrap();
    assert_eq!(
        page.rows.len(),
        1,
        "only pipeline 2 should survive t=100 prune"
    );
    assert_eq!(page.rows[0]["subject"], "gitlab:p:pipeline:2");
    assert_eq!(page.rows[0]["alert"], true);
    assert_eq!(page.rows[0]["previous"]["status"], "running");

    let saved_snapshot: i64 = reopened
        .store
        .reader()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM views WHERE name = 'notifications'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        saved_snapshot > 0,
        "reopen must persist updated notifications snapshot after pruning"
    );
    assert!(
        reopened.views_differing_from_the_log().unwrap().is_empty(),
        "reopened notifications view must match raw log"
    );
    drop(reopened);

    // Use a fresh database path so `eq_live` is the original live kernel (never reopened),
    // ensuring the oracle catches any divergence introduced by the very first reopen.
    let eq_live_path = dir.path().join("notify-eq-live.db");
    let mut eq_cfg = make_config();
    eq_cfg.own.compaction = true;
    let (mut eq_live, _) = Kernel::open(
        &eq_live_path,
        make_registry(vec![]),
        allow_all(),
        eq_cfg,
        Box::new(RngIds::seeded(3)),
        at(0),
    )
    .unwrap();
    run_read(
        &mut eq_live,
        "gitlab.pipelines.observe.v1",
        "eq-r1",
        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]}),
        at(0),
    );
    run_read(
        &mut eq_live,
        "gitlab.pipelines.observe.v1",
        "eq-r2",
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "running"}]}),
        at(50),
    );
    run_read(
        &mut eq_live,
        "gitlab.pipelines.observe.v1",
        "eq-r3",
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "success"}]}),
        at(100),
    );
    assert_eq!(eq_live.core.router.as_ref().unwrap().fold.len(), 1);
    let through = eq_live.core.retention.last_seq;
    eq_live
        .transact_for_test(|core, tx| crate::snapshot::save_notifications(core, tx, through))
        .unwrap();
    let seed = std::cell::Cell::new(4u64);
    let eq_reopened = crate::wave7a_migration_tests::assert_views_match_snapshot_and_raw_log(
        &eq_live_path,
        eq_live,
        |p| {
            let s = seed.get();
            seed.set(s + 1);
            Kernel::open(
                p,
                make_registry(vec![]),
                allow_all(),
                make_config(),
                Box::new(RngIds::seeded(s)),
                at(100),
            )
            .unwrap()
            .0
        },
    );
    assert_eq!(eq_reopened.core.router.as_ref().unwrap().fold.len(), 1);
}

#[test]
fn empty_and_superseded_notification_sources_are_bounded_on_prune() {
    use crate::id::{IdSource, OperationId, RngIds};

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let mut ids = RngIds::seeded(88);
    let mut router = pipeline_router(Some(SignedDuration::from_secs(60)));
    let cap = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let empty = ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(json!({"pipelines": []})),
    };
    let rows_fn = |ptr: &str| {
        Value::Object(empty.output.clone())
            .pointer(ptr)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    for i in 1..=150i64 {
        let op = OperationId::from_parts(at(i), ids.random());
        router.result_in_context(op, &ContextId::default(), &cap, &empty, &rows_fn, at(i));
    }
    let sources_after = router.fold.coverage(at(150)).len();
    assert!(
        sources_after <= MAX_NOTIFICATION_EMPTY_SOURCES + 2,
        "empty per-op sources must stay bounded, got {sources_after}"
    );
}
