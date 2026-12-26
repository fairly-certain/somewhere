//! The predicate's text and evaluation, and the router's first fold, alert and quiet
//! repeat.

use std::sync::Arc;

use jiff::SignedDuration;

use super::*;

impl Router {
    pub(crate) fn result(
        &mut self,
        operation: crate::id::OperationId,
        capability: &CapabilityName,
        result: &ResultRecorded,
        rows: &dyn Fn(&str) -> Vec<Value>,
        at: Timestamp,
    ) {
        self.result_in_context(
            operation,
            &ContextId::default(),
            capability,
            result,
            rows,
            at,
        );
    }

    fn view(
        &self,
        cursor: Cursor,
        budget: Budget,
        offset: usize,
        arguments: &BTreeMap<String, String>,
        now: Timestamp,
    ) -> Result<ViewPage, Refusal> {
        self.view_in_context(
            cursor,
            budget,
            offset,
            arguments,
            &ContextId::default(),
            now,
        )
    }

    fn packet_held(
        &self,
        cursor: Cursor,
        now: Timestamp,
    ) -> Result<(KeyedLatest<String, Value>, Vec<crate::fold::Coverage>), Refusal> {
        self.packet_held_in_context(cursor, &ContextId::default(), now)
    }
}

fn fields(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn finished() -> Predicate {
    Predicate(vec![
        Clause::Exists(Side::Previous),
        Clause::is_in(Side::Previous, "status", &["created", "pending", "running"]),
        Clause::is_in(Side::Current, "status", &["success", "failed"]),
    ])
}

#[test]
fn a_predicate_prints_the_fixtures_alert_when_and_a_first_fold_never_alerts() {
    assert_eq!(
        finished().to_string(),
        "previous != nil and previous.status in [created, pending, running] and current.status in [success, failed]"
    );
    let running = fields(json!({"status": "running"}));
    let success = fields(json!({"status": "success"}));
    assert!(finished().alerts(Some(&running), &success));
    assert!(
        !finished().alerts(None, &success),
        "a first fold never alerts"
    );
    assert!(!finished().alerts(Some(&success), &success));
    let quick = Predicate(vec![
        Clause::not(Side::Current, "ended_by", "cancel"),
        Clause::Any(vec![
            Clause::not(Side::Current, "state", "succeeded"),
            Clause::AtLeast {
                side: Side::Current,
                field: "duration_seconds".into(),
                number: 30.0,
            },
        ]),
    ]);
    assert_eq!(
        quick.to_string(),
        "current.ended_by != cancel and (current.state != succeeded or current.duration_seconds >= 30)"
    );
    let previous = fields(json!({"state": "running"}));
    let slow = fields(json!({"state": "succeeded", "duration_seconds": 45, "ended_by": "run"}));
    let fast = fields(json!({"state": "succeeded", "duration_seconds": 3, "ended_by": "run"}));
    let cancelled = fields(json!({"state": "cancelled", "ended_by": "cancel"}));
    assert!(quick.alerts(Some(&previous), &slow));
    assert!(!quick.alerts(Some(&previous), &fast));
    assert!(!quick.alerts(Some(&previous), &cancelled));
}

#[test]
fn the_router_alerts_once_per_subject_and_keeps_its_alert_time() {
    let mut router = Router::new(vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: Some(Arc::new(|f| {
            format!("{} ended {}.", f["pipeline"], text(&f["status"]))
        })),
        retain: None,
    }])
    .unwrap();
    let op: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let capability = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let read = |status: &str| ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(
            json!({"pipelines": [{"project": "p", "pipeline": 4, "ref": "INT-1", "status": status, "url": status}]}),
        ),
    };
    let rows = |result: &ResultRecorded| {
        let output = Value::Object(result.output.clone());
        move |pointer: &str| {
            output
                .pointer(pointer)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        }
    };
    let cursor = Cursor {
        authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
        epoch: crate::cursor::Epoch::FIRST,
        seq: crate::cursor::Seq::new(1),
    };
    for (s, status) in [(0, "running"), (60, "success"), (120, "success")] {
        let result = read(status);
        router.result(op, &capability, &result, &rows(&result), at(s));
    }
    let page = router
        .view(cursor, Budget::default(), 0, &BTreeMap::new(), at(130))
        .unwrap();
    assert_eq!(page.rows.len(), 1);
    let row = &page.rows[0];
    assert_eq!(row["alert"], true);
    assert_eq!(
        row["alerted_at"],
        json!(at(60)),
        "the alert keeps the time it first changed"
    );
    assert_eq!(row["previous"]["status"], "running");
    assert_eq!(row["message"], "4 ended success.");
    assert_eq!(row["refetch"]["view"], "operation");
    assert!(
        row["current"].get("url").is_none(),
        "a field no rule reads is not kept"
    );
    assert_eq!(page.arguments, None);
}

fn pipeline_router(retain: Option<SignedDuration>) -> Router {
    Router::new(vec![NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: vec!["ref".into()],
        show: Vec::new(),
        refetch: None,
        message: None,
        retain,
    }])
    .unwrap()
}

fn test_cursor() -> Cursor {
    Cursor {
        authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
        epoch: crate::cursor::Epoch::FIRST,
        seq: crate::cursor::Seq::new(1),
    }
}

fn fold_pipelines(router: &mut Router, items: &[(u32, &str)], at: Timestamp) {
    let op: crate::id::OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let capability = CapabilityName::new("gitlab.pipelines.observe.v1").unwrap();
    let pipelines: Vec<Value> = items
        .iter()
        .map(|(id, status)| json!({"project": "p", "pipeline": id, "ref": "INT-1", "status": status}))
        .collect();
    let result = ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: fields(json!({"pipelines": pipelines})),
    };
    let output = Value::Object(result.output.clone());
    let rows = move |pointer: &str| {
        output
            .pointer(pointer)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    router.result(op, &capability, &result, &rows, at);
}

fn subjects(page: &ViewPage) -> Vec<String> {
    page.rows
        .iter()
        .map(|row| row["subject"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
fn notifications_view_supports_oldest_and_newest_order() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();

    // Empty view works for omitted, oldest, and newest.
    for args in [
        BTreeMap::new(),
        BTreeMap::from([("order".into(), "oldest".into())]),
        BTreeMap::from([("order".into(), "newest".into())]),
    ] {
        let page = router
            .view(cursor, Budget::default(), 0, &args, at(0))
            .unwrap();
        assert!(page.rows.is_empty());
    }

    // Three subjects seen at distinct times: 1 (t=0), 2 (t=10), 3 (t=20).
    fold_pipelines(&mut router, &[(1, "running")], at(0));
    fold_pipelines(&mut router, &[(1, "running"), (2, "running")], at(10));
    fold_pipelines(
        &mut router,
        &[(1, "running"), (2, "running"), (3, "running")],
        at(20),
    );

    let default_page = router
        .view(cursor, Budget::default(), 0, &BTreeMap::new(), at(25))
        .unwrap();
    let oldest_page = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "oldest".into())]),
            at(25),
        )
        .unwrap();
    let newest_page = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "newest".into())]),
            at(25),
        )
        .unwrap();

    assert_eq!(
        subjects(&default_page),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:3",
        ]
    );
    assert_eq!(default_page.arguments, None);
    assert_eq!(subjects(&oldest_page), subjects(&default_page));
    assert_eq!(oldest_page.arguments, Some(json!({"order": "oldest"})));
    assert_eq!(
        subjects(&newest_page),
        vec![
            "gitlab:p:pipeline:3",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:1",
        ]
    );
    assert_eq!(newest_page.arguments, Some(json!({"order": "newest"})));

    // Subject 1 changes/alerts at t=40 (after 2 and 3): `newest` orders by latest change time
    // while `oldest` keeps first-seen order for backwards compatibility.
    fold_pipelines(
        &mut router,
        &[(1, "success"), (2, "running"), (3, "running")],
        at(40),
    );
    // An identical re-read at t=50 updates `observed_at` but not `changed_at`, so `newest`
    // stays stable.
    fold_pipelines(
        &mut router,
        &[(1, "success"), (2, "running"), (3, "running")],
        at(50),
    );

    let newest_after_alert = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "newest".into())]),
            at(55),
        )
        .unwrap();
    assert_eq!(
        subjects(&newest_after_alert),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:3",
            "gitlab:p:pipeline:2",
        ],
        "newest places the most recently changed/alerted subject first"
    );
    let oldest_after_alert = router
        .view(
            cursor,
            Budget::default(),
            0,
            &BTreeMap::from([("order".into(), "oldest".into())]),
            at(55),
        )
        .unwrap();
    assert_eq!(
        subjects(&oldest_after_alert),
        vec![
            "gitlab:p:pipeline:1",
            "gitlab:p:pipeline:2",
            "gitlab:p:pipeline:3",
        ],
        "oldest preserves existing first-seen order"
    );
}

#[test]
fn notifications_newest_breaks_equal_timestamp_ties_and_paginates_in_order() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();

    // All three seen in one read at the same timestamp.
    fold_pipelines(
        &mut router,
        &[(10, "running"), (20, "running"), (30, "running")],
        at(0),
    );
    let newest_args = BTreeMap::from([("order".into(), "newest".into())]);
    let all_newest = router
        .view(cursor, Budget::default(), 0, &newest_args, at(5))
        .unwrap();
    assert_eq!(
        subjects(&all_newest),
        vec![
            "gitlab:p:pipeline:30",
            "gitlab:p:pipeline:20",
            "gitlab:p:pipeline:10",
        ]
    );

    // Budget pagination follows the requested newest-first order across pages.
    let budget = Budget {
        rows: Some(1),
        bytes: None,
    };
    let page0 = router.view(cursor, budget, 0, &newest_args, at(5)).unwrap();
    assert_eq!(subjects(&page0), vec!["gitlab:p:pipeline:30"]);
    let next0 = page0.omissions.continuation.expect("page 1 continuation");
    assert_eq!(next0.offset, 1);

    let page1 = router
        .view(cursor, budget, next0.offset, &newest_args, at(5))
        .unwrap();
    assert_eq!(subjects(&page1), vec!["gitlab:p:pipeline:20"]);
    let next1 = page1.omissions.continuation.expect("page 2 continuation");
    assert_eq!(next1.offset, 2);

    let page2 = router
        .view(cursor, budget, next1.offset, &newest_args, at(5))
        .unwrap();
    assert_eq!(subjects(&page2), vec!["gitlab:p:pipeline:10"]);
    assert_eq!(page2.omissions.continuation, None);
}

#[test]
fn notifications_view_refuses_invalid_order_values() {
    let router = pipeline_router(None);
    let at = "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap();
    let cursor = test_cursor();

    for bad in ["", "asc", "desc", "latest", "NEWEST", "oldest ", " newest"] {
        let args = BTreeMap::from([("order".into(), bad.into())]);
        let refusal = router
            .view(cursor, Budget::default(), 0, &args, at)
            .expect_err(&format!("invalid order {bad:?} must be refused"));
        assert_eq!(refusal.code, Code::Failed);
        assert_eq!(refusal.reason, reason::SW_ARGUMENTS_INVALID);
        assert!(
            refusal.message.contains("oldest") && refusal.message.contains("newest"),
            "refusal message should name valid orders: {}",
            refusal.message
        );
        let hint = refusal.hint.as_deref().expect("refusal carries a hint");
        assert!(
            hint.contains("sw://views/notifications?order=newest"),
            "hint should show valid notifications order usage: {hint}"
        );
    }
}

#[test]
fn packet_held_keeps_all_active_notifications_without_budget_truncation() {
    let mut router = pipeline_router(None);
    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let cursor = test_cursor();
    let initial: Vec<(u32, &str)> = (1..=64).map(|id| (id, "running")).collect();
    let finished_all: Vec<(u32, &str)> = (1..=64).map(|id| (id, "success")).collect();
    fold_pipelines(&mut router, &initial, at(0));
    fold_pipelines(&mut router, &finished_all, at(30));

    let (fold, coverage) = router.packet_held(cursor, at(40)).unwrap();
    let held = held_view(&fold, &coverage, at(40));
    assert_eq!(held.rows.len(), 64);
    assert!(held.rows.iter().all(|r| r.latest.current["alert"] == true));
}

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
fn failed_compaction_transaction_does_not_mutate_live_router() {
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    struct Dummy;
    impl Execute for Dummy {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Err(EffectError::new(
                    crate::error::Code::Failed,
                    crate::reason::SW_EFFECT_FAILED,
                    "unused",
                ))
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

    let make_registry = || {
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let mut b = RegistryBuilder::new(1);
        b.register(CapabilityDecl::new(
            CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Dummy)),
            "gitlab",
        ))
        .unwrap();
        b.build().unwrap()
    };
    let make_config = || KernelConfig {
        notifications: vec![NotificationRule {
            id: "pipeline-finished".into(),
            source: RuleSource::Capability(
                CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            ),
            key: "{project}:pipeline:{pipeline}".into(),
            rows: "/pipelines".into(),
            alert_when: finished(),
            keep: Vec::new(),
            show: Vec::new(),
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_secs(60)),
        }],
        own: crate::own::OwnSchedules {
            heartbeat: false,
            compaction: true,
        },
        ..KernelConfig::default()
    };

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rollback.db");
    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(42)),
        at(0),
    )
    .unwrap();
    let compact_op = kernel
        .core
        .records
        .values()
        .find(|r| r.capability.as_str() == crate::compact::CAPABILITY)
        .map(|r| r.id)
        .expect("compaction operation must exist");

    let sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("p1").unwrap(),
                capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(0),
        )
        .unwrap();
    let req = kernel
        .step(at(0))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == sub.operation())
        .unwrap();
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output:
                        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]})
                            .as_object()
                            .cloned()
                            .unwrap(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            at(0),
        )
        .unwrap();
    assert_eq!(kernel.core.router.as_ref().unwrap().fold.len(), 1);

    // Trigger compaction due at t=120 (row from t=0 has expired past 60s retain), then abort
    // the transaction before commit: live `core.router` MUST NOT be mutated!
    let trigger = crate::entry::NewEntry::new(
        compact_op,
        at(120),
        crate::entry::Body::Admitted(crate::entry::Admitted::Trigger {
            key: None,
            subject: crate::state::WaitSubject::OperationTrigger(compact_op),
        }),
    )
    .unwrap();
    kernel.append_for_test(vec![trigger]).unwrap();
    let err = kernel.transact_for_test::<()>(|core, tx| {
        let _ = crate::own::compact(core, tx, compact_op, at(120))?;
        Err(crate::kernel::Abort::Refused(Box::new(
            crate::error::Refusal::new(
                crate::error::Code::Failed,
                crate::reason::SW_EFFECT_FAILED,
                "forced rollback after own::compact",
            ),
        )))
    });
    assert!(err.is_err(), "transaction must roll back");
    assert_eq!(
        kernel.core.router.as_ref().unwrap().fold.len(),
        1,
        "aborted compaction must leave live router untouched"
    );

    // Re-running compaction with a clean commit prunes the expired row from live `core.router`.
    let _ = kernel
        .transact_for_test(|core, tx| crate::own::compact(core, tx, compact_op, at(120)))
        .unwrap();
    assert_eq!(
        kernel.core.router.as_ref().unwrap().fold.len(),
        0,
        "committed compaction must prune expired router rows"
    );
}

#[test]
fn long_running_write_preserves_accepted_row_across_prune_and_alerts_on_settlement() {
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, ViewRequest};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    struct Noop;
    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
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

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("long-write.db");
    let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("machines.deploy.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(Noop)),
            "test",
        ))
        .unwrap();
    let registry = builder.build().unwrap();
    let policy = Policy {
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
    };
    let config = KernelConfig {
        notifications: vec![NotificationRule {
            id: "operation-settled".into(),
            source: RuleSource::Operations,
            key: "operation:{id}".into(),
            rows: String::new(),
            alert_when: Predicate(vec![
                Clause::Exists(Side::Previous),
                Clause::is_in(
                    Side::Previous,
                    "state",
                    &["accepted", "running", "waiting", "completing"],
                ),
                Clause::is_in(
                    Side::Current,
                    "state",
                    &[
                        "succeeded",
                        "failed",
                        "cancelled",
                        "faulted",
                        "outcome_unknown",
                    ],
                ),
            ]),
            keep: vec!["state".into()],
            show: vec!["state".into()],
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_hours(24)),
        }],
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy,
        config,
        Box::new(RngIds::seeded(77)),
        at(0),
    )
    .unwrap();

    // Start long-running write at t=0; dispatch it so it remains running.
    let long_sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("long-write").unwrap(),
                capability: CapabilityName::new("machines.deploy.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(0),
        )
        .unwrap();
    let long_op = long_sub.operation();
    let long_req = kernel
        .step(at(0))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == long_op)
        .expect("long write dispatched");

    // 26 hours later, another write submits and settles, triggering notification pruning.
    let other_sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("other-write").unwrap(),
                capability: CapabilityName::new("machines.deploy.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(26 * 3600),
        )
        .unwrap();
    let other_op = other_sub.operation();
    let other_req = kernel
        .step(at(26 * 3600))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == other_op)
        .expect("other write dispatched");
    kernel
        .effect_done(
            EffectDone {
                attempt: other_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            at(26 * 3600 + 60),
        )
        .unwrap();

    assert!(
        kernel
            .core
            .router
            .as_ref()
            .unwrap()
            .fold
            .get(&format!("operation:{long_op}"))
            .is_some(),
        "in-flight accepted write must not expire before settlement"
    );

    // 30 hours later, the long-running write fails: its `previous` (`accepted`) must still
    // be intact so the settlement alert fires.
    kernel
        .effect_done(
            EffectDone {
                attempt: long_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::Failed,
                    crate::reason::Reason::new("TEST_BOOM"),
                    "boom",
                ))),
            },
            at(30 * 3600),
        )
        .unwrap();

    let page = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(30 * 3600 + 1),
        )
        .unwrap();
    let row = page
        .rows
        .iter()
        .find(|r| r["subject"] == format!("operation:{long_op}"))
        .expect("settled long-running write must appear in notifications");
    assert_eq!(row["alert"], true);
    assert_eq!(row["previous"]["state"], "accepted");
    assert_eq!(row["current"]["state"], "failed");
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

#[test]
fn raising_notification_rule_retain_changes_digest_and_refolds_from_log() {
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, ViewRequest};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    let r60 = pipeline_router(Some(SignedDuration::from_secs(60)));
    let r120 = pipeline_router(Some(SignedDuration::from_secs(120)));
    assert_ne!(
        r60.digest().unwrap(),
        r120.digest().unwrap(),
        "changing rule retain must change Router::digest()"
    );

    struct Noop;
    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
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

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retain-refold.db");
    let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Noop)),
            "test",
        ))
        .unwrap();
    let registry = builder.build().unwrap();
    let policy = Policy {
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
    };
    let rule_with_retain = |secs: i64| NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: Vec::new(),
        show: Vec::new(),
        refetch: None,
        message: None,
        retain: Some(SignedDuration::from_secs(secs)),
    };
    let config = KernelConfig {
        notifications: vec![rule_with_retain(60)],
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy,
        config,
        Box::new(RngIds::seeded(91)),
        at(0),
    )
    .unwrap();
    let run_read = |kernel: &mut Kernel, key: &str, status: &str, now: Timestamp| {
        let sub = kernel
            .submit(
                Intent {
                    principal: "person@test".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(key).unwrap(),
                    capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
                },
                now,
            )
            .unwrap();
        let req = kernel
            .step(now)
            .unwrap()
            .effects
            .into_iter()
            .find(|r| r.attempt.operation == sub.operation())
            .expect("dispatched");
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: fields(
                            json!({"pipelines": [{"project": "p", "pipeline": 1, "status": status}]}),
                        ),
                        summary: "ok".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .unwrap();
    };

    // Under 60s retain, observations at t=0 (`running`) and t=90 (`success`) lose the
    // transition because t=0 expired before t=90 folded.
    run_read(&mut kernel, "r1", "running", at(0));
    run_read(&mut kernel, "r2", "success", at(90));
    let before = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(90),
        )
        .unwrap();
    assert_eq!(before.rows[0]["alert"], false);

    // Raising retain to 120s must refold from the log so the live alert is restored to
    // match fresh replay.
    kernel
        .upsert_notification_rules(vec![rule_with_retain(120)])
        .unwrap();
    let after = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(90),
        )
        .unwrap();
    assert_eq!(after.rows[0]["alert"], true);
    assert_eq!(after.rows[0]["previous"]["status"], "running");
}
