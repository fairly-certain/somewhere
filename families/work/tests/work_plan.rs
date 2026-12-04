//! Unit tests for `forge-family-work` without naming any network or compute kind.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_claims::ClaimTypeRegistry;
use sw_compute::ManualClock;
use sw_conditions::{
    Carries, ConditionClause, DEFAULT_SCOPE, Offer, PlanResult, PlanStatus, REACH_V1,
};
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_family_work::{AllowAllAccess, OfferSource, StaticOffers};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, Intent, IntentKey, KernelConfig, OperationState, Principal, RngIds,
    TerminalKind, ViewRequest,
};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_plan_selects_offer_and_folds_plans_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-21T12:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    let offer = Offer {
        offer: "path-alpha.access.v1".into(),
        instance: "inst-alpha".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: vec!["tunnel-alpha".into()],
        inputs: BTreeMap::from([("guest".into(), "machine".into())]),
        requires: Vec::new(),
        establishes: vec![ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), "https".into()),
                ("dns".into(), "private".into()),
            ]),
        }],
        carries: Carries {
            protocols: vec!["https".into()],
            dns: vec!["private".into()],
        },
        owns: vec!["endpoint".into()],
        touches_unowned: Vec::new(),
        effects: vec!["establish".into(), "verify".into(), "release".into()],
    };
    let offers: Arc<dyn OfferSource> = Arc::new(StaticOffers(vec![offer]));
    sw_family_work::register(
        &mut composer,
        &sw_family_work::Settings {
            offers,
            access: Arc::new(AllowAllAccess),
            claim_types: Some(ClaimTypeRegistry::new()),
            ..sw_family_work::Settings::default()
        },
    )
    .expect("register work");

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(1)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    let accepted = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("work-plan-1").expect("key"),
            capability: CapabilityName::new(sw_family_work::PLAN).expect("cap"),
            arguments: json!({
                "subject": "res_subject1",
                "requirements": [{
                    "type": REACH_V1,
                    "arguments": {
                        "from": "res_subject1",
                        "service": "svc-1",
                        "protocol": "https",
                        "dns": "private"
                    }
                }]
            }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");

    let mut settled = None;
    for _ in 0..20_000 {
        if let Some(op) = daemon.operation(accepted.operation()).await.expect("op")
            && matches!(op.record.state, OperationState::Settled(_))
        {
            settled = Some(op);
            break;
        }
        tokio::task::yield_now().await;
    }
    let op = settled.expect("operation settled");
    assert!(
        matches!(&op.record.state, OperationState::Settled(t) if t.kind() == TerminalKind::Succeeded),
        "unexpected state: {:?}",
        op.record.state
    );
    let output = Value::Object(op.record.result.expect("result").output);
    let plan: PlanResult = serde_json::from_value(output["plans"][0].clone()).expect("plan");
    assert_eq!(plan.status, PlanStatus::Selected);
    assert_eq!(plan.selected.as_deref(), Some("path-alpha.access.v1"));

    let view = daemon
        .view(ViewRequest {
            view: sw_family_work::PLANS_VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("plans view");
    assert_eq!(view.rows.len(), 1);
    assert_eq!(view.rows[0]["current"]["subject"], json!("res_subject1"));
    assert_eq!(
        view.rows[0]["current"]["selected"],
        json!("path-alpha.access.v1")
    );
    started.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_work_start_continue_finish_succeeds_and_survives_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let clock = Arc::new(ManualClock::new(
        "2026-12-04T01:00:00Z".parse().expect("ts"),
    ));

    let open_stock = |clock: Arc<ManualClock>, seed: u64| {
        let mut composer = Composer::new();
        sw_family_work::register(&mut composer, &sw_family_work::Settings::default())
            .expect("register stock work family");
        let comp = composer.compose(1).expect("compose");
        driver::open(
            &comp,
            Open {
                path: &db_path,
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(seed)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open driver")
    };

    // 1. Start work with stock Settings::default() and no explicit recipe.
    let started1 = open_stock(clock.clone(), 101);
    let me1 = Principal::Daemon(started1.daemon.info().id);
    let start_op = started1
        .daemon
        .submit(Intent {
            principal: me1.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("stock-start-1").expect("key"),
            capability: CapabilityName::new(sw_family_work::START).expect("cap"),
            arguments: json!({"ticket": "INT-9120"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit work.start.v1")
        .operation();
    let mut start_state = None;
    for _ in 0..20_000 {
        if let Some(op) = started1.daemon.operation(start_op).await.expect("op")
            && let OperationState::Settled(t) = op.record.state
        {
            start_state = Some(t.kind());
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(start_state, Some(TerminalKind::Succeeded));

    // Explicit unknown recipe still refuses cleanly with SW_WORK_RECIPE_REQUIRED.
    let bad_op = started1
        .daemon
        .submit(Intent {
            principal: me1,
            delegation: None,
            parent: None,
            key: IntentKey::new("stock-bad-recipe").expect("key"),
            capability: CapabilityName::new(sw_family_work::START).expect("cap"),
            arguments: json!({"ticket": "INT-9121", "recipe": "does-not-exist"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit bad recipe")
        .operation();
    let mut bad_state = None;
    for _ in 0..20_000 {
        if let Some(op) = started1.daemon.operation(bad_op).await.expect("op")
            && let OperationState::Settled(t) = op.record.state
        {
            bad_state = Some(t.kind());
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(bad_state, Some(TerminalKind::Failed));
    started1.daemon.stop();
    let _ = started1.thread.join();

    // 2. Restart daemon with a brand-new empty WorkStore on the same SQLite store.db:
    //    work.continue.v1 and work.finish.v1 must rehydrate INT-9120 from the workspaces View!
    let started2 = open_stock(clock, 202);
    let me2 = Principal::Daemon(started2.daemon.info().id);
    for (cap, key) in [
        (sw_family_work::CONTINUE, "stock-continue-1"),
        (sw_family_work::FINISH, "stock-finish-1"),
    ] {
        let op_id = started2
            .daemon
            .submit(Intent {
                principal: me2.clone(),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).expect("key"),
                capability: CapabilityName::new(cap).expect("cap"),
                arguments: json!({"ticket": "INT-9120"}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            })
            .await
            .expect("submit")
            .operation();
        let mut term = None;
        for _ in 0..20_000 {
            if let Some(op) = started2.daemon.operation(op_id).await.expect("op")
                && let OperationState::Settled(t) = op.record.state
            {
                term = Some(t.kind());
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            term,
            Some(TerminalKind::Succeeded),
            "{cap} must succeed after restart"
        );
    }

    let ws_view = started2
        .daemon
        .view(ViewRequest {
            view: sw_family_work::WORKSPACES_VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("workspaces view");
    let finished_row = ws_view
        .rows
        .iter()
        .find(|r| r["current"]["ticket"] == "INT-9120")
        .expect("INT-9120 row in workspaces View");
    assert_eq!(finished_row["current"]["state"], json!("finished"));
    assert_eq!(
        finished_row["current"]["recipe"],
        json!(sw_family_work::DEFAULT_RECIPE_NAME)
    );
    started2.daemon.stop();
    let _ = started2.thread.join();

    // 3. Also verify file-backed WorkStore::open_durable round-trip.
    let store_path = dir.path().join("work-store.json");
    let persist = |p: &std::path::Path, bytes: &[u8]| {
        std::fs::write(p, bytes).expect("persist work store");
    };
    let store_a = sw_family_work::WorkStore::open_durable(&store_path, persist);
    let rec: sw_family_work::WorkRecord =
        serde_json::from_value(finished_row["current"].clone()).expect("work record");
    store_a.upsert(rec.clone());
    let store_b = sw_family_work::WorkStore::open_durable(&store_path, persist);
    assert_eq!(store_b.get("INT-9120"), Some(rec));
}
