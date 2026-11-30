//! Wave 1 R6 Item 4 regression test for `families/machines`:
//! `placements_daily_spend` paginates ALL pages of the `placements` View (> 256 rows)
//! and enforces `max_usd_per_day` across pages.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::{DailySpendTracker, ManualClock};
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, PersonAllowancePolicy, register_with_durability,
};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, KernelConfig, Principal, Receipt, RngIds, SchemaDoc, TerminalKind, ViewDecl,
};

use super::w1_r6_closures::{R6Provider, allow_all, default_settings, make_instance, run_op};

#[derive(Debug)]
struct SeedPlacements {
    bucket_key: String,
    rows: usize,
    tail_spend: u64,
}

impl Execute for SeedPlacements {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let mut items = Vec::with_capacity(self.rows);
        for i in 0..self.rows {
            let spend = if i + 1 == self.rows {
                json!({ &self.bucket_key: self.tail_spend })
            } else {
                json!({})
            };
            items.push(json!({
                "key": format!("inst-{i:04}"),
                "daily_spend_micro_usd": spend,
            }));
        }
        let mut output = Map::new();
        output.insert("rows".into(), Value::Array(items));
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "seeded placements".into(),
                resource_generation: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placements_view_multi_page_pagination_enforces_daily_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Arc::new(R6Provider::default());
    // $0.40/h over 15m default lease = $0.10 (100_000 micro-USD) per run.
    let mut composer = Composer::new();
    composer.instance(make_instance("payg1", provider.clone(), Some(0.40)));
    let seed_cap = CapabilityName::new("test.placements.seed.v1").expect("cap");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let me_person: Principal = "alice@work".parse().expect("principal");
    let bucket_key = format!("daily_spend:{me_person}:2026-11-28");
    let mut seed_decl = CapabilityDecl::new(
        seed_cap.clone(),
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(SeedPlacements {
            bucket_key,
            rows: 265, // > 256 rows -> requires page 2!
            tail_spend: 90_000,
        })),
        "test",
    );
    seed_decl.publishes = vec!["placements".into(), "operation".into()];
    composer.adapter("test");
    composer.capability(seed_decl);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "placements".into(),
            key: "/key".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        seed_cap,
        "/rows",
    ));
    register_with_durability(
        &mut composer,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            allowance: Some(PersonAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: Some(0.50),
                max_usd_per_day: Some(0.15), // $0.09 on page 2 + $0.10 run = $0.19 > $0.15!
                max_concurrent_sandboxes: None,
                max_lease_seconds: Some(900),
            }),
            daily_spend: Some(Arc::new(DailySpendTracker::open(None))),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("forged-multipage.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(203)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T10:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();

    let seeded = run_op(
        &daemon,
        &me_person,
        "seed-265-placements",
        "test.placements.seed.v1",
        json!({}),
        ContextId::default(),
    )
    .await;
    assert_eq!(seeded.result.expect("seed").state, TerminalKind::Succeeded);

    let created = run_op(
        &daemon,
        &me_person,
        "create-exceeds-page2-spend",
        sw_names::MACHINE_CREATE_V1,
        json!({"machine": "payg1/box-1", "instance": "payg1"}),
        ContextId::default(),
    )
    .await;
    let res = created.result.expect("create result");
    assert_eq!(
        res.state,
        TerminalKind::Failed,
        "page-2 placement spend ($0.09) + run ($0.10) must exceed $0.15 cap"
    );
    let child_id = created
        .children
        .iter()
        .find_map(|c| c.id)
        .expect("stage child id");
    let child_op = daemon
        .operation(child_id)
        .await
        .expect("child")
        .expect("rec");
    assert_eq!(
        child_op
            .record
            .result
            .expect("child res")
            .error
            .expect("child err")
            .reason
            .as_str(),
        "SW_MACHINE_ALLOWANCE",
        "child stage must refuse with SW_MACHINE_ALLOWANCE after paginating placements page 2"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_placements_view_fails_closed_with_allowance_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let provider = Arc::new(R6Provider::default());
    let mut composer = Composer::new();
    composer.instance(make_instance("payg1", provider, Some(0.40)));
    // Deliberately omit registering the `placements` View so page-0 returns SW_VIEW_UNKNOWN.
    register_with_durability(
        &mut composer,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            allowance: Some(PersonAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: Some(0.50),
                max_usd_per_day: Some(1.00),
                max_concurrent_sandboxes: None,
                max_lease_seconds: Some(900),
            }),
            daily_spend: Some(Arc::new(DailySpendTracker::open(None))),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("forged-missing-placements.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(204)),
            clock: Arc::new(ManualClock::new(
                "2026-11-28T10:00:00Z".parse().expect("ts"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me_person: Principal = "alice@work".parse().expect("principal");

    let created = run_op(
        &daemon,
        &me_person,
        "create-missing-placements-view",
        sw_names::MACHINE_CREATE_V1,
        json!({"machine": "payg1/box-1", "instance": "payg1"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        created.result.expect("create result").state,
        TerminalKind::Failed,
        "missing placements View MUST fail closed rather than treating daily placement spend as 0"
    );
    let child_id = created
        .children
        .iter()
        .find_map(|c| c.id)
        .expect("stage child id");
    let child_op = daemon
        .operation(child_id)
        .await
        .expect("child")
        .expect("rec");
    assert_eq!(
        child_op
            .record
            .result
            .expect("child res")
            .error
            .expect("child err")
            .reason
            .as_str(),
        "SW_MACHINE_ALLOWANCE"
    );

    daemon.stop();
    let _ = started.thread.join();
}
