//! Adaptive recurring-read intervals, zero-churn unchanged recurring-read skips, clock-gap
//! history, and on-demand view refresh targets.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::schedule::{
    MAX_ADAPTIVE_INTERVAL_SECS, MIN_ADAPTIVE_INTERVAL_SECS, NEXT_INTERVAL_SECS_KEY,
    NEXT_JITTER_SECS_KEY, UNCHANGED_KEY,
};
use sw_kernel::{
    Body, Budget, CapabilityDecl, CapabilityName, ClockGap, Completeness, CoverageStatus, Effect,
    EffectCall, EffectError, EffectFuture, Execute, FoldSpec, Freshness, Intent, IntentKey, Kernel,
    KernelConfig, OperationId, Principal, Rate, Receipt, Recurrence, RegistryBuilder, RngIds,
    SchemaDoc, SourceBudget, Submitted, ViewDecl, ViewRequest,
};

use crate::support::{RULES, block_on};

const INV_CAP: &str = "inventory.observe.v1";

#[derive(Debug, Clone)]
struct ReadPlan {
    machines: Vec<Value>,
    unchanged: bool,
    next_interval_secs: Option<u64>,
    next_jitter_secs: Option<u64>,
}

struct ScriptedInventory {
    plan: Mutex<ReadPlan>,
    reads: AtomicUsize,
}

impl ScriptedInventory {
    fn new(plan: ReadPlan) -> Arc<Self> {
        Arc::new(Self {
            plan: Mutex::new(plan),
            reads: AtomicUsize::new(0),
        })
    }

    fn set(&self, plan: ReadPlan) {
        *self.plan.lock().expect("plan") = plan;
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl Execute for ScriptedInventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let plan = self.plan.lock().expect("plan").clone();
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or("cloud")
            .to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("instance".into(), Value::String(instance.clone()));
            output.insert("machines".into(), Value::Array(plan.machines));
            output.insert(
                "coverage".into(),
                json!({"status": "checked", "complete": true}),
            );
            if plan.unchanged {
                output.insert(UNCHANGED_KEY.into(), Value::Bool(true));
            }
            if let Some(secs) = plan.next_interval_secs {
                output.insert(NEXT_INTERVAL_SECS_KEY.into(), json!(secs));
            }
            if let Some(jitter) = plan.next_jitter_secs {
                output.insert(NEXT_JITTER_SECS_KEY.into(), json!(jitter));
            }
            Ok(Receipt {
                provider: instance,
                native: json!({"ok": true}),
                output,
                summary: "observed".into(),
                resource_generation: None,
            })
        })
    }
}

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
        evaluator: sw_digest::digest("{}").expect("fold"),
    }
}

fn build_registry(handler: Arc<ScriptedInventory>) -> sw_kernel::Registry {
    let mut builder = RegistryBuilder::new(1);
    let mut inv = CapabilityDecl::new(
        CapabilityName::new(INV_CAP).expect("name"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("input schema"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"instance":{"type":"string"},"machines":{"type":"array"},"coverage":{"type":"object"}}}"#,
        )
        .expect("output schema"),
        Effect::RepeatableRead(handler),
        "cloud",
    )
    .recurring(Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(10),
        while_failing: None,
        source: Arc::new(|_| Ok("cloud".into())),
        budget: SourceBudget {
            capacity: 1000,
            refill: Rate {
                tokens_per_hour: 60_000.0,
            },
        },
    });
    inv.publishes = vec!["machines".into(), "operation".into()];
    builder.register(inv).expect("register inventory");
    builder.build().expect("registry")
}

fn kernel_config() -> KernelConfig {
    KernelConfig {
        views: vec![ViewDecl {
            fold: FoldSpec {
                view: "machines".into(),
                key: "/machine".into(),
                replace: true,
                stale_seconds: Some(300),
                unavailable_seconds: Some(900),
            },
            capability: CapabilityName::new(INV_CAP).expect("name"),
            rows: "/machines".into(),
            completeness: Some(Completeness {
                complete: "/coverage/complete".into(),
                detail: "/coverage/detail".into(),
            }),
            source: Some("/instance".into()),
            updates: Vec::new(),
            resources: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        }],
        ..KernelConfig::default()
    }
}

fn drive(kernel: &mut Kernel, now: Timestamp) {
    for _ in 0..32 {
        let step = kernel.step(now).expect("step");
        let idle = step.effects.is_empty() && step.published.is_empty();
        for req in step.effects {
            let done = block_on(req.run());
            kernel.effect_done(done, now).expect("effect done");
        }
        if idle || step.exit {
            break;
        }
    }
}

fn start_inventory(kernel: &mut Kernel, now: Timestamp) -> OperationId {
    let submitted = kernel
        .submit(
            Intent {
                principal: Principal::Person("example@mac".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new("inv-cloud").expect("key"),
                capability: CapabilityName::new(INV_CAP).expect("cap"),
                arguments: json!({"instance": "cloud"}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            },
            now,
        )
        .expect("submit");
    match submitted {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    }
}

fn next_read_at(kernel: &Kernel, op: OperationId) -> Timestamp {
    kernel
        .operation(op)
        .expect("recorded")
        .schedule
        .as_ref()
        .expect("schedule")
        .next_at
        .expect("next_at")
}

fn machines_view(kernel: &Kernel, now: Timestamp) -> sw_kernel::ViewPage {
    kernel
        .view(
            ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            },
            now,
        )
        .expect("machines view")
}

#[test]
fn adaptive_next_delay_overrides_interval_and_clamps_bounds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let handler = ScriptedInventory::new(ReadPlan {
        machines: vec![json!({"machine": "cloud/m1", "state": "starting"})],
        unchanged: false,
        next_interval_secs: Some(2),
        next_jitter_secs: Some(0),
    });
    let mut now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(handler.clone()),
        policy(),
        kernel_config(),
        Box::new(RngIds::seeded(11)),
        now,
    )
    .expect("open");

    let op = start_inventory(&mut kernel, now);
    drive(&mut kernel, now);
    assert_eq!(next_read_at(&kernel, op).duration_since(now).as_secs(), 2);

    // Ramp 2s -> 4s -> 8s -> 90s (+ jitter <= 15s) -> clamp low (0 -> 1s) -> clamp high (99999 -> 3600s).
    for (interval, jitter, expected_min, expected_max) in [
        (4u64, Some(0u64), 4i64, 4i64),
        (8, Some(0), 8, 8),
        (90, Some(15), 90, 105),
        (
            0,
            Some(0),
            MIN_ADAPTIVE_INTERVAL_SECS as i64,
            MIN_ADAPTIVE_INTERVAL_SECS as i64,
        ),
        (
            99_999,
            Some(0),
            MAX_ADAPTIVE_INTERVAL_SECS as i64,
            MAX_ADAPTIVE_INTERVAL_SECS as i64,
        ),
    ] {
        handler.set(ReadPlan {
            machines: vec![json!({"machine": "cloud/m1", "state": "running"})],
            unchanged: true,
            next_interval_secs: Some(interval),
            next_jitter_secs: jitter,
        });
        now = next_read_at(&kernel, op);
        drive(&mut kernel, now);
        let wait = next_read_at(&kernel, op).duration_since(now).as_secs();
        assert!(
            (expected_min..=expected_max).contains(&wait),
            "interval={interval}, jitter={jitter:?} produced wait={wait}s (expected {expected_min}..={expected_max})"
        );
    }
}

#[test]
fn zero_churn_100_unchanged_cycles_append_zero_extra_inventory_rows_and_preserve_rebuild() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let initial_machines = vec![
        json!({"machine": "cloud/dev-1", "state": "running"}),
        json!({"machine": "cloud/dev-2", "state": "stopped"}),
    ];
    let handler = ScriptedInventory::new(ReadPlan {
        machines: initial_machines,
        unchanged: false,
        next_interval_secs: Some(60),
        next_jitter_secs: Some(0),
    });
    let mut now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(handler.clone()),
        policy(),
        kernel_config(),
        Box::new(RngIds::seeded(22)),
        now,
    )
    .expect("open");

    let op = start_inventory(&mut kernel, now);
    drive(&mut kernel, now);
    assert_eq!(handler.reads(), 1);

    let count_result_entries = |k: &Kernel| -> (usize, usize, usize) {
        let journal = k.journal(op);
        let receipts = journal
            .iter()
            .filter(|e| matches!(e.body, Body::Receipt(_)))
            .count();
        let results = journal
            .iter()
            .filter(|e| matches!(e.body, Body::Result(_)))
            .count();
        let published = journal
            .iter()
            .filter(|e| matches!(e.body, Body::Published(_)))
            .count();
        (receipts, results, published)
    };
    let artifact_rows = || -> i64 {
        let conn = rusqlite::Connection::open(&path).expect("sqlite");
        conn.query_row("SELECT COUNT(*) FROM artifacts", [], |r| r.get(0))
            .expect("artifacts count")
    };

    let baseline_counts = count_result_entries(&kernel);
    let baseline_artifacts = artifact_rows();
    assert_eq!(baseline_counts, (1, 1, 1));

    // Switch handler to report `_unchanged: true` with 60s adaptive delay.
    handler.set(ReadPlan {
        machines: Vec::new(),
        unchanged: true,
        next_interval_secs: Some(60),
        next_jitter_secs: Some(0),
    });

    // Run 100 unchanged cycles (6,000s elapsed — well past stale_seconds=300 and unavailable_seconds=900).
    for cycle in 1..=100 {
        now = next_read_at(&kernel, op);
        drive(&mut kernel, now);
        assert_eq!(handler.reads(), 1 + cycle);
    }

    // Zero extra Receipt, Result, Published, or artifact rows written across all 100 unchanged cycles!
    assert_eq!(
        count_result_entries(&kernel),
        baseline_counts,
        "100 unchanged cycles must append 0 extra receipt/result/published rows"
    );
    assert_eq!(
        artifact_rows(),
        baseline_artifacts,
        "100 unchanged cycles must append 0 extra artifact rows"
    );

    // Live view remains Current because in-memory verified_at advanced on every unchanged read.
    let live_page = machines_view(&kernel, now);
    assert_eq!(live_page.rows.len(), 2);
    assert_eq!(live_page.coverage.len(), 1);
    assert_eq!(live_page.coverage[0].status, CoverageStatus::Checked);
    assert_eq!(live_page.coverage[0].freshness, Freshness::Current);
    assert_eq!(live_page.coverage[0].observed_at, Some(now));

    // Log-rebuild parity holds identically.
    assert!(
        kernel
            .views_differing_from_the_log()
            .expect("rebuild check")
            .is_empty(),
        "live views must still match log rebuild"
    );

    // Restart from SQLite: the last changed inventory entry folds identically!
    drop(kernel);
    let (mut reopened, _) = Kernel::open(
        &path,
        build_registry(handler.clone()),
        policy(),
        kernel_config(),
        Box::new(RngIds::seeded(23)),
        now,
    )
    .expect("reopen");
    let rebuilt_page = machines_view(&reopened, now);
    assert_eq!(rebuilt_page.rows.len(), live_page.rows.len());
    for (rebuilt, live) in rebuilt_page.rows.iter().zip(live_page.rows.iter()) {
        assert_eq!(live["freshness"], "current");
        assert_eq!(rebuilt["key"], live["key"]);
        assert_eq!(rebuilt["current"], live["current"]);
        assert_eq!(rebuilt["observed_at"], live["observed_at"]);
    }

    // A subsequent changed read after the 100 unchanged cycles publishes normally.
    handler.set(ReadPlan {
        machines: vec![
            json!({"machine": "cloud/dev-1", "state": "stopped"}),
            json!({"machine": "cloud/dev-3", "state": "running"}),
        ],
        unchanged: false,
        next_interval_secs: Some(90),
        next_jitter_secs: Some(0),
    });
    now = next_read_at(&reopened, op);
    drive(&mut reopened, now);
    let updated = machines_view(&reopened, now);
    assert_eq!(updated.rows.len(), 2);
    assert_eq!(updated.rows[0]["current"]["machine"], "cloud/dev-1");
    assert_eq!(updated.rows[0]["current"]["state"], "stopped");
    assert_eq!(updated.rows[1]["current"]["machine"], "cloud/dev-3");
    assert_eq!(count_result_entries(&reopened), (2, 2, 2));
}

#[test]
fn clock_gaps_and_view_refresh_targets_are_exposed_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let handler = ScriptedInventory::new(ReadPlan {
        machines: vec![json!({"machine": "cloud/m1", "state": "running"})],
        unchanged: false,
        next_interval_secs: Some(300),
        next_jitter_secs: Some(0),
    });
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(handler),
        policy(),
        kernel_config(),
        Box::new(RngIds::seeded(33)),
        t0,
    )
    .expect("open");

    assert_eq!(kernel.last_clock_gap(), None);
    let t1 = t0 + SignedDuration::from_secs(60);
    let t2 = t1 + SignedDuration::from_secs(180);
    kernel.clock_moved_at(ClockGap::Slept(SignedDuration::from_secs(180)), t2);
    assert_eq!(
        kernel.last_clock_gap(),
        Some(ClockGap::Slept(SignedDuration::from_secs(180)))
    );
    let recorded = kernel.clock_gaps_since(t1);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].at, t2);
    assert_eq!(
        recorded[0].gap,
        ClockGap::Slept(SignedDuration::from_secs(180))
    );
    assert!(
        kernel
            .clock_gaps_since(t2 + SignedDuration::from_secs(1))
            .is_empty()
    );

    // Start recurring read at t2; at t2+10s, max_age=30 needs no refresh, max_age=5 or max_age=0 does.
    let op = start_inventory(&mut kernel, t2);
    drive(&mut kernel, t2);

    let t3 = t2 + SignedDuration::from_secs(10);
    assert!(
        kernel
            .view_refresh_targets("machines", SignedDuration::from_secs(30), t3)
            .is_empty(),
        "10s old view is within max_age=30"
    );
    assert_eq!(
        kernel.view_refresh_targets("machines", SignedDuration::from_secs(5), t3),
        vec![op],
        "10s old view exceeds max_age=5"
    );
    assert_eq!(
        kernel.view_refresh_targets("machines", SignedDuration::ZERO, t3),
        vec![op],
        "max_age=0 always triggers refresh"
    );
}
