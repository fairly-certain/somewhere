//! Wave 1b tests for `families/compute`:
//! - Zero-churn hash skip on `providers.observe.v1` when only `economics.observed_at` advances
//! - Quota-change piggyback triggering out-of-band `inventory.observe.v1` on any mismatch
//! - 2-consecutive-cycle `SW_UNTRACKED_CLOUD_RESOURCES` alert (no alert on 1 transient tick)
//! - `SW_BILLING_UNMANAGEABLE` alert on 401/403/expired credentials with `known_running > 0`
//!   while preserving cached running count (never wiping to 0)

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, Allocation, BillingModel, Constraints, Economics, EconomicsSource, Factory, Instance,
    InstanceId, Isolation, ManualClock, Persistence, PlacementTerms, ProviderEconomics,
    ProviderError, ProviderKind, QuotaWindow, Quotas, reason as provider_reason,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_compute::{
    PROVIDER_ALERTS_RULE_ID, ProviderFreshnessTracker, Settings, register_with_tracker,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::reason::{SW_BILLING_UNMANAGEABLE, SW_UNTRACKED_CLOUD_RESOURCES};
use sw_kernel::{
    Admitted, Body, Budget, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Freshness, Intent, IntentKey, KernelConfig, OperationId,
    OperationIntent, Principal, ReadCause, Receipt, RngIds, SchemaDoc, Submitted, ViewDecl,
    ViewRequest,
};

#[derive(Debug, Clone)]
enum EconReply {
    Ok {
        used: u64,
        limit: u64,
        account_scope: Option<String>,
    },
    AuthError(String),
}

#[derive(Debug)]
struct ScriptedEconomics {
    reply: Mutex<EconReply>,
    tick: AtomicUsize,
}

impl ScriptedEconomics {
    fn new(reply: EconReply) -> Arc<Self> {
        Arc::new(Self {
            reply: Mutex::new(reply),
            tick: AtomicUsize::new(0),
        })
    }

    fn set(&self, reply: EconReply) {
        *self.reply.lock().unwrap_or_else(PoisonError::into_inner) = reply;
    }
}

impl Economics for ScriptedEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let n = self.tick.fetch_add(1, Ordering::SeqCst) + 1;
        let reply = self
            .reply
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            match reply {
                EconReply::Ok {
                    used,
                    limit,
                    account_scope,
                } => Ok(ProviderEconomics {
                    currency: "USD".into(),
                    billing_model: BillingModel::Payg,
                    source: EconomicsSource::Api,
                    as_of: None,
                    // Advances on every single call to prove observed_at does not churn SQLite!
                    observed_at: Some(format!("2026-11-26T10:{n:02}:00Z")),
                    tiers: Vec::new(),
                    allowance: None,
                    quotas: Some(Quotas {
                        active_sandboxes: Some(QuotaWindow {
                            used,
                            limit,
                            remaining: Some(limit.saturating_sub(used)),
                            overage_usd_per_unit: None,
                        }),
                        ..Quotas::default()
                    }),
                    data_locality: None,
                    notes: None,
                    account_scope,
                    server_ttl_exempt: false,
                }),
                EconReply::AuthError(msg) => Err(ProviderError::refused(
                    provider_reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
                    Action::INVENTORY,
                    msg,
                )),
            }
        })
    }
}

#[derive(Debug)]
struct CountingInventory {
    running_by_instance: Mutex<BTreeMap<String, usize>>,
    calls: Mutex<Vec<String>>,
}

impl CountingInventory {
    fn new(running: &[(&str, usize)]) -> Arc<Self> {
        let map = running.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect();
        Arc::new(Self {
            running_by_instance: Mutex::new(map),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls_for(&self, instance: &str) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|i| i.as_str() == instance)
            .count()
    }
}

impl Execute for CountingInventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or("cloud")
            .to_owned();
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(instance.clone());
        let running = self
            .running_by_instance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&instance)
            .copied()
            .unwrap_or(0);
        Box::pin(async move {
            let rows: Vec<Value> = (0..running)
                .map(|i| {
                    json!({
                        "machine": format!("{instance}/m-{i}"),
                        "provider_instance": instance,
                        "observed": "running",
                        "fleet": {"state": "running"},
                    })
                })
                .collect();
            let mut output = Map::new();
            output.insert("machines".into(), Value::Array(rows));
            Ok(Receipt {
                provider: instance,
                native: json!({}),
                output,
                summary: "listed".into(),
                resource_generation: None,
            })
        })
    }
}

fn cloud_instance(id: &str, econ: Arc<ScriptedEconomics>) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("cloud").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib: Some(8192),
        cost: None,
        data_locality: None,
        idle_action: Default::default(),
        tags: Vec::new(),
        catalog_only: false,
    };
    inst.economics = Some(econ);
    inst
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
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

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    tracker: Arc<ProviderFreshnessTracker>,
}

fn open_rig(instances: Vec<Instance>, inv: Arc<CountingInventory>) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-26T10:00:00Z".parse().expect("ts"),
    ));
    let tracker = Arc::new(ProviderFreshnessTracker::new());
    let mut composer = Composer::new();
    let first_id = instances[0].id.clone();
    for inst in instances {
        composer.instance(inst);
    }
    let mut inventory = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(inv),
        first_id.as_str(),
    );
    inventory.instance = Some("/instance".into());
    inventory.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(inventory);
    let mut machines = ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        "/machines",
    );
    machines.source = Some("/instance".into());
    composer.fold(machines);

    register_with_tracker(
        &mut composer,
        Settings {
            primary: Some(first_id),
            contract_version: 8,
            follow: false,
        },
        tracker.clone(),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(77)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    Rig {
        _dir: dir,
        daemon,
        clock,
        tracker,
    }
}

async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    changes
        .changed()
        .await
        .unwrap_or_else(|err| panic!("{what}: feed closed: {err}"));
}

async fn run_inventory_once(daemon: &Daemon, key: &str, instance: &str) {
    let op = daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("p"),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            arguments: json!({"instance": instance}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit")
        .operation();
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon.operation(op).await.expect("op").expect("rec");
        if read.record.settled() {
            return;
        }
        committed(&mut changes, "inventory settle").await;
    }
    panic!("inventory never settled");
}

async fn wait_next_read_count(
    daemon: &Daemon,
    op: OperationId,
    min_next_reads: usize,
) -> Timestamp {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon.operation(op).await.expect("op").expect("rec");
        let count = read
            .journal
            .iter()
            .filter(|e| {
                matches!(
                    e.body,
                    Body::Admitted(Admitted::NextRead {
                        cause: ReadCause::Scheduled,
                        ..
                    })
                )
            })
            .count();
        if count >= min_next_reads
            && let Some(next_at) = read.record.schedule.as_ref().and_then(|s| s.next_at)
        {
            return next_at;
        }
        committed(&mut changes, "waiting for next providers read").await;
    }
    panic!("never reached {min_next_reads} providers reads");
}

async fn view_page(daemon: &Daemon, view: &str) -> sw_kernel::ViewPage {
    daemon
        .view(ViewRequest {
            view: view.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("view")
}

async fn start_providers(daemon: &Daemon) -> OperationId {
    match daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("p"),
            delegation: None,
            parent: None,
            key: IntentKey::new("providers-loop").expect("key"),
            capability: CapabilityName::new(sw_family_compute::PROVIDERS_OBSERVE).expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_churn_providers_observe_skips_when_only_observed_at_advances() {
    let econ = ScriptedEconomics::new(EconReply::Ok {
        used: 1,
        limit: 10,
        account_scope: Some("acct-1".into()),
    });
    let inv = CountingInventory::new(&[("cloud", 1)]);
    let rig = open_rig(vec![cloud_instance("cloud", econ.clone())], inv);
    run_inventory_once(&rig.daemon, "seed-inv", "cloud").await;

    let op = start_providers(&rig.daemon).await;
    let mut now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let mut next_at = wait_next_read_count(&rig.daemon, op, 1).await;

    // Run 8 additional cycles where only economics.observed_at advances on every call.
    for cycle in 2..=9 {
        let delta = next_at.duration_since(now).as_secs();
        rig.clock.advance(SignedDuration::from_secs(delta));
        rig.daemon.tick();
        now = next_at;
        next_at = wait_next_read_count(&rig.daemon, op, cycle).await;
    }

    let op_read = rig.daemon.operation(op).await.expect("op").expect("rec");
    let results = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    let receipts = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Receipt(_)))
        .count();
    let published = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Published(_)))
        .count();
    assert_eq!(
        (results, receipts, published),
        (1, 1, 1),
        "observed_at-only ticks must write 0 duplicate journal rows"
    );

    let page = view_page(&rig.daemon, "providers").await;
    assert_eq!(page.coverage[0].freshness, Freshness::Current);
    assert_eq!(page.coverage[0].observed_at, Some(now));

    // Material change (quota limit changes) publishes normally.
    econ.set(EconReply::Ok {
        used: 1,
        limit: 20,
        account_scope: Some("acct-1".into()),
    });
    let delta = next_at.duration_since(now).as_secs();
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon.tick();
    let _ = wait_next_read_count(&rig.daemon, op, 10).await;
    let op_read = rig.daemon.operation(op).await.expect("op").expect("rec");
    let results = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!(results, 2);

    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_mismatch_triggers_inventory_and_two_cycles_alert_untracked() {
    // Baseline: used == known_running (1 == 1) on cycle 1.
    let econ = ScriptedEconomics::new(EconReply::Ok {
        used: 1,
        limit: 10,
        account_scope: Some("acct-shared".into()),
    });
    let inv = CountingInventory::new(&[("cloud", 1)]);
    let rig = open_rig(vec![cloud_instance("cloud", econ.clone())], inv.clone());
    run_inventory_once(&rig.daemon, "seed-inv", "cloud").await;
    assert_eq!(inv.calls_for("cloud"), 1);

    let op = start_providers(&rig.daemon).await;
    let mut now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let mut next_at = wait_next_read_count(&rig.daemon, op, 1).await;
    assert!(rig.tracker.alerts().is_empty());

    // Cycle 2 (1st mismatch tick): used = 3 > known_running = 1.
    // Must trigger out-of-band inventory.observe.v1 follow-up, but MUST NOT alert yet!
    econ.set(EconReply::Ok {
        used: 3,
        limit: 10,
        account_scope: Some("acct-shared".into()),
    });
    let delta = next_at.duration_since(now).as_secs();
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon.tick();
    now = next_at;
    next_at = wait_next_read_count(&rig.daemon, op, 2).await;

    // Wait for the out-of-band FollowUpDecl inventory.observe.v1 child to run!
    let mut changes = rig.daemon.feed().changes();
    for _ in 0..2000 {
        if inv.calls_for("cloud") >= 2 {
            break;
        }
        committed(&mut changes, "quota mismatch follow-up inventory").await;
    }
    assert!(
        inv.calls_for("cloud") >= 2,
        "quota mismatch must trigger out-of-band inventory.observe.v1"
    );
    assert_eq!(rig.tracker.consecutive_untracked("acct-shared"), 1);
    assert!(
        rig.tracker.alerts().is_empty(),
        "1 transient mismatch tick must NOT false-alert"
    );

    // Cycle 3 (2nd consecutive mismatch tick): used = 3 > known_running = 1 -> ALERT!
    // Trigger explicitly (inventory follow-up may also trigger, so advance past schedule).
    let delta = next_at.duration_since(now).as_secs().max(60);
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon
        .deliver(
            op,
            OperationIntent::Trigger {
                key: IntentKey::new("cycle-3-untracked").expect("key"),
            },
            "example@gate".parse::<Principal>().expect("p"),
        )
        .await
        .expect("trigger");
    let mut changes = rig.daemon.feed().changes();
    for _ in 0..2000 {
        if !rig.tracker.alerts().is_empty() {
            let notif = view_page(&rig.daemon, sw_kernel::notify::VIEW).await;
            let folded = notif.rows.iter().any(|r| {
                r["rule"] == PROVIDER_ALERTS_RULE_ID
                    && r["subject"] == "compute:cloud:untracked_cloud_resources"
                    && r["alert"] == true
            });
            if folded {
                break;
            }
        }
        committed(&mut changes, "2nd consecutive untracked alert").await;
    }
    let alerts = rig.tracker.alerts();
    assert!(!alerts.is_empty());
    let alert = &alerts[0];
    assert_eq!(alert.reason, SW_UNTRACKED_CLOUD_RESOURCES);
    assert_eq!(alert.instance, "cloud");
    assert_eq!(alert.delta, Some(2));

    let notif = view_page(&rig.daemon, sw_kernel::notify::VIEW).await;
    let row = notif
        .rows
        .iter()
        .find(|r| {
            r["rule"] == PROVIDER_ALERTS_RULE_ID
                && r["subject"] == "compute:cloud:untracked_cloud_resources"
        })
        .unwrap_or_else(|| panic!("missing untracked notification: {:?}", notif.rows));
    assert_eq!(row["alert"], true, "{row}");
    assert_eq!(row["current"]["delta"], 2);
    assert_eq!(
        row["current"]["reason"],
        SW_UNTRACKED_CLOUD_RESOURCES.as_str()
    );

    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_error_with_running_sandboxes_alerts_billing_unmanageable_and_preserves_running_count()
{
    let econ = ScriptedEconomics::new(EconReply::Ok {
        used: 2,
        limit: 10,
        account_scope: Some("acct-auth".into()),
    });
    let inv = CountingInventory::new(&[("cloud", 2)]);
    let rig = open_rig(vec![cloud_instance("cloud", econ.clone())], inv);
    run_inventory_once(&rig.daemon, "seed-inv", "cloud").await;

    let op = start_providers(&rig.daemon).await;
    let now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let next_at = wait_next_read_count(&rig.daemon, op, 1).await;
    assert_eq!(rig.tracker.known_running("cloud"), 2);
    assert!(rig.tracker.alerts().is_empty());

    // Switch provider economics to fail with 401 Unauthorized while 2 sandboxes are running.
    econ.set(EconReply::AuthError(
        "HTTP 401 Unauthorized: token expired".into(),
    ));
    let delta = next_at.duration_since(now).as_secs();
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon.tick();
    let _ = wait_next_read_count(&rig.daemon, op, 2).await;

    // Must preserve cached known_running == 2 (never wipe to 0) and emit SW_BILLING_UNMANAGEABLE!
    assert_eq!(rig.tracker.known_running("cloud"), 2);
    let alerts = rig.tracker.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].reason, SW_BILLING_UNMANAGEABLE);
    assert_eq!(alerts[0].instance, "cloud");
    assert_eq!(alerts[0].known_running, 2);

    let notif = view_page(&rig.daemon, sw_kernel::notify::VIEW).await;
    let row = notif
        .rows
        .iter()
        .find(|r| {
            r["rule"] == PROVIDER_ALERTS_RULE_ID
                && r["subject"] == "compute:cloud:billing_unmanageable"
        })
        .unwrap_or_else(|| panic!("missing billing notification: {:?}", notif.rows));
    assert_eq!(row["alert"], true, "{row}");
    assert_eq!(row["current"]["reason"], SW_BILLING_UNMANAGEABLE.as_str());
    assert_eq!(row["current"]["known_running"], 2);

    // P0-8: The providers View itself must surface degraded health ("partial") and diagnostic
    // detail alongside the SW_BILLING_UNMANAGEABLE notification, never `health: "ok", detail: null`.
    let providers = view_page(&rig.daemon, sw_family_compute::PROVIDERS_VIEW).await;
    let prow = providers
        .rows
        .iter()
        .find(|r| r["current"]["instance"] == "cloud")
        .unwrap_or_else(|| panic!("missing cloud provider row: {:?}", providers.rows));
    assert_eq!(
        prow["current"]["health"], "partial",
        "expired economics credentials must degrade provider health from ok to partial: {prow}"
    );
    assert!(
        prow["current"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("economics degraded") && d.contains("401")),
        "expected degraded economics diagnostic in provider detail: {prow}"
    );
    assert!(
        prow["current"].get("economics").is_none(),
        "stale economics must be cleared on auth error: {prow}"
    );

    rig.daemon.stop();
}

#[derive(Debug)]
struct BarrierEconomics {
    barrier: Arc<tokio::sync::Barrier>,
}

impl Economics for BarrierEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let barrier = self.barrier.clone();
        Box::pin(async move {
            // Only completes if both instances are polled concurrently!
            barrier.wait().await;
            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::Payg,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: Some("2026-11-26T10:00:00Z".into()),
                tiers: Vec::new(),
                allowance: None,
                quotas: Some(Quotas {
                    active_sandboxes: Some(QuotaWindow {
                        used: 0,
                        limit: 10,
                        remaining: Some(10),
                        overage_usd_per_unit: None,
                    }),
                    ..Quotas::default()
                }),
                data_locality: None,
                notes: None,
                account_scope: None,
                server_ttl_exempt: false,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn providers_observe_polls_instances_concurrently_and_detects_out_of_band_decrease() {
    // 1. Concurrency proof: two instances each wait on a 2-party barrier inside economics.observe().
    //    Serial polling would deadlock; concurrent polling resolves immediately.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut inst_a = cloud_instance(
        "cloud-a",
        ScriptedEconomics::new(EconReply::Ok {
            used: 0,
            limit: 10,
            account_scope: None,
        }),
    );
    inst_a.economics = Some(Arc::new(BarrierEconomics {
        barrier: barrier.clone(),
    }));
    let mut inst_b = cloud_instance(
        "cloud-b",
        ScriptedEconomics::new(EconReply::Ok {
            used: 0,
            limit: 10,
            account_scope: None,
        }),
    );
    inst_b.economics = Some(Arc::new(BarrierEconomics { barrier }));

    let inv = CountingInventory::new(&[("cloud-a", 0), ("cloud-b", 0)]);
    let rig = open_rig(vec![inst_a, inst_b], inv);
    let op = start_providers(&rig.daemon).await;
    let _ = wait_next_read_count(&rig.daemon, op, 1).await;
    let page = view_page(&rig.daemon, "providers").await;
    assert_eq!(page.rows.len(), 2);
    rig.daemon.stop();

    // 2. Out-of-band manual stop/delete proof (F1): used drops from 2 -> 0 while local View still
    //    believes 2 are running -> piggyback immediately dispatches inventory.observe.v1 with
    //    0 false SW_UNTRACKED_CLOUD_RESOURCES alerts!
    let econ = ScriptedEconomics::new(EconReply::Ok {
        used: 2,
        limit: 10,
        account_scope: Some("acct-f1".into()),
    });
    let inv_f1 = CountingInventory::new(&[("cloud", 2)]);
    let rig_f1 = open_rig(vec![cloud_instance("cloud", econ.clone())], inv_f1.clone());
    run_inventory_once(&rig_f1.daemon, "seed-f1", "cloud").await;
    assert_eq!(inv_f1.calls_for("cloud"), 1);

    let op_f1 = start_providers(&rig_f1.daemon).await;
    let now: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let next_at = wait_next_read_count(&rig_f1.daemon, op_f1, 1).await;
    assert_eq!(inv_f1.calls_for("cloud"), 1);

    // Operator deletes both VMs out-of-band in cloud console (used drops 2 -> 0).
    econ.set(EconReply::Ok {
        used: 0,
        limit: 10,
        account_scope: Some("acct-f1".into()),
    });
    let delta = next_at.duration_since(now).as_secs();
    rig_f1.clock.advance(SignedDuration::from_secs(delta));
    rig_f1.daemon.tick();
    let _ = wait_next_read_count(&rig_f1.daemon, op_f1, 2).await;

    let mut changes = rig_f1.daemon.feed().changes();
    for _ in 0..2000 {
        if inv_f1.calls_for("cloud") >= 2 {
            break;
        }
        committed(&mut changes, "out-of-band decrease follow-up inventory").await;
    }
    assert!(
        inv_f1.calls_for("cloud") >= 2,
        "quota decrease (out-of-band stop/delete) must trigger inventory.observe.v1"
    );
    assert!(
        rig_f1.tracker.alerts().is_empty(),
        "quota decrease must not emit SW_UNTRACKED_CLOUD_RESOURCES"
    );
    rig_f1.daemon.stop();
}
