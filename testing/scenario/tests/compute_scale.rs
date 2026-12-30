//! Wave C M6 scale, cursor, residency, alert, budget, latency, lease-stamping, and manifest
//! contract tests (`WS5`).
//!
//! Exercises the exact 150-provider WS5 fixture:
//! - 1 `local` Firecracker (`local_free`)
//! - 5 `boat-*` (`included_pool`, US, shared `account_scope`)
//! - 2 `exe`/`exe-dev` (`included_pool`, EU, shared `account_scope`, `server_ttl_exempt`)
//! - 8 `payg`
//! - 134 `catalog_only` / unfunded
//!
//! Total: 150 providers.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-test-files holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Allowance,
    BillingModel, Clock, Constraints, Cost, DataJurisdiction, DataLocality, DataResidency,
    Economics, EconomicsSource, Factory, HostPressure, HostPressureSource, Instance, InstanceId,
    Inventory, InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, MachineState,
    ManualClock, OperationContext, PageCoverage, Persistence, PlacementTerms, Platform,
    PressureBand, PriceTier, ProviderEconomics, ProviderError, ProviderKind, QuotaWindow, Quotas,
    ReapAction, Resource, ResourceGeneration, ResourceId, SystemClock, TransitionReceipt,
    TransitionRequest, reason as provider_reason,
};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Open, Started, driver};
use sw_family_compute::placement::{FleetProvider, ReasonCode, compose_fleet_with_alerts};
use sw_family_compute::providers::ProviderRow;
use sw_family_compute::requirements::{Locality, Requirements, ResidencyAsked, WorkloadShape};
use sw_family_compute::{
    ProviderFreshnessTracker, Settings as ComputeSettings, register_with_tracker,
};
use sw_family_machines::{
    DEFAULT_LEASE_EXPIRY_GRACE, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED,
    META_OWNER_DAEMON, META_REAP_ACTION, OwnerLiveness, ReapCandidate, ReapDecision,
    ReapPolicyContext, ReapSkipReason, Settings as MachinesSettings, evaluate_reap_candidate,
    parse_lease_until, register as register_machines,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::reason::{SW_BILLING_UNMANAGEABLE, SW_EFFECT_FAILED};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, ComputeAllowance, CoverageStatus, Cursor, DecisionId,
    Delegation, Disposition, Effect, EffectCall, EffectError, EffectFuture, Execute, FoldSpec,
    Intent, IntentKey, Interacted, KernelConfig, Observation, OperationId, OperationState,
    Principal, ProviderClass, Receipt, RngIds, SchemaDoc, Submitted, ViewDecl, ViewRequest,
};
use sw_verb::snapshot::DirectCall;

#[derive(Debug)]
struct ScriptedPressure(Mutex<HostPressure>);

impl ScriptedPressure {
    fn new(
        band: PressureBand,
        cpu_load_ratio: f64,
        mem_available_mib: u64,
        mem_total_mib: u64,
        active_heavy_jobs: u32,
    ) -> Arc<Self> {
        Arc::new(Self(Mutex::new(HostPressure {
            cpu_load_ratio,
            mem_available_mib,
            mem_total_mib,
            active_heavy_jobs,
            band,
            observed_at: Timestamp::UNIX_EPOCH,
        })))
    }
}

impl HostPressureSource for ScriptedPressure {
    fn pressure(&self) -> HostPressure {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[derive(Debug, Clone)]
enum EconStub {
    Ok(Box<ProviderEconomics>),
    AuthFail(String),
}

#[derive(Debug)]
struct ScriptedEconomics(Mutex<EconStub>);

impl ScriptedEconomics {
    fn ok(econ: ProviderEconomics) -> Arc<Self> {
        Arc::new(Self(Mutex::new(EconStub::Ok(Box::new(econ)))))
    }

    fn set(&self, next: EconStub) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = next;
    }
}

impl Economics for ScriptedEconomics {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move {
            match state {
                EconStub::Ok(econ) => Ok(*econ),
                EconStub::AuthFail(msg) => Err(ProviderError::refused(
                    provider_reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
                    Action::INVENTORY,
                    msg,
                )),
            }
        })
    }
}

#[derive(Debug)]
struct ScaleInventory {
    unavailable: BTreeSet<String>,
    running: BTreeSet<String>,
}

impl Execute for ScaleInventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let fail = self.unavailable.contains(&instance);
        let has_running = self.running.contains(&instance);
        Box::pin(async move {
            if fail {
                return Err(EffectError::new(
                    sw_kernel::Code::Failed,
                    SW_EFFECT_FAILED,
                    "simulated provider outage",
                ));
            }
            let mut output = Map::new();
            if has_running {
                output.insert(
                    "machines".into(),
                    json!([{"machine": format!("{instance}/m-1"), "provider_instance": instance, "observed": "running", "state": "running"}]),
                );
            } else {
                output.insert("machines".into(), json!([]));
            }
            Ok(Receipt {
                provider: instance,
                native: json!({}),
                output,
                summary: "inventory ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn test_policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "placement.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "compute.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "providers.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "inventory.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
            ],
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

fn factory_of(kind: &str) -> Factory {
    Factory {
        kind: ProviderKind::new(kind).expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("unused")),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_instance(
    id: &str,
    kind: &str,
    capacity_mib: Option<u64>,
    cost: Option<Cost>,
    tags: Vec<&str>,
    catalog_only: bool,
    locality: Option<DataLocality>,
    econ: Option<Arc<dyn Economics>>,
    pressure: Option<Arc<dyn HostPressureSource>>,
) -> Instance {
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory_of(kind));
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib,
        cost,
        data_locality: locality,
        idle_action: Default::default(),
        tags: tags.into_iter().map(str::to_owned).collect(),
        catalog_only,
    };
    inst.economics = econ;
    inst.host_pressure = pressure;
    inst
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    thread: std::thread::JoinHandle<sw_core::Exit>,
    composition: &'static Composition,
}

fn open_compute_rig(
    instances: Vec<Instance>,
    unavailable: BTreeSet<String>,
    running: BTreeSet<String>,
    primary: &str,
) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T10:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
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
        Effect::RepeatableRead(Arc::new(ScaleInventory {
            unavailable,
            running,
        })),
        primary,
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

    let tracker = Arc::new(ProviderFreshnessTracker::new());
    register_with_tracker(
        &mut composer,
        ComputeSettings {
            primary: Some(InstanceId::new(primary).expect("id")),
            contract_version: 8,
            follow: false,
        },
        tracker,
    )
    .expect("compute registers");

    let composition: &'static Composition =
        Box::leak(Box::new(composer.compose(1).expect("compose")));
    let Started { daemon, thread, .. } = driver::open(
        composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: test_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(150)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    Rig {
        _dir: dir,
        daemon,
        thread,
        composition,
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

async fn until<F, Fut>(daemon: &Daemon, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..20_000 {
        if check().await {
            return;
        }
        let mut changes = daemon.feed().changes();
        daemon.tick();
        if !daemon.restless().await.unwrap_or_default().is_empty() {
            let _ = changes.changed().await;
        } else {
            tokio::task::yield_now().await;
        }
    }
    panic!("timed out waiting for {what}");
}

async fn settled(daemon: &Daemon, id: OperationId) -> sw_kernel::Operation {
    for i in 0..20_000 {
        let rec = daemon
            .operation(id)
            .await
            .expect("read")
            .expect("recorded")
            .record;
        if matches!(rec.state, OperationState::Settled(_)) {
            return rec;
        }
        let mut changes = daemon.feed().changes();
        daemon.tick();
        if !daemon.restless().await.unwrap_or_default().is_empty() {
            let _ = changes.changed().await;
        } else {
            if i > 100 {
                panic!("Operation {id} stuck with empty restless: {:?}", rec.state);
            }
            tokio::task::yield_now().await;
        }
    }
    let rec = daemon
        .operation(id)
        .await
        .expect("read")
        .expect("recorded")
        .record;
    panic!(
        "timed out waiting for Operation {id} to settle: {:?}",
        rec.state
    );
}

async fn observe_all_and_wait_providers(
    daemon: &Daemon,
    ids: &[&str],
    expected_rows: usize,
    obs_key: &str,
) {
    for id in ids {
        let key = format!("inv-{obs_key}-{id}");
        let op = accepted(
            daemon,
            intent(&key, sw_family_compute::INVENTORY, json!({"instance": id})),
        )
        .await;
        settled(daemon, op).await;
    }
    accepted(
        daemon,
        intent(obs_key, sw_family_compute::PROVIDERS_OBSERVE, json!({})),
    )
    .await;
    until(daemon, "providers view populates", || async {
        let page = daemon
            .view(ViewRequest {
                view: "providers".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("providers view");
        page.rows.len() == expected_rows
    })
    .await;
}

fn boat_economics(
    scope: &str,
    used_starts: u64,
    used_running: u64,
    memory_mib: u64,
    usd_h: f64,
) -> ProviderEconomics {
    ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "default".into(),
            vcpu: 8,
            memory_mib,
            running_usd_per_hour: usd_h,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: Some(Allowance {
            included_remaining_usd: Some(19.12),
            included_total_usd: Some(20.0),
            wallet_usd: None,
            renews_at: None,
        }),
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: used_running,
                limit: 100,
                remaining: Some(100 - used_running),
                overage_usd_per_unit: None,
            }),
            starts_day: Some(QuotaWindow {
                used: used_starts,
                limit: 200,
                remaining: Some(200 - used_starts),
                overage_usd_per_unit: None,
            }),
            can_start: Some(true),
            ..Quotas::default()
        }),
        account_scope: Some(scope.to_owned()),
        server_ttl_exempt: false,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        notes: None,
    }
}

fn exe_economics(scope: &str) -> ProviderEconomics {
    ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "eu-64g".into(),
            vcpu: 16,
            memory_mib: 65536,
            running_usd_per_hour: 0.0,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: None,
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 25,
                remaining: Some(25),
                overage_usd_per_unit: None,
            }),
            starts_day: Some(QuotaWindow {
                used: 3,
                limit: 200,
                remaining: Some(197),
                overage_usd_per_unit: None,
            }),
            can_start: Some(true),
            ..Quotas::default()
        }),
        account_scope: Some(scope.to_owned()),
        server_ttl_exempt: true,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        notes: None,
    }
}

fn payg_economics(
    id: &str,
    per_hour: f64,
    memory_mib: u64,
    residency: DataResidency,
    jurisdiction: DataJurisdiction,
) -> ProviderEconomics {
    ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::Payg,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: format!("{id}-std"),
            vcpu: 8,
            memory_mib,
            running_usd_per_hour: per_hour,
            stopped_usd_per_day: None,
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: None,
        quotas: None,
        account_scope: Some(format!("sha256:payg-{id}")),
        server_ttl_exempt: false,
        data_locality: Some(DataLocality {
            residency: Some(residency),
            region: Some(match residency {
                DataResidency::Eu => "eu-central-1".into(),
                _ => "us-east-1".into(),
            }),
            jurisdiction: Some(jurisdiction),
        }),
        notes: None,
    }
}

struct Ws5ScaleFixture {
    instances: Vec<Instance>,
    boat_econ: Arc<ScriptedEconomics>,
    exe_econ: Arc<ScriptedEconomics>,
}

/// Builds the exact 150-provider WS5 fixture:
/// 1 local + 5 boat-* + 2 exe* + 8 payg + 134 catalog_only = 150 providers.
fn build_ws5_150_fixture(pressure: Arc<ScriptedPressure>) -> Ws5ScaleFixture {
    let boat_scope = format!("sha256:{}", "b".repeat(64));
    let exe_scope = format!("sha256:{}", "e".repeat(64));

    let boat_econ = ScriptedEconomics::ok(boat_economics(&boat_scope, 114, 0, 32768, 0.036));
    let exe_econ = ScriptedEconomics::ok(exe_economics(&exe_scope));

    let mut instances = Vec::with_capacity(150);

    // 1 local Firecracker (local_free, 57,344 MiB)
    let local_loc = DataLocality {
        residency: Some(DataResidency::Local),
        region: Some("local".into()),
        jurisdiction: Some(DataJurisdiction::Local),
    };
    instances.push(make_instance(
        "local",
        "firecracker",
        Some(57344),
        None,
        vec!["local", "firecracker"],
        false,
        Some(local_loc),
        None,
        Some(pressure),
    ));

    // 5 boat-* (included_pool, US, shared account_scope)
    let boat_specs: &[(&str, u64, &[&str])] = &[
        ("boat", 32768, &["boat"]),
        ("boat-android", 32768, &["android", "gradle"]),
        ("boat-dev", 32768, &["forge-dev", "rust", "go"]),
        ("boat-app-core", 32768, &["app-core"]),
        ("boat-app-full", 32768, &["app-full"]),
    ];
    for (id, mem, tags) in boat_specs {
        instances.push(make_instance(
            id,
            "boat",
            Some(*mem),
            None,
            tags.to_vec(),
            false,
            None,
            Some(boat_econ.clone()),
            None,
        ));
    }

    // 2 exe / exe-dev (included_pool, EU, shared account_scope, server_ttl_exempt)
    instances.push(make_instance(
        "exe",
        "exe",
        Some(65536),
        None,
        vec!["persistent"],
        false,
        None,
        Some(exe_econ.clone()),
        None,
    ));
    instances.push(make_instance(
        "exe-dev",
        "exe",
        Some(65536),
        None,
        vec!["forge-dev", "rust", "go"],
        false,
        None,
        Some(exe_econ.clone()),
        None,
    ));

    // 8 payg providers (one carries `payg-only` tag & 131072 MiB for budget-guard tests)
    let payg_names = [
        "daytona",
        "e2b",
        "modal",
        "vercel",
        "gcp-us",
        "aws-us",
        "fly-us",
        "payg-heavy",
    ];
    for (idx, name) in payg_names.iter().enumerate() {
        let tags = if *name == "payg-heavy" {
            vec!["payg-only", "gpu"]
        } else {
            vec!["ephemeral"]
        };
        let mem = if *name == "payg-heavy" { 131072 } else { 65536 };
        let rate = 0.15 + (idx as f64) * 0.05;
        let (res, jur) = if *name == "daytona" {
            (DataResidency::Eu, DataJurisdiction::EuSovereign)
        } else {
            (DataResidency::Us, DataJurisdiction::UsEntity)
        };
        instances.push(make_instance(
            name,
            "payg",
            Some(mem),
            Some(Cost {
                per_hour: rate,
                currency: "USD".into(),
            }),
            tags,
            false,
            None,
            Some(ScriptedEconomics::ok(payg_economics(
                name, rate, mem, res, jur,
            ))),
            None,
        ));
    }

    // 134 catalog_only / unfunded providers -> 1 + 5 + 2 + 8 + 134 = 150 total.
    for idx in 0..134 {
        instances.push(make_instance(
            &format!("catalog-{idx:03}"),
            "catalog",
            Some(32768),
            Some(Cost {
                per_hour: 0.25,
                currency: "USD".into(),
            }),
            vec!["catalog"],
            true,
            None,
            None,
            None,
        ));
    }

    assert_eq!(instances.len(), 150);
    Ws5ScaleFixture {
        instances,
        boat_econ,
        exe_econ,
    }
}

/// Builds a 14-provider default steady-state fixture (1 local + 2 boat + 1 exe + 4 payg + 6 catalog_only).
fn build_default_14_fixture(pressure: Arc<ScriptedPressure>) -> Vec<Instance> {
    let boat_scope = format!("sha256:{}", "b".repeat(64));
    let exe_scope = format!("sha256:{}", "e".repeat(64));
    let boat_econ = ScriptedEconomics::ok(boat_economics(&boat_scope, 114, 0, 32768, 0.036));
    let exe_econ = ScriptedEconomics::ok(exe_economics(&exe_scope));
    let local_loc = DataLocality {
        residency: Some(DataResidency::Local),
        region: Some("local".into()),
        jurisdiction: Some(DataJurisdiction::Local),
    };
    let mut out = vec![
        make_instance(
            "local",
            "firecracker",
            Some(57344),
            None,
            vec!["local"],
            false,
            Some(local_loc),
            None,
            Some(pressure),
        ),
        make_instance(
            "boat-dev",
            "boat",
            Some(32768),
            None,
            vec!["forge-dev", "rust"],
            false,
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_instance(
            "boat-android",
            "boat",
            Some(32768),
            None,
            vec!["android"],
            false,
            None,
            Some(boat_econ),
            None,
        ),
        make_instance(
            "exe-dev",
            "exe",
            Some(65536),
            None,
            vec!["forge-dev", "rust"],
            false,
            None,
            Some(exe_econ),
            None,
        ),
    ];
    for (idx, name) in ["daytona", "e2b", "modal", "vercel"].iter().enumerate() {
        let rate = 0.15 + (idx as f64) * 0.05;
        out.push(make_instance(
            name,
            "payg",
            Some(65536),
            Some(Cost {
                per_hour: rate,
                currency: "USD".into(),
            }),
            vec![],
            false,
            None,
            Some(ScriptedEconomics::ok(payg_economics(
                name,
                rate,
                65536,
                DataResidency::Us,
                DataJurisdiction::UsEntity,
            ))),
            None,
        ));
    }
    for idx in 0..6 {
        out.push(make_instance(
            &format!("cat-{idx}"),
            "catalog",
            Some(32768),
            Some(Cost {
                per_hour: 0.25,
                currency: "USD".into(),
            }),
            vec![],
            true,
            None,
            None,
            None,
        ));
    }
    assert_eq!(out.len(), 14);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scale_150_providers_brief_cursor_advise_latency_alert_budget_and_eu_residency() {
    // 1. Default 14-provider fixture must fit <= 1,536 bytes.
    let default_instances = build_default_14_fixture(ScriptedPressure::new(
        PressureBand::Quiet,
        0.14,
        44000,
        57344,
        0,
    ));
    let default_ids: Vec<String> = default_instances.iter().map(|i| i.id.to_string()).collect();
    let default_refs: Vec<&str> = default_ids.iter().map(String::as_str).collect();
    let default_rig =
        open_compute_rig(default_instances, BTreeSet::new(), BTreeSet::new(), "local");
    observe_all_and_wait_providers(&default_rig.daemon, &default_refs, 14, "obs-14").await;
    let default_brief = default_rig
        .daemon
        .view(ViewRequest {
            view: "compute-brief".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("default compute-brief");
    let default_bytes = serde_json::to_vec(&default_brief.rows[0])
        .expect("json")
        .len();
    eprintln!("compute-brief default (14 providers) bytes = {default_bytes}");
    assert!(
        default_bytes <= 1536,
        "14-provider default compute-brief ({default_bytes} B) exceeded 1536 B limit"
    );
    default_rig.daemon.stop();
    let _ = default_rig.thread.join();

    // 2. Exact 150-provider WS5 fixture: compute-brief <= 2,048 B, active_pools grouping, atomic Cursor.
    {
        let fixture = build_ws5_150_fixture(ScriptedPressure::new(
            PressureBand::Saturated,
            0.88,
            11240,
            57344,
            2,
        ));
        let rig = open_compute_rig(fixture.instances, BTreeSet::new(), BTreeSet::new(), "local");
        let active_ids = [
            "local",
            "boat",
            "boat-android",
            "boat-dev",
            "boat-app-core",
            "boat-app-full",
            "exe",
            "exe-dev",
            "daytona",
            "e2b",
            "modal",
            "vercel",
            "gcp-us",
            "aws-us",
            "fly-us",
            "payg-heavy",
        ];
        observe_all_and_wait_providers(&rig.daemon, &active_ids, 150, "obs-150-1").await;

        let brief_page = rig
            .daemon
            .view(ViewRequest {
                view: "compute-brief".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("150-provider compute-brief");
        let active_providers_page = rig
            .daemon
            .view(ViewRequest {
                view: "providers".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::from([("active_only".into(), "true".into())]),
                context: Default::default(),
            })
            .await
            .expect("providers?active_only=true");

        assert_eq!(brief_page.rows.len(), 1);
        let brief_row = &brief_page.rows[0];
        let brief_bytes = serde_json::to_vec(brief_row).expect("json").len();
        eprintln!("compute-brief 150-provider bytes = {brief_bytes}");
        assert!(
            brief_bytes <= 2048,
            "150-provider compute-brief ({brief_bytes} B) exceeded 2048 B hard cap: {brief_row}"
        );

        // Zero omissions of active pools, grouped by economics.account_scope.
        let active_pools = brief_row["active_pools"].as_array().expect("active_pools");
        assert_eq!(
            active_pools.len(),
            3,
            "expected exactly 3 active pools (local + boat + exe), got {active_pools:?}"
        );
        let local_pool = active_pools
            .iter()
            .find(|p| p["pool"] == "local")
            .expect("local pool present");
        assert_eq!(local_pool["billing_model"], "local_free");

        let boat_pool = active_pools
            .iter()
            .find(|p| p["pool"] == "boat")
            .expect("boat pool present");
        assert_eq!(boat_pool["billing_model"], "included_pool");
        assert_eq!(boat_pool["starts_24h"], "114/200");
        assert_eq!(
            boat_pool["profiles"].as_array().map(Vec::len),
            Some(5),
            "all 5 boat-* profiles must be preserved under shared account_scope: {boat_pool:?}"
        );

        let exe_pool = active_pools
            .iter()
            .find(|p| p["pool"] == "exe")
            .expect("exe pool present");
        assert_eq!(exe_pool["billing_model"], "included_pool");
        assert_eq!(exe_pool["residency"], "eu");
        assert_eq!(exe_pool["paused_usd_h"], 0.0);
        assert_eq!(
            exe_pool["profiles"].as_array().map(Vec::len),
            Some(2),
            "both exe and exe-dev profiles must be preserved: {exe_pool:?}"
        );

        assert_eq!(brief_row["payg_summary"]["count"], 8);
        assert_eq!(brief_row["catalog_omitted"], 134);
        assert_eq!(
            active_providers_page.rows.len(),
            16,
            "providers?active_only=true must return 1 local + 5 boat + 2 exe + 8 payg = 16 rows"
        );

        // Atomic single-seq Cursor alignment across compute-brief and providers?active_only=true.
        let cursor_1: Cursor = brief_page.cursor;
        assert_eq!(
            cursor_1, active_providers_page.cursor,
            "compute-brief and providers?active_only=true must share identical atomic Cursor"
        );
        assert!(
            serde_json::to_value(cursor_1.seq)
                .expect("seq")
                .as_u64()
                .is_some_and(|n| n >= 1),
            "Cursor seq must be non-zero"
        );

        // Trigger a fresh providers.observe.v1 (mutating boat quota) and verify both Views advance to the same seq.
        let boat_scope = format!("sha256:{}", "b".repeat(64));
        fixture.boat_econ.set(EconStub::Ok(Box::new(boat_economics(
            &boat_scope,
            120,
            0,
            32768,
            0.036,
        ))));
        accepted(
            &rig.daemon,
            intent("obs-150-2", sw_family_compute::PROVIDERS_OBSERVE, json!({})),
        )
        .await;
        until(
            &rig.daemon,
            "compute-brief reflects 120/200 starts",
            || async {
                let page = rig
                    .daemon
                    .view(ViewRequest {
                        view: "compute-brief".into(),
                        operation: None,
                        budget: Budget::default(),
                        offset: 0,
                        principal: None,
                        delegation: None,
                        arguments: BTreeMap::new(),
                        context: Default::default(),
                    })
                    .await
                    .expect("brief");
                page.rows.first().is_some_and(|row| {
                    row["active_pools"]
                        .as_array()
                        .is_some_and(|pools| pools.iter().any(|p| p["starts_24h"] == "120/200"))
                })
            },
        )
        .await;

        let brief_page_2 = rig
            .daemon
            .view(ViewRequest {
                view: "compute-brief".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("compute-brief 2");
        let providers_page_2 = rig
            .daemon
            .view(ViewRequest {
                view: "providers".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::from([("active_only".into(), "true".into())]),
                context: Default::default(),
            })
            .await
            .expect("providers 2");

        assert_eq!(
            brief_page_2.cursor, providers_page_2.cursor,
            "post-observe Cursor must remain aligned across compute-brief and providers"
        );
        assert_ne!(
            brief_page_2.cursor.seq, cursor_1.seq,
            "Cursor seq must advance after providers.observe.v1 commit"
        );
        let boat_pool_2 = brief_page_2.rows[0]["active_pools"]
            .as_array()
            .expect("pools")
            .iter()
            .find(|p| p["pool"] == "boat")
            .expect("boat pool 2");
        assert_eq!(boat_pool_2["starts_24h"], "120/200");

        rig.daemon.stop();
        let _ = rig.thread.join();
    }

    // 3. Consolidated 150-provider advise latency (< 15 ms in gates), PAYG guard, EU residency,
    //    and SW_BILLING_UNMANAGEABLE spillover — executed sequentially after brief/cursor rig
    //    stops so no second 150-provider Daemon contends with the latency measurement.
    let fixture = build_ws5_150_fixture(ScriptedPressure::new(
        PressureBand::Saturated,
        0.91,
        9200,
        57344,
        2,
    ));
    let running = BTreeSet::from([
        "boat-dev".to_owned(),
        "boat-android".to_owned(),
        "exe-dev".to_owned(),
    ]);
    let boat_scope = format!("sha256:{}", "b".repeat(64));
    fixture.boat_econ.set(EconStub::Ok(Box::new(boat_economics(
        &boat_scope,
        114,
        2,
        32768,
        0.036,
    ))));
    let mut exe_econ_val = exe_economics(&format!("sha256:{}", "e".repeat(64)));
    if let Some(q) = exe_econ_val.quotas.as_mut()
        && let Some(active) = q.active_sandboxes.as_mut()
    {
        active.used = 1;
        active.remaining = Some(24);
    }
    fixture.exe_econ.set(EconStub::Ok(Box::new(exe_econ_val)));

    let rig = open_compute_rig(fixture.instances, BTreeSet::new(), running, "local");
    let d = &rig.daemon;
    let active_ids = [
        "local",
        "boat",
        "boat-android",
        "boat-dev",
        "boat-app-core",
        "boat-app-full",
        "exe",
        "exe-dev",
        "daytona",
        "e2b",
        "modal",
        "vercel",
        "gcp-us",
        "aws-us",
        "fly-us",
        "payg-heavy",
    ];
    observe_all_and_wait_providers(d, &active_ids, 150, "obs-adv-150").await;

    // 1. compute.advise.v1 latency < 15 ms on the 150-provider fixture.
    let advise_decl = rig
        .composition
        .registry
        .get(&CapabilityName::new(sw_names::COMPUTE_ADVISE_V1).expect("cap"))
        .expect("advise decl");
    let Effect::RepeatableRead(advise_handler) = &advise_decl.effect else {
        panic!("expected RepeatableRead");
    };
    let advise_args = json!({
        "workload": "rust-check",
        "command": "cargo test --workspace",
        "tags": ["forge-dev"],
        "memory_mib": 8192
    });
    let warm_call = DirectCall::new(
        advise_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
        advise_args.clone(),
    )
    .expect("warm call");
    let Interacted::Done(receipt) = advise_handler
        .interact(warm_call.call(), None)
        .await
        .expect("advise on 150 providers")
    else {
        panic!("expected Done");
    };

    const LATENCY_SAMPLES: usize = 5;
    let clock = SystemClock;
    let started = clock.awake();
    for i in 0..LATENCY_SAMPLES {
        let sample_call = DirectCall::new(
            advise_decl,
            OperationId::from_parts(Timestamp::UNIX_EPOCH, 2 + i as u128),
            advise_args.clone(),
        )
        .expect("sample call");
        let Interacted::Done(_) = advise_handler
            .interact(sample_call.call(), None)
            .await
            .expect("advise sample")
        else {
            panic!("expected Done");
        };
    }
    let elapsed = clock.awake().saturating_sub(started);
    let avg_ms = (elapsed.as_secs_f64() * 1000.0) / (LATENCY_SAMPLES as f64);
    let budget_ms = if cfg!(debug_assertions) { 250.0 } else { 15.0 };
    eprintln!(
        "compute.advise.v1 avg latency on 150 providers ({LATENCY_SAMPLES} runs) = {avg_ms:.3} ms (budget < {budget_ms:.1} ms, debug_assertions={})",
        cfg!(debug_assertions)
    );
    assert!(
        avg_ms < budget_ms,
        "compute.advise.v1 avg took {avg_ms:.3} ms on 150 providers (budget < {budget_ms:.1} ms)"
    );
    assert_eq!(receipt.native["decision"], "remote");
    assert!(
        matches!(
            receipt.native["instance"].as_str(),
            Some("boat-dev" | "exe-dev")
        ),
        "expected included_pool forge-dev instance, got {:?}",
        receipt.native
    );

    // Pre-alert, Android workload routes to boat-android (included_pool).
    let op_android_pre = accepted(
        d,
        intent(
            "adv-150-android-pre",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"workload": "android-apk", "tags": ["android"], "memory_mib": 16384}),
        ),
    )
    .await;
    let res_android_pre = settled(d, op_android_pre)
        .await
        .result
        .expect("android pre");
    assert_eq!(res_android_pre.output["decision"], "remote");
    assert_eq!(res_android_pre.output["instance"], "boat-android");
    assert_eq!(res_android_pre.output["billing_model"], "included_pool");

    // 2. Zero silent PAYG selection when allow_payg is false/unset.
    let op_payg_unset = accepted(
        d,
        intent(
            "adv-150-payg-unset",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"tags": ["payg-only"], "memory_mib": 16384}),
        ),
    )
    .await;
    let res_unset = settled(d, op_payg_unset).await.result.expect("unset");
    assert_eq!(res_unset.output["decision"], "ask_approval");
    assert_eq!(res_unset.output["needs_approval"], true);
    assert_eq!(res_unset.output["instance"], "payg-heavy");
    assert_eq!(res_unset.output["billing_model"], "payg");

    let op_payg_false = accepted(
        d,
        intent(
            "adv-150-payg-false",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"tags": ["payg-only"], "memory_mib": 16384, "allow_payg": false}),
        ),
    )
    .await;
    let res_false = settled(d, op_payg_false).await.result.expect("false");
    assert_eq!(res_false.output["decision"], "ask_approval");
    assert_eq!(res_false.output["needs_approval"], true);

    let op_payg_true = accepted(
        d,
        intent(
            "adv-150-payg-true",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"tags": ["payg-only"], "memory_mib": 16384, "allow_payg": true}),
        ),
    )
    .await;
    let res_true = settled(d, op_payg_true).await.result.expect("true");
    assert_eq!(res_true.output["decision"], "remote");
    assert_eq!(res_true.output["needs_approval"], false);
    assert_eq!(res_true.output["instance"], "payg-heavy");

    // 3. 100% residency: eu enforcement across all 150 providers (never schedules on US boat-*).
    let op_eu_forge = accepted(
        d,
        intent(
            "adv-150-eu-forge",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"residency": "eu", "tags": ["forge-dev"], "memory_mib": 16384}),
        ),
    )
    .await;
    let res_eu_forge = settled(d, op_eu_forge).await.result.expect("eu forge");
    assert_eq!(res_eu_forge.output["decision"], "remote");
    assert_eq!(res_eu_forge.output["instance"], "exe-dev");

    // Asking for `residency: eu` + `tags: ["android"]` (only US `boat-android` has `android`)
    // must REFUSE rather than routing to US `boat-android`.
    let op_eu_android = accepted(
        d,
        intent(
            "adv-150-eu-android",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"residency": "eu", "tags": ["android"], "memory_mib": 16384}),
        ),
    )
    .await;
    let res_eu_android = settled(d, op_eu_android).await.result.expect("eu android");
    assert_eq!(
        res_eu_android.output["decision"], "refused",
        "EU residency must never fall back to US boat-android: {:?}",
        res_eu_android.output
    );

    // Verify placement.plan.v1 across all 150 providers under residency=eu + allow_payg=false.
    let providers_view = d
        .view(ViewRequest {
            view: "providers".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("providers");
    let fleet: Vec<FleetProvider> = providers_view
        .rows
        .iter()
        .map(|held| FleetProvider {
            owner: d.info().id.to_string(),
            row: serde_json::from_value::<ProviderRow>(held["current"].clone()).expect("row"),
        })
        .collect();
    assert_eq!(fleet.len(), 150);

    let eu_req = Requirements {
        architecture: None,
        memory_mib: 8192,
        persistence: None,
        isolation: None,
        capabilities: vec![],
        providers: vec![],
        locality: Some(Locality::Fleet),
        budget_per_hour: None,
        residency: Some(ResidencyAsked::Eu),
        jurisdiction: None,
        region: None,
        tags: vec![],
        workload_shape: Some(WorkloadShape::LongBuild),
        prefer_remote: None,
        allow_payg: Some(false),
    };
    let eu_plan = compose_fleet_with_alerts(
        eu_req,
        &fleet,
        &d.info().id.to_string(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        Timestamp::UNIX_EPOCH,
        8,
    )
    .expect("eu plan");
    assert!(
        eu_plan.candidates.iter().filter(|c| c.accepted).all(|c| {
            c.data_locality.as_ref().and_then(|dl| dl.residency) == Some(DataResidency::Eu)
        }),
        "all accepted EU candidates must have EU residency"
    );
    assert!(
        eu_plan
            .candidates
            .iter()
            .filter(|c| c.instance.starts_with("boat"))
            .all(|c| !c.accepted && c.reasons.iter().any(|r| r.code == ReasonCode::Residency)),
        "all US boat-* candidates must be rejected with Residency under EU filter"
    );
    assert!(
        eu_plan
            .candidates
            .iter()
            .filter(|c| c.billing_model == Some(BillingModel::Payg))
            .all(|c| !c.accepted
                && c.reasons
                    .iter()
                    .any(|r| r.code == ReasonCode::PaygDisallowed)),
        "all PAYG candidates must be rejected with PaygDisallowed when allow_payg=false"
    );

    // 4. SW_BILLING_UNMANAGEABLE excludes boat pool and routes to healthy exe-dev.
    fixture
        .boat_econ
        .set(EconStub::AuthFail("401 unauthorized token expired".into()));
    accepted(
        d,
        intent(
            "obs-150-alert",
            sw_family_compute::PROVIDERS_OBSERVE,
            json!({}),
        ),
    )
    .await;

    until(d, "notifications SW_BILLING_UNMANAGEABLE alert", || async {
        let notifs = d
            .view(ViewRequest {
                view: "notifications".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("notifications");
        notifs.rows.iter().any(|r| {
            r.pointer("/current/reason").and_then(Value::as_str)
                == Some(SW_BILLING_UNMANAGEABLE.as_str())
                && r.pointer("/current/status").and_then(Value::as_str) == Some("alerting")
        })
    })
    .await;

    let brief_alert = d
        .view(ViewRequest {
            view: "compute-brief".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("brief after alert");
    let brief_alert_bytes = serde_json::to_vec(&brief_alert.rows[0])
        .expect("json")
        .len();
    assert!(
        brief_alert_bytes <= 2048,
        "compute-brief with alerts ({brief_alert_bytes} B) exceeded 2048 B"
    );
    let alerts = brief_alert.rows[0]["alerts"]
        .as_array()
        .expect("alerts array");
    assert!(
        alerts.iter().any(|a| {
            a.as_str()
                .is_some_and(|s| s.contains(SW_BILLING_UNMANAGEABLE.as_str()))
        }),
        "compute-brief must surface SW_BILLING_UNMANAGEABLE alert: {alerts:?}"
    );

    let op_spillover = accepted(
        d,
        intent(
            "adv-150-spillover",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"workload": "rust-check", "tags": ["forge-dev"], "memory_mib": 8192}),
        ),
    )
    .await;
    let res_spillover = settled(d, op_spillover).await.result.expect("spillover");
    assert_eq!(res_spillover.output["decision"], "remote");
    assert_eq!(
        res_spillover.output["instance"], "exe-dev",
        "SW_BILLING_UNMANAGEABLE on boat must exclude boat-* and route to exe-dev: {:?}",
        res_spillover.output
    );

    // Under SW_BILLING_UNMANAGEABLE on boat, boat-android is also excluded cleanly (never scheduled).
    let op_android_alert = accepted(
        d,
        intent(
            "adv-150-android-alert",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"workload": "android-apk", "tags": ["android"], "memory_mib": 16384}),
        ),
    )
    .await;
    let res_android_alert = settled(d, op_android_alert)
        .await
        .result
        .expect("android alert");
    assert_ne!(
        res_android_alert
            .output
            .get("instance")
            .and_then(Value::as_str),
        Some("boat-android"),
        "SW_BILLING_UNMANAGEABLE must exclude boat-android"
    );
    assert_eq!(res_android_alert.output["decision"], "refused");

    // If exe also fails billing/auth, advice falls back to local (never boat and never silent payg).
    fixture
        .exe_econ
        .set(EconStub::AuthFail("401 unauthorized token expired".into()));
    accepted(
        d,
        intent(
            "obs-150-alert-exe",
            sw_family_compute::PROVIDERS_OBSERVE,
            json!({}),
        ),
    )
    .await;
    until(d, "compute-brief surfaces exe billing alert", || async {
        let page = d
            .view(ViewRequest {
                view: "compute-brief".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("brief");
        page.rows.first().is_some_and(|row| {
            row["alerts"].as_array().is_some_and(|alerts| {
                alerts.iter().any(|a| {
                    a.as_str().is_some_and(|s| {
                        s.contains(SW_BILLING_UNMANAGEABLE.as_str()) && s.contains("exe-dev")
                    })
                })
            })
        })
    })
    .await;

    let op_local_fallback = accepted(
        d,
        intent(
            "adv-150-local-fallback",
            sw_names::COMPUTE_ADVISE_V1,
            json!({"workload": "rust-check", "memory_mib": 8192}),
        ),
    )
    .await;
    let res_local_fallback = settled(d, op_local_fallback)
        .await
        .result
        .expect("local fallback");
    assert_eq!(
        res_local_fallback.output["decision"], "local",
        "when both boat and exe have billing alerts, advice must fall back to local rather than boat or silent payg: {:?}",
        res_local_fallback.output
    );
    assert_eq!(res_local_fallback.output["instance"], "local");

    d.stop();
    let _ = rig.thread.join();
}

#[derive(Debug, Default)]
struct StubCloud {
    created_meta: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    machines: Mutex<BTreeMap<String, (String, u64)>>,
}

impl StubCloud {
    fn res(name: &str, state: &str, generation: u64) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(generation),
            state: MachineState::from_word(state),
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        }
    }
}

impl Inventory for StubCloud {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let held = self.machines.lock().unwrap_or_else(PoisonError::into_inner);
        let page = InventoryPage {
            resources: held.iter().map(|(n, (s, g))| Self::res(n, s, *g)).collect(),
            coverage: vec![PageCoverage {
                scope: sw_compute::CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: None,
            not_modified: false,
        };
        Box::pin(async move { Ok(page) })
    }
}

impl Lifecycle for StubCloud {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let state = match request.action {
            LifecycleAction::Start => "running",
            LifecycleAction::Stop => "stopped",
        };
        let resource = Self::res(&request.resource, state, 2);
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: request.action,
                resource,
                changed: true,
                repeated: false,
                native: json!({}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "stub".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for StubCloud {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: json!({}),
        })
    }

    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let receipt = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "sbx".into());
                self.created_meta
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(n.clone(), metadata);
                self.machines
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(n.clone(), ("stopped".into(), 1));
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource: Self::res(&n, "stopped", 1),
                    repeated: false,
                    native: json!({}),
                })
            }
            AllocationRequest::Delete { id, generation } => Ok(AllocationReceipt {
                action: Action::DELETE,
                resource: Self::res(&id.0, "destroyed", generation.0 + 1),
                repeated: false,
                native: json!({}),
            }),
        };
        Box::pin(async move { receipt })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "stub".into(),
                    native: json!({}),
                },
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_allowance_lease_stamping_and_reap_lifecycle() {
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T10:00:00Z".parse().expect("ts"),
    ));
    let payg_stub = Arc::new(StubCloud::default());
    let eu_stub = Arc::new(StubCloud::default());

    let mut composer = Composer::new();
    let mut payg_inst = make_instance(
        "payg-us",
        "payg",
        Some(32768),
        Some(Cost {
            per_hour: 0.4,
            currency: "USD".into(),
        }),
        vec![],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        Some(ScriptedEconomics::ok(payg_economics(
            "payg-us",
            0.4,
            32768,
            DataResidency::Us,
            DataJurisdiction::UsEntity,
        ))),
        None,
    );
    payg_inst.inventory = Some(payg_stub.clone());
    payg_inst.allocator = Some(payg_stub.clone());
    payg_inst.lifecycle = Some(payg_stub);
    composer.instance(payg_inst);

    let mut eu_inst = make_instance(
        "exe-dev",
        "exe",
        Some(65536),
        None,
        vec!["forge-dev"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        Some(ScriptedEconomics::ok(exe_economics("sha256:eu-scope"))),
        None,
    );
    eu_inst.inventory = Some(eu_stub.clone());
    eu_inst.allocator = Some(eu_stub.clone());
    eu_inst.lifecycle = Some(eu_stub.clone());
    composer.instance(eu_inst);

    register_machines(
        &mut composer,
        &MachinesSettings {
            host: "exe-dev".into(),
            idle_timeout: Some(SignedDuration::from_mins(30)),
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs: BTreeMap::new(),
            profiles: BTreeMap::new(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("register machines");

    let composition = composer.compose(1).expect("compose");
    let dir = tempfile::tempdir().expect("tempdir");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: test_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(77)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let delegation = Delegation {
        for_person: "example@gate".parse().expect("principal"),
        ceiling: "offload".into(),
        expires: "2026-11-28T00:00:00Z".parse().expect("ts"),
        granted_by: DecisionId::from_parts(Timestamp::UNIX_EPOCH, 1),
        proxy: None,
        compute_allowance: Some(ComputeAllowance {
            allow_billing_models: vec!["local_free".into(), "included_pool".into()],
            payg_max_usd_per_run: Some(0.0),
            max_concurrent_sandboxes: Some(4),
            default_lease_minutes: Some(15),
            require_residency: Some("eu".into()),
        }),
    };

    let stage_decl = composition
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").expect("cap"))
        .expect("stage decl");
    let Effect::ReconcilableWrite(stage_handler) = &stage_decl.effect else {
        panic!("expected ReconcilableWrite");
    };

    // Disallowed PAYG + non-EU create must be refused with SW_MACHINE_ALLOWANCE.
    let bad = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 11),
        json!({"operation": "create", "machine": "offload-bad", "instance": "payg-us"}),
    )
    .expect("direct bad");
    let err = stage_handler
        .interact(
            EffectCall {
                delegation: Some(&delegation),
                ..bad.call()
            },
            None,
        )
        .await
        .expect_err("PAYG + non-EU must be refused");
    assert_eq!(err.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    // Allowed EU included_pool create with reap_action="delete" stamps sw.managed=true,
    // forge.lease_until = 10:00 + 15m = 10:15Z, and sw.reap_action="delete".
    let ok = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 12),
        json!({
            "operation": "create",
            "machine": "offload-eu-1",
            "instance": "exe-dev",
            "reap_action": "delete"
        }),
    )
    .expect("direct ok");
    let Interacted::Done(_) = stage_handler
        .interact(
            EffectCall {
                delegation: Some(&delegation),
                ..ok.call()
            },
            None,
        )
        .await
        .expect("EU create ok")
    else {
        panic!("expected Done");
    };

    let mut meta = eu_stub
        .created_meta
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get("offload-eu-1")
        .cloned()
        .expect("stamped metadata");
    assert_eq!(meta.get(META_MANAGED).map(String::as_str), Some("true"));
    let lease_str = meta
        .get(META_LEASE_UNTIL)
        .expect("forge.lease_until stamped");
    assert_eq!(lease_str, "2026-11-27T10:15:00Z");
    assert!(parse_lease_until(lease_str).is_some());

    // Ephemeral offload contract: forge.reap_action must be "delete" (never "destroy", which is
    // unrecognized by ReapAction::parse and silently falls back to Stop).
    let stamped_reap_action = meta
        .get(META_REAP_ACTION)
        .expect("forge.reap_action stamped");
    assert_eq!(stamped_reap_action, "delete");
    assert_eq!(
        ReapAction::parse(stamped_reap_action),
        Some(ReapAction::Delete)
    );
    assert_eq!(ReapAction::parse("delete"), Some(ReapAction::Delete));
    assert_eq!(ReapAction::parse("destroy"), None);
    assert_ne!(ReapAction::parse("destroy"), Some(ReapAction::Delete));

    // Verify stamped metadata integrates with machine.reap.v1 5-guard evaluation without a second
    // reaper and without manually overwriting forge.reap_action.
    meta.insert(META_OWNER_DAEMON.into(), "dmn_laptop".into());
    meta.insert(META_ACCOUNT_SCOPE.into(), "sha256:eu-scope".into());
    let candidate = ReapCandidate {
        machine: "exe-dev/offload-eu-1".into(),
        provider_instance: "exe-dev".into(),
        account_scope: Some("sha256:eu-scope".into()),
        metadata: meta,
        verified_live_at: Some("2026-11-27T10:20:00Z".parse().expect("ts")),
    };

    // Before lease_until (10:10Z): never reaped.
    let before = ReapPolicyContext {
        self_daemon_id: "dmn_primary".into(),
        now: "2026-11-27T10:10:00Z".parse().expect("ts"),
        designated_reaper: true,
        designated_reaper_scopes: std::collections::BTreeSet::new(),
        provider_qualification: sw_family_machines::reap::ProviderReapQualification::qualified(),
        owner_liveness: OwnerLiveness::Dead {
            last_heartbeat: Some("2026-11-27T10:00:00Z".parse().expect("ts")),
        },
        clock_gaps_since_verify: Vec::new(),
        lease_expiry_grace: DEFAULT_LEASE_EXPIRY_GRACE,
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &before),
        ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
    );

    // Past lease_until (10:20Z), owner healthy: never reaped.
    let healthy = ReapPolicyContext {
        now: "2026-11-27T10:20:00Z".parse().expect("ts"),
        owner_liveness: OwnerLiveness::Healthy {
            last_heartbeat: Some("2026-11-27T10:19:50Z".parse().expect("ts")),
        },
        ..before.clone()
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &healthy),
        ReapDecision::Skip(ReapSkipReason::OwnerDaemonHealthy)
    );

    // Past lease_until (10:20Z), owner dead, designated Layer-3 reaper on qualified provider: reaped!
    let expired_dead = ReapPolicyContext {
        now: "2026-11-27T10:20:00Z".parse().expect("ts"),
        ..before
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &expired_dead),
        ReapDecision::Reap(ReapAction::Delete)
    );

    // Ensure "destroy" is never treated as Delete (it falls back to Stop).
    let mut destroy_meta = candidate.metadata.clone();
    destroy_meta.insert(META_REAP_ACTION.into(), "destroy".into());
    let destroy_candidate = ReapCandidate {
        metadata: destroy_meta,
        ..candidate
    };
    assert_eq!(
        evaluate_reap_candidate(&destroy_candidate, &expired_dead),
        ReapDecision::Reap(ReapAction::Stop)
    );
    assert_ne!(
        evaluate_reap_candidate(&destroy_candidate, &expired_dead),
        ReapDecision::Reap(ReapAction::Delete)
    );

    daemon.stop();
    let _ = thread.join();
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    #[serde(default)]
    repo_dir: Option<String>,
    #[serde(default)]
    preserve_paths: Vec<String>,
    workloads: BTreeMap<String, Workload>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    #[serde(default)]
    description: Option<String>,
    command: String,
    #[serde(default)]
    memory_mib: Option<u64>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    shape: Option<String>,
    #[serde(default)]
    estimated_duration_secs: Option<u64>,
    #[serde(default)]
    shards: Option<u32>,
    #[serde(default)]
    strategy: Option<String>,
    #[serde(default)]
    wait_ports: Vec<WaitPort>,
    #[serde(default)]
    overlays: Vec<OverlaySpec>,
    #[serde(default)]
    artifacts: Vec<String>,
    #[serde(default)]
    pull_dest: Option<String>,
    #[serde(default)]
    prefer_remote: Option<bool>,
    #[serde(default)]
    needs_vpn: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitPort {
    port: u16,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlaySpec {
    local: String,
    guest: String,
}

fn check_safe_rel(path: &str) -> bool {
    let trimmed = path.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('~')
        && !trimmed.contains('\\')
        && !trimmed.split('/').any(|seg| seg == "..")
}

#[test]
fn shipped_workload_manifests_satisfy_offload_overlay_and_artifact_contracts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifests = [
        (
            ".somewhere/workloads.yaml",
            vec!["check", "smoke", "targeted", "stress", "build-swd-linux"],
        ),
        (
            "docs/machines/examples/android-workloads.yaml",
            vec!["android-apk", "android-test"],
        ),
    ];

    for (rel_path, expected_workloads) in manifests {
        let text = std::fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|e| panic!("failed reading {rel_path}: {e}"));
        let parsed: Manifest = serde_saphyr::from_str(&text)
            .unwrap_or_else(|e| panic!("failed parsing {rel_path}: {e}"));
        assert_eq!(parsed.version, 1, "{rel_path} version must be 1");
        if let Some(repo_dir) = &parsed.repo_dir {
            assert!(
                repo_dir.starts_with('/') && !repo_dir.split('/').any(|s| s == ".."),
                "{rel_path} invalid repo_dir: {repo_dir}"
            );
        }
        for p in &parsed.preserve_paths {
            assert!(check_safe_rel(p), "{rel_path} unsafe preserve_path: {p}");
        }
        for expected in expected_workloads {
            assert!(
                parsed.workloads.contains_key(expected),
                "{rel_path} missing expected workload {expected}"
            );
        }
        for (name, w) in &parsed.workloads {
            assert!(
                !w.command.trim().is_empty(),
                "{rel_path}:{name} empty command"
            );
            let _ = (
                &w.description,
                w.memory_mib,
                w.estimated_duration_secs,
                w.shards,
                w.prefer_remote,
                w.needs_vpn,
            );
            if let Some(shape) = &w.shape {
                assert!(
                    matches!(
                        shape.as_str(),
                        "burst_cpu" | "interactive" | "long_build" | "fanout"
                    ),
                    "{rel_path}:{name} unknown shape {shape}"
                );
            }
            if w.strategy.as_deref() == Some("overlay") {
                assert!(
                    !w.overlays.is_empty(),
                    "{rel_path}:{name} overlay strategy must declare overlays"
                );
                assert!(
                    !w.wait_ports.is_empty(),
                    "{rel_path}:{name} overlay strategy must declare wait_ports"
                );
                for ov in &w.overlays {
                    assert!(
                        check_safe_rel(&ov.local),
                        "{rel_path}:{name} unsafe overlay local {}",
                        ov.local
                    );
                    assert!(
                        ov.guest.starts_with('/') && !ov.guest.split('/').any(|s| s == ".."),
                        "{rel_path}:{name} invalid overlay guest {}",
                        ov.guest
                    );
                }
                for wp in &w.wait_ports {
                    assert!(wp.port > 0, "{rel_path}:{name} port must be > 0");
                    let _ = wp.timeout_secs;
                    for p in &wp.paths {
                        assert!(
                            p.starts_with('/'),
                            "{rel_path}:{name} invalid wait_port path {p}"
                        );
                    }
                }
            }
            for art in &w.artifacts {
                assert!(
                    check_safe_rel(art),
                    "{rel_path}:{name} unsafe artifact glob {art}"
                );
            }
            if let Some(dest) = &w.pull_dest {
                assert!(
                    check_safe_rel(dest),
                    "{rel_path}:{name} unsafe pull_dest {dest}"
                );
            }
            assert!(
                !w.tags.is_empty(),
                "{rel_path}:{name} must specify warm snapshot tags"
            );
        }
    }
}
