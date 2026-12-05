//! M3 compute offloading behavioral tests:
//! - `providers` View `?active_only=true` filtering (`catalog_only`, `active`)
//! - `compute-brief` `Packet` byte budgets (`<= 1,536` default / `<= 2,048` at 150 providers),
//!   atomic single-`seq` `Cursor`, `account_scope` grouping, `HostPressure`, alerts, `next_actions`
//! - `compute.advise.v1` Law 8 pre-commit argument redaction, `< 15s` local short-circuit,
//!   `reuse_bound`, `Saturated` remote/EU spillover, and zero silent `payg` fallback
//! - Placement hard filters (`tag_mismatch`, `payg_disallowed`, `billing_unmanageable`, EU) and
//!   congestion/headroom/WorkloadShape ranking
//! - `ComputeAllowance` delegation enforcement at `placement.apply.v1`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_compute::{
    Action, Allocation, Allowance, BillingModel, Constraints, Cost, DataJurisdiction, DataLocality,
    DataResidency, Economics, EconomicsSource, Factory, HostPressure, HostPressureSource, Instance,
    InstanceId, Isolation, ManualClock, Persistence, PlacementTerms, PressureBand, PriceTier,
    ProviderEconomics, ProviderError, ProviderKind, QuotaWindow, Quotas, reason as provider_reason,
};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Exit, Open, Started, driver};
use sw_family_compute::placement::{
    FleetProvider, Ledger, Owned, ReasonCode, compose_fleet_with_alerts, evaluate_with_alerts,
};
use sw_family_compute::providers::{Health, ProviderCapacity, ProviderRow};
use sw_family_compute::requirements::{Locality, Requirements, WorkloadShape};
use sw_family_compute::{ProviderFreshnessTracker, Settings, register_with_tracker};
use sw_kernel::reason::{SW_BILLING_UNMANAGEABLE, SW_EFFECT_FAILED};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, ComputeAllowance, DecisionId, Delegation, Effect,
    EffectCall, EffectError, EffectFuture, Execute, FoldSpec, KernelConfig, OperationId, Receipt,
    RngIds, SchemaDoc, ViewDecl, ViewRequest,
};
use sw_verb::snapshot::DirectCall;

use crate::world::{accepted, intent, policy, settled, until};

#[derive(Debug)]
struct ScriptedPressure(Mutex<HostPressure>);

impl ScriptedPressure {
    fn new(
        band: PressureBand,
        cpu_load_ratio: f64,
        mem_available_mib: u64,
        jobs: u32,
    ) -> Arc<Self> {
        Arc::new(Self(Mutex::new(HostPressure {
            cpu_load_ratio,
            mem_available_mib,
            mem_total_mib: 32768,
            active_heavy_jobs: jobs,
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

    fn auth_fail(msg: &str) -> Arc<Self> {
        Arc::new(Self(Mutex::new(EconStub::AuthFail(msg.into()))))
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
struct Inventory {
    unavailable: BTreeSet<String>,
}

impl Execute for Inventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let fail = self.unavailable.contains(&instance);
        Box::pin(async move {
            if fail {
                return Err(EffectError::new(
                    sw_kernel::Code::Failed,
                    SW_EFFECT_FAILED,
                    "simulated provider outage",
                ));
            }
            let mut output = Map::new();
            output.insert(
                "machines".into(),
                json!([{"machine": format!("{instance}/m-1"), "provider_instance": instance, "observed": "running", "state": "running"}]),
            );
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

fn base_factory() -> Factory {
    Factory {
        kind: ProviderKind::new("test").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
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
    capacity_mib: Option<u64>,
    cost: Option<Cost>,
    tags: Vec<&str>,
    catalog_only: bool,
    locality: Option<DataLocality>,
    econ: Option<Arc<dyn Economics>>,
    pressure: Option<Arc<dyn HostPressureSource>>,
) -> Instance {
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &base_factory());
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
    thread: std::thread::JoinHandle<Exit>,
    composition: &'static Composition,
}

fn open_compute_rig(instances: Vec<Instance>, unavailable: BTreeSet<String>, primary: &str) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    open_compute_rig_at(dir, instances, unavailable, primary)
}

fn open_compute_rig_at(
    dir: tempfile::TempDir,
    instances: Vec<Instance>,
    unavailable: BTreeSet<String>,
    primary: &str,
) -> Rig {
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
        Effect::RepeatableRead(Arc::new(Inventory { unavailable })),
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
        Settings {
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
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(91)),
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

async fn observe_all_inventory_and_providers(daemon: &Daemon, ids: &[&str], expected_rows: usize) {
    for id in ids {
        let key = format!("inv-{id}");
        let op = accepted(
            daemon,
            intent(&key, sw_family_compute::INVENTORY, json!({"instance": id})),
        )
        .await;
        settled(daemon, op).await;
    }
    accepted(
        daemon,
        intent("obs-providers", "providers.observe.v1", json!({})),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_only_filters_catalog_only_and_inactive_providers() {
    let instances = vec![
        make_instance(
            "local",
            Some(32768),
            None,
            vec!["rust"],
            false,
            None,
            None,
            None,
        ),
        make_instance(
            "aws-catalog",
            Some(32768),
            Some(Cost {
                per_hour: 0.2,
                currency: "USD".into(),
            }),
            vec![],
            true,
            None,
            None,
            None,
        ),
        make_instance(
            "down-cloud",
            Some(16384),
            Some(Cost {
                per_hour: 0.1,
                currency: "USD".into(),
            }),
            vec![],
            false,
            None,
            None,
            None,
        ),
    ];
    let unavailable = BTreeSet::from(["down-cloud".to_owned()]);
    let rig = open_compute_rig(instances, unavailable, "local");
    let d = &rig.daemon;
    observe_all_inventory_and_providers(d, &["local", "aws-catalog", "down-cloud"], 3).await;

    let unfiltered = d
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
        .expect("unfiltered");
    assert_eq!(unfiltered.rows.len(), 3);

    let active_only = d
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
        .expect("active_only");
    assert_eq!(active_only.rows.len(), 1);
    assert_eq!(active_only.rows[0]["current"]["instance"], "local");

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_brief_packet_fits_budgets_groups_scopes_and_surfaces_alerts() {
    let scope_boat = format!("sha256:{}", "a".repeat(64));
    let scope_exe = format!("sha256:{}", "b".repeat(64));
    let pressure = ScriptedPressure::new(PressureBand::Saturated, 1.45, 4096, 3);

    let boat_econ = |used_starts: u64, used_running: u64| {
        ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-27T10:00:00Z".into()),
            tiers: vec![PriceTier {
                size: "8c-16g".into(),
                vcpu: 8,
                memory_mib: 16384,
                running_usd_per_hour: 0.0,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: Some(Allowance {
                included_remaining_usd: Some(42.5),
                included_total_usd: Some(100.0),
                wallet_usd: None,
                renews_at: None,
            }),
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: used_running,
                    limit: 4,
                    remaining: Some(4 - used_running),
                    overage_usd_per_unit: None,
                }),
                starts_day: Some(QuotaWindow {
                    used: used_starts,
                    limit: 200,
                    remaining: Some(200 - used_starts),
                    overage_usd_per_unit: None,
                }),
                ..Quotas::default()
            }),
            account_scope: Some(scope_boat.clone()),
            server_ttl_exempt: true,
            data_locality: Some(DataLocality {
                residency: Some(DataResidency::Us),
                region: Some("iad1".into()),
                jurisdiction: Some(DataJurisdiction::UsEntity),
            }),
            notes: None,
        })
    };
    let exe_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "eu-4c".into(),
            vcpu: 4,
            memory_mib: 16384,
            running_usd_per_hour: 0.0,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: None,
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 2,
                remaining: Some(2),
                overage_usd_per_unit: None,
            }),
            starts_day: Some(QuotaWindow {
                used: 3,
                limit: 100,
                remaining: Some(97),
                overage_usd_per_unit: None,
            }),
            ..Quotas::default()
        }),
        account_scope: Some(scope_exe.clone()),
        server_ttl_exempt: true,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        notes: None,
    });

    let mut instances = vec![
        make_instance(
            "local",
            Some(32768),
            None,
            vec!["rust"],
            false,
            Some(DataLocality {
                residency: Some(DataResidency::Local),
                region: Some("local".into()),
                jurisdiction: Some(DataJurisdiction::Local),
            }),
            None,
            Some(pressure.clone()),
        ),
        make_instance(
            "boat-dev",
            Some(16384),
            None,
            vec!["rust", "warm"],
            false,
            None,
            Some(boat_econ(77, 1)),
            None,
        ),
        make_instance(
            "boat-stack-core",
            Some(32768),
            None,
            vec!["android"],
            false,
            None,
            Some(boat_econ(77, 1)),
            None,
        ),
        make_instance(
            "exe-dev",
            Some(16384),
            None,
            vec!["rust", "warm"],
            false,
            None,
            Some(exe_econ),
            None,
        ),
        make_instance(
            "aws-payg",
            Some(65536),
            Some(Cost {
                per_hour: 0.45,
                currency: "USD".into(),
            }),
            vec![],
            false,
            None,
            Some(ScriptedEconomics::auth_fail(
                "401 unauthorized token expired",
            )),
            None,
        ),
    ];
    for idx in 0..9 {
        instances.push(make_instance(
            &format!("cat-{idx}"),
            Some(16384),
            Some(Cost {
                per_hour: 0.1,
                currency: "USD".into(),
            }),
            vec![],
            true,
            None,
            None,
            None,
        ));
    }
    let ids: Vec<String> = instances.iter().map(|i| i.id.to_string()).collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &id_refs, 14).await;

    let brief = rig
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
        .expect("compute-brief");

    assert!(
        serde_json::to_value(brief.cursor.seq)
            .expect("seq")
            .as_u64()
            .is_some_and(|n| n >= 1),
        "atomic packet cut must emit non-zero Cursor seq"
    );
    assert_eq!(brief.rows.len(), 1);
    let current = &brief.rows[0];
    let encoded_len = serde_json::to_vec(current).expect("json").len();
    assert!(
        encoded_len <= 1536,
        "14-provider default brief ({encoded_len} bytes) exceeded 1536 bytes: {current}"
    );
    assert_eq!(current["host"]["band"], "saturated");
    assert_eq!(current["catalog_omitted"], 9);
    assert_eq!(current["payg_summary"]["count"], 1);
    assert_eq!(
        current["payg_summary"]["note"],
        "User approval required before PAYG spend; inspect placement.plan.v1."
    );
    let pools = current["active_pools"].as_array().expect("pools");
    assert_eq!(
        pools.len(),
        3,
        "local + boat-1/boat-2 (grouped under one account_scope) + exe-eu: {pools:?}"
    );
    let boat_pool = pools
        .iter()
        .find(|p| p["starts_24h"] == "77/200")
        .expect("boat pool");
    assert_eq!(boat_pool["profiles"].as_array().map(Vec::len), Some(2));
    let alerts = current["alerts"].as_array().expect("alerts");
    assert!(
        alerts.iter().any(|a| a
            .as_str()
            .is_some_and(|s| s.contains(SW_BILLING_UNMANAGEABLE.as_str()))),
        "expected SW_BILLING_UNMANAGEABLE in brief alerts: {alerts:?}"
    );
    let actions: Vec<&str> = current["next_actions"]
        .as_array()
        .expect("next_actions")
        .iter()
        .filter_map(|a| a["capability"].as_str())
        .collect();
    assert!(actions.contains(&"compute.advise.v1"));
    assert!(actions.contains(&"placement.plan.v1"));

    rig.daemon.stop();
    let _ = rig.thread.join();

    // Scale check: 150 active providers must still stay <= 2,048 bytes hard cap.
    let mut scale_instances = vec![make_instance(
        "local",
        Some(32768),
        None,
        vec![],
        false,
        None,
        None,
        Some(ScriptedPressure::new(PressureBand::Moderate, 0.9, 8192, 1)),
    )];
    for i in 0..149 {
        let model = if i < 60 {
            BillingModel::IncludedPool
        } else {
            BillingModel::Payg
        };
        let scope = format!("sha256:{:064x}", i / 3);
        let econ = ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: model,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-27T10:00:00Z".into()),
            tiers: vec![PriceTier {
                size: format!("tier-{i}"),
                vcpu: 4,
                memory_mib: 8192,
                running_usd_per_hour: if model == BillingModel::Payg {
                    0.2
                } else {
                    0.0
                },
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: Some(Allowance {
                included_remaining_usd: Some(25.0),
                included_total_usd: Some(100.0),
                wallet_usd: None,
                renews_at: None,
            }),
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: 1,
                    limit: 5,
                    remaining: Some(4),
                    overage_usd_per_unit: None,
                }),
                starts_day: Some(QuotaWindow {
                    used: 10,
                    limit: 200,
                    remaining: Some(190),
                    overage_usd_per_unit: None,
                }),
                ..Quotas::default()
            }),
            account_scope: Some(scope),
            server_ttl_exempt: true,
            data_locality: None,
            notes: None,
        });
        scale_instances.push(make_instance(
            &format!("p-{i:03}"),
            Some(16384),
            (model == BillingModel::Payg).then_some(Cost {
                per_hour: 0.2,
                currency: "USD".into(),
            }),
            vec!["warm", "long-tag-value"],
            i >= 110,
            None,
            Some(econ),
            None,
        ));
    }
    let scale_ids: Vec<String> = scale_instances.iter().map(|i| i.id.to_string()).collect();
    let scale_refs: Vec<&str> = scale_ids.iter().map(String::as_str).collect();
    let srig = open_compute_rig(scale_instances, BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&srig.daemon, &scale_refs, 150).await;

    let sbrief = srig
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
    let s_bytes = serde_json::to_vec(&sbrief.rows[0]).expect("json").len();
    assert!(
        s_bytes <= 2048,
        "150-provider brief ({s_bytes} bytes) exceeded 2048 hard cap"
    );

    srig.daemon.stop();
    let _ = srig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_advise_routes_pressure_trivial_bound_payg_eu_and_redacts_secrets() {
    let pressure = ScriptedPressure::new(PressureBand::Saturated, 1.5, 4096, 3);
    let boat_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![],
        allowance: Some(Allowance {
            included_remaining_usd: Some(50.0),
            included_total_usd: Some(100.0),
            wallet_usd: None,
            renews_at: None,
        }),
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 4,
                remaining: Some(4),
                overage_usd_per_unit: None,
            }),
            starts_day: Some(QuotaWindow {
                used: 20,
                limit: 200,
                remaining: Some(180),
                overage_usd_per_unit: None,
            }),
            ..Quotas::default()
        }),
        account_scope: Some("boat-acct".into()),
        server_ttl_exempt: true,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        notes: None,
    });
    let exe_eu_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![],
        allowance: None,
        quotas: None,
        account_scope: Some("exe-acct".into()),
        server_ttl_exempt: true,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        notes: None,
    });
    let payg_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::Payg,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![],
        allowance: None,
        quotas: None,
        account_scope: Some("aws-acct".into()),
        server_ttl_exempt: false,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("eu-west-1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        notes: None,
    });

    let instances = vec![
        make_instance(
            "local",
            Some(8192),
            None,
            vec!["rust"],
            false,
            None,
            None,
            Some(pressure),
        ),
        make_instance(
            "boat-dev",
            Some(16384),
            None,
            vec!["rust", "warm"],
            false,
            None,
            Some(boat_econ),
            None,
        ),
        make_instance(
            "exe-dev",
            Some(16384),
            None,
            vec!["rust", "warm"],
            false,
            None,
            Some(exe_eu_econ),
            None,
        ),
        make_instance(
            "aws-payg",
            Some(32768),
            Some(Cost {
                per_hour: 0.5,
                currency: "USD".into(),
            }),
            vec![],
            false,
            None,
            Some(payg_econ),
            None,
        ),
    ];
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    let d = &rig.daemon;
    observe_all_inventory_and_providers(d, &["local", "boat-dev", "exe-dev", "aws-payg"], 4).await;

    // 1. Law 8 secret-argument redaction + remote offload on saturated local host.
    let secret_cmd = "GITHUB_TOKEN=ghp_supersecret123 cargo test --token my_bearer_tok https://alice:s3cr3t@git.example.com/repo";
    let op1 = accepted(
        d,
        intent(
            "adv-secret",
            "compute.advise.v1",
            json!({"command": secret_cmd, "memory_mib": 4096}),
        ),
    )
    .await;
    let res1 = settled(d, op1).await.result.expect("res1");
    let raw_record = serde_json::to_string(&json!({
        "output": res1.output,
        "summary": res1.summary,
        "last_entry": res1.last_entry,
    }))
    .expect("json");
    for forbidden in ["ghp_supersecret123", "my_bearer_tok", "alice:s3cr3t"] {
        assert!(
            !raw_record.contains(forbidden),
            "Law 8 violated: secret {forbidden:?} leaked into stored result: {raw_record}"
        );
    }
    assert_eq!(res1.output["decision"], "remote");
    assert_eq!(res1.output["billing_model"], "included_pool");
    assert!(
        matches!(
            res1.output["instance"].as_str(),
            Some("boat-dev" | "exe-dev")
        ),
        "saturated local + LongBuild must offload to healthy included_pool remote: {:?}",
        res1.output
    );

    // 2. Clean command preserves safe head in direct native receipt (Law 8).
    let advise_decl = rig
        .composition
        .registry
        .get(&CapabilityName::new("compute.advise.v1").expect("cap"))
        .expect("advise decl");
    let Effect::RepeatableRead(advise_handler) = &advise_decl.effect else {
        panic!("expected RepeatableRead");
    };
    let direct_clean = DirectCall::new(
        advise_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 55),
        json!({"command": "cargo clippy --all-targets", "memory_mib": 4096}),
    )
    .expect("direct");
    let sw_kernel::Interacted::Done(receipt_clean) = advise_handler
        .interact(direct_clean.call(), None)
        .await
        .expect("advise clean")
    else {
        panic!("expected Done");
    };
    assert_eq!(
        receipt_clean.native["command_class"],
        "cargo clippy --all-targets"
    );

    // 3. < 15s trivial command short-circuits to local even when saturated.
    let op_short = accepted(
        d,
        intent(
            "adv-short",
            "compute.advise.v1",
            json!({"command": "git status", "estimated_duration_secs": 2, "memory_mib": 2048}),
        ),
    )
    .await;
    let res_short = settled(d, op_short).await.result.expect("short");
    assert_eq!(res_short.output["decision"], "local");

    // 4. Bound sandbox reuse.
    let op_bound = accepted(
        d,
        intent(
            "adv-bound",
            "compute.advise.v1",
            json!({"bound_target": "boat-dev/m-1", "memory_mib": 8192}),
        ),
    )
    .await;
    let res_bound = settled(d, op_bound).await.result.expect("bound");
    assert_eq!(res_bound.output["decision"], "reuse_bound");
    assert_eq!(res_bound.output["instance"], "boat-dev");

    // 4b. Bound sandbox reuse when qualified as `<kind>/<name>` (as in the `machines` View).
    let op_kind_bound = accepted(
        d,
        intent(
            "adv-kind-bound",
            "compute.advise.v1",
            json!({"bound_target": "test/m-1", "memory_mib": 8192}),
        ),
    )
    .await;
    let res_kind_bound = settled(d, op_kind_bound).await.result.expect("kind bound");
    assert_eq!(res_kind_bound.output["decision"], "reuse_bound");
    assert_eq!(res_kind_bound.output["instance"], "local");

    // 5. Zero silent PAYG: 32 GiB fits only aws-payg -> ask_approval until allow_payg=true.
    let op_payg_ask = accepted(
        d,
        intent(
            "adv-payg-ask",
            "compute.advise.v1",
            json!({"memory_mib": 32768}),
        ),
    )
    .await;
    let res_ask = settled(d, op_payg_ask).await.result.expect("ask");
    assert_eq!(res_ask.output["decision"], "ask_approval");
    assert_eq!(res_ask.output["needs_approval"], true);
    assert_eq!(res_ask.output["instance"], "aws-payg");

    let op_payg_ok = accepted(
        d,
        intent(
            "adv-payg-ok",
            "compute.advise.v1",
            json!({"memory_mib": 32768, "allow_payg": true}),
        ),
    )
    .await;
    let res_ok = settled(d, op_payg_ok).await.result.expect("ok");
    assert_eq!(res_ok.output["decision"], "remote");
    assert_eq!(res_ok.output["needs_approval"], false);

    // 6. EU residency constraint filters out US boat-dev and selects exe-dev.
    let op_eu = accepted(
        d,
        intent(
            "adv-eu",
            "compute.advise.v1",
            json!({"residency": "eu", "memory_mib": 8192}),
        ),
    )
    .await;
    let res_eu = settled(d, op_eu).await.result.expect("eu");
    assert_eq!(res_eu.output["decision"], "remote");
    assert_eq!(res_eu.output["instance"], "exe-dev");

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[test]
fn placement_ranking_enforces_tags_payg_billing_alerts_headroom_and_eu_spillover() {
    let base_row = |id: &str, model: BillingModel, used_starts: u64, tags: Vec<&str>| ProviderRow {
        instance: id.into(),
        kind: "test".into(),
        primary: id == "local",
        configuration: Some(format!("cfg-{id}")),
        capabilities: vec!["machine.start.v1".into()],
        constraints: Some(Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        }),
        health: Health::Ok,
        detail: None,
        resources: 0,
        capacity: ProviderCapacity {
            memory_mib: 32768,
            known: true,
            reserved_mib: 0,
            generation: 0,
        },
        cost: (model == BillingModel::Payg).then_some(Cost {
            per_hour: 0.4,
            currency: "USD".into(),
        }),
        economics: Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: model,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers: vec![],
            allowance: None,
            quotas: Some(Quotas {
                starts_day: Some(QuotaWindow {
                    used: used_starts,
                    limit: 200,
                    remaining: Some(200 - used_starts),
                    overage_usd_per_unit: None,
                }),
                ..Quotas::default()
            }),
            account_scope: Some(format!("scope-{id}")),
            server_ttl_exempt: model == BillingModel::IncludedPool,
            data_locality: Some(DataLocality {
                residency: Some(if id == "exe-dev" {
                    DataResidency::Eu
                } else if id == "local" {
                    DataResidency::Local
                } else {
                    DataResidency::Us
                }),
                region: None,
                jurisdiction: None,
            }),
            notes: None,
        }),
        data_locality: None,
        host_pressure: (id == "local").then_some(HostPressure {
            cpu_load_ratio: 1.5,
            mem_available_mib: 4096,
            mem_total_mib: 32768,
            active_heavy_jobs: 3,
            band: PressureBand::Saturated,
            observed_at: Timestamp::UNIX_EPOCH,
        }),
        tags: tags.into_iter().map(str::to_owned).collect(),
        catalog_only: false,
        active: true,
    };

    let mut req = Requirements {
        architecture: None,
        memory_mib: 4096,
        persistence: None,
        isolation: None,
        capabilities: vec![],
        providers: vec![],
        locality: Some(Locality::Fleet),
        budget_per_hour: None,
        residency: None,
        jurisdiction: None,
        region: None,
        tags: vec!["android".into()],
        workload_shape: Some(WorkloadShape::LongBuild),
        prefer_remote: None,
        allow_payg: Some(false),
    };

    let payg = base_row("aws-payg", BillingModel::Payg, 0, vec!["android"]);
    let cand_payg = evaluate_with_alerts(
        &req,
        &payg,
        "me",
        true,
        &Ledger::empty("aws-payg"),
        &Owned::default(),
        &BTreeSet::new(),
    );
    assert!(!cand_payg.accepted);
    assert!(
        cand_payg
            .reasons
            .iter()
            .any(|r| r.code == ReasonCode::PaygDisallowed)
    );

    let boat_no_tag = base_row("boat", BillingModel::IncludedPool, 10, vec!["rust"]);
    let cand_tag = evaluate_with_alerts(
        &req,
        &boat_no_tag,
        "me",
        true,
        &Ledger::empty("boat"),
        &Owned::default(),
        &BTreeSet::new(),
    );
    assert!(!cand_tag.accepted);
    assert!(
        cand_tag
            .reasons
            .iter()
            .any(|r| r.code == ReasonCode::TagMismatch)
    );

    let boat_alert = base_row(
        "boat-alert",
        BillingModel::IncludedPool,
        10,
        vec!["android"],
    );
    let alerts = BTreeSet::from(["boat-alert".to_owned()]);
    let cand_alert = evaluate_with_alerts(
        &req,
        &boat_alert,
        "me",
        true,
        &Ledger::empty("boat-alert"),
        &Owned::default(),
        &alerts,
    );
    assert!(!cand_alert.accepted);
    assert!(
        cand_alert
            .reasons
            .iter()
            .any(|r| r.code == ReasonCode::BillingUnmanageable)
    );

    // Saturated local + LongBuild + low-headroom boat (195/200 -> <10% left) -> selects exe-dev!
    req.tags = vec!["rust".into()];
    let fleet = vec![
        FleetProvider {
            owner: "me".into(),
            row: base_row("local", BillingModel::LocalFree, 0, vec!["rust"]),
        },
        FleetProvider {
            owner: "me".into(),
            row: base_row("boat-low", BillingModel::IncludedPool, 195, vec!["rust"]),
        },
        FleetProvider {
            owner: "me".into(),
            row: base_row("exe-dev", BillingModel::IncludedPool, 5, vec!["rust"]),
        },
    ];
    let plan = compose_fleet_with_alerts(
        req,
        &fleet,
        "me",
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
        Timestamp::UNIX_EPOCH,
        8,
    )
    .expect("plan");
    assert_eq!(
        plan.selected.as_ref().map(|s| s.instance.as_str()),
        Some("exe-dev")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placement_apply_enforces_compute_allowance_delegation() {
    let payg = make_instance(
        "aws-payg",
        Some(32768),
        Some(Cost {
            per_hour: 0.45,
            currency: "USD".into(),
        }),
        vec![],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        Some(ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::Payg,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers: vec![],
            allowance: None,
            quotas: None,
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: None,
            notes: None,
        })),
        None,
    );
    let rig = open_compute_rig(vec![payg], BTreeSet::new(), "aws-payg");
    observe_all_inventory_and_providers(&rig.daemon, &["aws-payg"], 1).await;

    let plan = rig
        .daemon
        .plan_placement(json!({"memory_mib": 4096}))
        .await
        .expect("plan");
    let apply_args = plan["apply"].clone();
    let decl = rig
        .composition
        .registry
        .get(&CapabilityName::new("placement.apply.v1").expect("cap"))
        .expect("decl");
    let Effect::IdempotentWrite(handler) = &decl.effect else {
        panic!("expected IdempotentWrite");
    };
    let direct = DirectCall::new(
        decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 99),
        apply_args,
    )
    .expect("direct");
    let delegation = Delegation {
        for_person: "example@gate".parse().expect("principal"),
        ceiling: "offload".into(),
        expires: "2026-11-28T00:00:00Z".parse().expect("ts"),
        granted_by: DecisionId::from_parts(Timestamp::UNIX_EPOCH, 1),
        proxy: None,
        compute_allowance: Some(ComputeAllowance {
            allow_billing_models: vec!["local_free".into(), "included_pool".into()],
            payg_max_usd_per_run: None,
            max_concurrent_sandboxes: Some(2),
            default_lease_minutes: Some(60),
            require_residency: Some("eu".into()),
        }),
    };
    let call = EffectCall {
        delegation: Some(&delegation),
        ..direct.call()
    };
    let err = handler
        .interact(call, None)
        .await
        .expect_err("PAYG and non-EU must be refused by ComputeAllowance");
    assert_eq!(err.reason.as_str(), "SW_PLACEMENT_ALLOWANCE");

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_brief_dedups_live_billing_alerts_and_surfaces_persisted_post_reopen() {
    let boat_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![],
        allowance: None,
        quotas: None,
        account_scope: None,
        server_ttl_exempt: true,
        data_locality: None,
        notes: None,
    });
    let make_instances = |econ: Arc<ScriptedEconomics>| {
        vec![
            make_instance("local", Some(32768), None, vec![], false, None, None, None),
            make_instance(
                "boat-bad",
                Some(16384),
                None,
                vec![],
                false,
                None,
                Some(econ),
                None,
            ),
        ]
    };

    let rig = open_compute_rig(make_instances(boat_econ.clone()), BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &["local", "boat-bad"], 2).await;

    // Flip to auth failure and trigger a second providers.observe.v1 so the notifications
    // rule sees the ok -> alerting transition.
    boat_econ.set(EconStub::AuthFail("401 unauthorized token expired".into()));
    accepted(
        &rig.daemon,
        intent("obs-providers-2", "providers.observe.v1", json!({})),
    )
    .await;
    until(&rig.daemon, "notifications billing alert fires", || async {
        let notifs = rig
            .daemon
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
            r.pointer("/current/reason").and_then(|v| v.as_str())
                == Some(SW_BILLING_UNMANAGEABLE.as_str())
                && r.pointer("/current/status").and_then(|v| v.as_str()) == Some("alerting")
        })
    })
    .await;

    // Pre-reopen: live freshness tracker emits `"SW_BILLING_UNMANAGEABLE: boat-bad (1 running)"`
    // and deduplicates the `"boat-bad"` key from notifications so it isn't doubled.
    let pre_brief = rig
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
        .expect("pre-reopen brief");
    let pre_alerts = pre_brief.rows[0]["alerts"].as_array().expect("pre alerts");
    let pre_billing_count = pre_alerts
        .iter()
        .filter(|a| {
            a.as_str()
                .is_some_and(|s| s.contains("SW_BILLING_UNMANAGEABLE") && s.contains("boat-bad"))
        })
        .count();
    assert_eq!(
        pre_billing_count, 1,
        "expected exactly 1 deduplicated billing alert pre-reopen: {pre_alerts:?}"
    );

    let dir = rig._dir;
    rig.daemon.stop();
    let _ = rig.thread.join();

    // Post-reopen with a brand-new empty ProviderFreshnessTracker on the same swd.db:
    // persisted notifications alert must surface in compute-brief!
    let reopened_econ = ScriptedEconomics::auth_fail("401 unauthorized token expired");
    let rig2 = open_compute_rig_at(dir, make_instances(reopened_econ), BTreeSet::new(), "local");
    let post_brief = rig2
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
        .expect("post-reopen brief");
    let post_alerts = post_brief.rows[0]["alerts"]
        .as_array()
        .expect("post alerts");
    assert!(
        post_alerts.iter().any(|a| {
            a.as_str()
                .is_some_and(|s| s == "SW_BILLING_UNMANAGEABLE: boat-bad")
        }),
        "expected persisted SW_BILLING_UNMANAGEABLE alert post-reopen: {post_alerts:?}"
    );

    rig2.daemon.stop();
    let _ = rig2.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_brief_truncates_non_ascii_utf8_scope_and_alert_without_panic() {
    let utf8_scope_base = format!("scope-eu-acct--{}", "€".repeat(25));
    let boat_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "8c".into(),
            vcpu: 8,
            memory_mib: 16384,
            running_usd_per_hour: 0.0,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: None,
        quotas: None,
        account_scope: Some(utf8_scope_base.clone()),
        server_ttl_exempt: true,
        data_locality: None,
        notes: None,
    });

    let mut instances = vec![
        make_instance("local", Some(32768), None, vec![], false, None, None, None),
        make_instance(
            "pool-utf8-0",
            Some(16384),
            None,
            vec!["rust"],
            false,
            None,
            Some(boat_econ.clone()),
            None,
        ),
    ];
    for i in 1..=20 {
        let scope_i = format!("scope-eu-{i:02}----{}", "€".repeat(12));
        instances.push(make_instance(
            &format!("pool-utf8-{i}"),
            Some(16384),
            None,
            vec!["rust"],
            false,
            None,
            Some(ScriptedEconomics::ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: Some("2026-11-27T10:00:00Z".into()),
                tiers: vec![],
                allowance: None,
                quotas: None,
                account_scope: Some(scope_i),
                server_ttl_exempt: true,
                data_locality: None,
                notes: None,
            })),
            None,
        ));
    }

    let ids: Vec<String> = instances.iter().map(|i| i.id.to_string()).collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &id_refs, 22).await;

    // Trigger SW_BILLING_UNMANAGEABLE on `pool-utf8-0` so notifications emits a >64-byte
    // alert containing `utf8_scope_base` (`€` crossing byte 64) when shrunk to 2 KiB.
    boat_econ.set(EconStub::AuthFail("401 expired".into()));
    accepted(
        &rig.daemon,
        intent("obs-utf8-alert", "providers.observe.v1", json!({})),
    )
    .await;
    until(&rig.daemon, "utf8 billing alert fires", || async {
        let notifs = rig
            .daemon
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
        notifs
            .rows
            .iter()
            .any(|r| r.pointer("/current/status").and_then(|v| v.as_str()) == Some("alerting"))
    })
    .await;

    let brief = rig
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
        .expect("utf8 compute-brief must not panic");
    let encoded_len = serde_json::to_vec(&brief.rows[0]).expect("json").len();
    assert!(
        encoded_len <= 2048,
        "brief exceeded 2048 bytes: {encoded_len}"
    );

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_advise_pre_wal_redacts_all_adversarial_secrets_in_entries_and_artifacts() {
    let pressure = ScriptedPressure::new(PressureBand::Quiet, 0.2, 16384, 0);
    let instances = vec![make_instance(
        "local",
        Some(32768),
        None,
        vec!["rust"],
        false,
        None,
        None,
        Some(pressure),
    )];
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &["local"], 1).await;

    let vectors: &[(&str, &str, &str)] = &[
        (
            "--access-token secret_access_flag",
            "secret_access_flag",
            "",
        ),
        (
            "TOKEN=abc secret_after_env_assign",
            "secret_after_env_assign",
            "",
        ),
        ("-d secret_curl_data", "secret_curl_data", ""),
        (
            "env -S SECRET=x secret_after_env_s",
            "secret_after_env_s",
            "",
        ),
        (
            "curl https://user:secret_url_pw@host",
            "secret_url_pw",
            "curl",
        ),
        (
            "Authorization: Bearer tok_raw_bearer_1",
            "tok_raw_bearer_1",
            "",
        ),
        ("sh -c -- 'SECRET=secret_sh_val cmd'", "secret_sh_val", "sh"),
        ("--token=secret_eq_tok", "secret_eq_tok", ""),
        ("'Bearer tok_single_quoted'", "tok_single_quoted", ""),
        (
            "cargo test --header 'Authorization: Bearer secret_cargo_hdr'",
            "secret_cargo_hdr",
            "cargo test",
        ),
        (
            "make check YWRtaW46c2VjcmV0MTIz",
            "YWRtaW46c2VjcmV0MTIz",
            "make check",
        ),
        (
            "make check a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "make check",
        ),
    ];

    for (idx, (cmd, secret, expected_head)) in vectors.iter().enumerate() {
        let op = accepted(
            &rig.daemon,
            intent(
                &format!("adv-vec-{idx}"),
                "compute.advise.v1",
                json!({"command": cmd, "memory_mib": 4096}),
            ),
        )
        .await;
        let settled_op = settled(&rig.daemon, op).await;
        let res = settled_op.result.expect("advise result");
        let serialized = serde_json::to_string(&res).expect("json");
        assert!(
            !serialized.contains(secret),
            "secret {secret:?} leaked in settled result for {cmd:?}: {serialized}"
        );
        let tree = rig.daemon.export(op).await.expect("export op");
        let receipt_cmd_class = tree
            .entries
            .iter()
            .find_map(|e| match &e.body {
                sw_kernel::Body::Receipt(r) => {
                    r.native.get("command_class").and_then(|v| v.as_str())
                }
                _ => None,
            })
            .unwrap_or("");
        assert_eq!(
            receipt_cmd_class, *expected_head,
            "unexpected command_class for {cmd:?}"
        );
    }

    // Also verify `command_class` itself is redacted pre-WAL and `./gradlew` infers 16384 MiB.
    let op_cls = accepted(
        &rig.daemon,
        intent(
            "adv-cls-secret",
            "compute.advise.v1",
            json!({"command_class": "--access-token secret_cmd_class_tok", "memory_mib": 4096}),
        ),
    )
    .await;
    let _ = settled(&rig.daemon, op_cls).await;

    let op_gradlew = accepted(
        &rig.daemon,
        intent(
            "adv-gradlew",
            "compute.advise.v1",
            json!({"command": "./gradlew assembleRelease"}),
        ),
    )
    .await;
    let _res_gradlew = settled(&rig.daemon, op_gradlew)
        .await
        .result
        .expect("gradlew");
    let gradlew_tree = rig.daemon.export(op_gradlew).await.expect("export gradlew");
    let gradlew_cls = gradlew_tree.entries.iter().find_map(|e| match &e.body {
        sw_kernel::Body::Receipt(r) => r.native.get("command_class").and_then(|v| v.as_str()),
        _ => None,
    });
    assert_eq!(gradlew_cls, Some("./gradlew assembleRelease"));

    // Also verify AdviseRead::unreadable redacts malformed field values.
    let advise_decl = rig
        .composition
        .registry
        .get(&CapabilityName::new("compute.advise.v1").expect("cap"))
        .expect("advise decl");
    let Effect::RepeatableRead(advise_handler) = &advise_decl.effect else {
        panic!("expected RepeatableRead");
    };
    let bad_call = DirectCall::new(
        advise_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 88),
        json!({"memory_mib": "ghp_unreadable_secret_999"}),
    )
    .expect("direct");
    let err = advise_handler
        .interact(bad_call.call(), None)
        .await
        .expect_err("unreadable must fail");
    assert!(
        !err.message.contains("ghp_unreadable_secret_999"),
        "AdviseRead::unreadable leaked value: {}",
        err.message
    );

    let db_path = rig._dir.path().join("swd.db");
    rig.daemon.stop();
    let _ = rig.thread.join();

    // Inspect SQLite `entries` (`kind='intent'` and `kind='receipt'`) + `artifacts` + raw DB/WAL bytes!
    let logged = sw_kernel::inspect::log(&db_path).expect("inspect SQLite log");
    let mut intent_count = 0usize;
    let mut receipt_count = 0usize;
    let all_forbidden: Vec<&str> = vectors
        .iter()
        .map(|(_, s, _)| *s)
        .chain(["secret_cmd_class_tok", "ghp_unreadable_secret_999"])
        .collect();
    for row in &logged {
        let entry = row.entry.as_ref().expect("readable entry");
        match &entry.body {
            sw_kernel::Body::Intent(intent_rec) => {
                intent_count += 1;
                let text = serde_json::to_string(&intent_rec.arguments).expect("intent json");
                for forbidden in &all_forbidden {
                    assert!(
                        !text.contains(forbidden),
                        "Law 8 violated in SQLite entries kind='intent': leaked {forbidden:?} in {text}"
                    );
                }
            }
            sw_kernel::Body::Receipt(receipt_rec) => {
                receipt_count += 1;
                let text = serde_json::to_string(receipt_rec).expect("receipt json");
                for forbidden in &all_forbidden {
                    assert!(
                        !text.contains(forbidden),
                        "Law 8 violated in SQLite entries kind='receipt': leaked {forbidden:?} in {text}"
                    );
                }
            }
            sw_kernel::Body::Result(result_rec) => {
                let text = serde_json::to_string(result_rec).expect("result json");
                for forbidden in &all_forbidden {
                    assert!(
                        !text.contains(forbidden),
                        "Law 8 violated in SQLite entries kind='result': leaked {forbidden:?} in {text}"
                    );
                }
            }
            _ => {}
        }
    }
    assert!(
        intent_count >= vectors.len() + 2,
        "expected compute.advise.v1 intent entries in SQLite, got {intent_count}"
    );
    assert!(receipt_count > 0, "expected receipt entries in SQLite");

    for file_path in [db_path.clone(), rig._dir.path().join("swd.db-wal")] {
        if let Ok(raw_bytes) = std::fs::read(&file_path) {
            for forbidden in &all_forbidden {
                let needle = forbidden.as_bytes();
                assert!(
                    !raw_bytes.windows(needle.len()).any(|w| w == needle),
                    "Law 8 violated in raw SQLite/artifacts/WAL file {}: leaked {forbidden:?}",
                    file_path.display()
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cost_only_payg_without_economics_is_never_silent_in_plan_or_advise() {
    let cost_only_row = ProviderRow {
        instance: "manual-payg".into(),
        kind: "test".into(),
        primary: false,
        configuration: Some("cfg-manual".into()),
        capabilities: vec!["machine.start.v1".into()],
        constraints: Some(Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        }),
        health: Health::Ok,
        detail: None,
        resources: 0,
        capacity: ProviderCapacity {
            memory_mib: 32768,
            known: true,
            reserved_mib: 0,
            generation: 0,
        },
        cost: Some(Cost {
            per_hour: 0.50,
            currency: "USD".into(),
        }),
        economics: None,
        data_locality: None,
        host_pressure: None,
        tags: Vec::new(),
        catalog_only: false,
        active: true,
    };

    let req = Requirements {
        architecture: None,
        memory_mib: 16384,
        persistence: None,
        isolation: None,
        capabilities: vec![],
        providers: vec![],
        locality: Some(Locality::Fleet),
        budget_per_hour: None,
        residency: None,
        jurisdiction: None,
        region: None,
        tags: vec![],
        workload_shape: None,
        prefer_remote: None,
        allow_payg: Some(false),
    };
    let cand = evaluate_with_alerts(
        &req,
        &cost_only_row,
        "me",
        true,
        &Ledger::empty("manual-payg"),
        &Owned::default(),
        &BTreeSet::new(),
    );
    assert!(
        !cand.accepted,
        "cost-only PAYG must be rejected when allow_payg=false"
    );
    assert!(
        cand.reasons
            .iter()
            .any(|r| r.code == ReasonCode::PaygDisallowed),
        "expected PaygDisallowed, got {:?}",
        cand.reasons
    );

    // Put `manual-payg` BEFORE `local` to also verify ranking prefers local_free over cost-only PAYG.
    let instances = vec![
        make_instance(
            "manual-payg",
            Some(32768),
            Some(Cost {
                per_hour: 0.50,
                currency: "USD".into(),
            }),
            vec![],
            false,
            None,
            None,
            None,
        ),
        make_instance("local", Some(4096), None, vec![], false, None, None, None),
    ];
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &["manual-payg", "local"], 2).await;

    // 1. 2048 MiB fits local -> must pick `local`, NOT `manual-payg` even though `manual-payg` is first.
    let op_fit_local = accepted(
        &rig.daemon,
        intent(
            "adv-fit-local",
            "compute.advise.v1",
            json!({"memory_mib": 2048}),
        ),
    )
    .await;
    let res_local = settled(&rig.daemon, op_fit_local)
        .await
        .result
        .expect("local");
    assert_eq!(res_local.output["decision"], "local");
    assert_eq!(res_local.output["instance"], "local");

    // 2. 16384 MiB exceeds local (4096) and fits only `manual-payg` -> must ask_approval, zero silent PAYG!
    let op_ask = accepted(
        &rig.daemon,
        intent(
            "adv-cost-ask",
            "compute.advise.v1",
            json!({"memory_mib": 16384}),
        ),
    )
    .await;
    let res_ask = settled(&rig.daemon, op_ask).await.result.expect("ask");
    assert_eq!(res_ask.output["decision"], "ask_approval");
    assert_eq!(res_ask.output["needs_approval"], true);
    assert_eq!(res_ask.output["billing_model"], "payg");
    assert_eq!(res_ask.output["instance"], "manual-payg");
    assert_eq!(res_ask.output["estimated_cost_usd"], 0.5);

    // 3. Explicit allow_payg=false -> ask_approval (never silent PAYG).
    let op_deny = accepted(
        &rig.daemon,
        intent(
            "adv-cost-deny",
            "compute.advise.v1",
            json!({"memory_mib": 16384, "allow_payg": false}),
        ),
    )
    .await;
    let res_deny = settled(&rig.daemon, op_deny)
        .await
        .result
        .expect("ask_approval");
    assert_eq!(res_deny.output["decision"], "ask_approval");
    assert_eq!(res_deny.output["needs_approval"], true);
    assert_eq!(res_deny.output["billing_model"], "payg");

    // 4. Explicit allow_payg=true -> remote with billing_model="payg".
    let op_allow = accepted(
        &rig.daemon,
        intent(
            "adv-cost-allow",
            "compute.advise.v1",
            json!({"memory_mib": 16384, "allow_payg": true}),
        ),
    )
    .await;
    let res_allow = settled(&rig.daemon, op_allow).await.result.expect("allow");
    assert_eq!(res_allow.output["decision"], "remote");
    assert_eq!(res_allow.output["needs_approval"], false);
    assert_eq!(res_allow.output["billing_model"], "payg");
    assert_eq!(res_allow.output["instance"], "manual-payg");

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_brief_trims_14_provider_host_to_steady_state_and_annotates_payg() {
    let make_typed = |id: &str,
                      kind: &str,
                      capacity_mib: Option<u64>,
                      cost: Option<Cost>,
                      tags: Vec<&str>,
                      locality: Option<DataLocality>,
                      econ: Option<Arc<dyn Economics>>,
                      pressure: Option<Arc<dyn HostPressureSource>>| {
        let mut factory = base_factory();
        factory.kind = ProviderKind::new(kind).expect("kind");
        let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
        inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
        inst.placement = PlacementTerms {
            capacity_mib,
            cost,
            data_locality: locality,
            idle_action: Default::default(),
            tags: tags.into_iter().map(str::to_owned).collect(),
            catalog_only: false,
        };
        inst.economics = econ;
        inst.host_pressure = pressure;
        inst
    };

    let scope_boat = format!("sha256:{}", "b".repeat(64));
    let scope_exe = format!("sha256:{}", "e".repeat(64));
    let pressure = ScriptedPressure::new(PressureBand::Quiet, 0.18, 41200, 0);

    let boat_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-27T10:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "default".into(),
            vcpu: 8,
            memory_mib: 32768,
            running_usd_per_hour: 0.036,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: Some(Allowance {
            included_remaining_usd: Some(18.80),
            included_total_usd: Some(20.0),
            wallet_usd: None,
            renews_at: None,
        }),
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 100,
                remaining: Some(100),
                overage_usd_per_unit: None,
            }),
            starts_day: Some(QuotaWindow {
                used: 38,
                limit: 200,
                remaining: Some(162),
                overage_usd_per_unit: None,
            }),
            can_start: Some(true),
            ..Quotas::default()
        }),
        account_scope: Some(scope_boat),
        server_ttl_exempt: false,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        notes: None,
    });
    let exe_econ = ScriptedEconomics::ok(ProviderEconomics {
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
        account_scope: Some(scope_exe),
        server_ttl_exempt: true,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        notes: None,
    });
    let payg_econ = |rate: f64, res: DataResidency| {
        ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::Payg,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-27T10:00:00Z".into()),
            tiers: vec![PriceTier {
                size: "std".into(),
                vcpu: 4,
                memory_mib: 16384,
                running_usd_per_hour: rate,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: Some(DataLocality {
                residency: Some(res),
                region: None,
                jurisdiction: None,
            }),
            notes: None,
        })
    };

    let instances = vec![
        make_typed(
            "local",
            "firecracker",
            Some(57344),
            None,
            vec!["local", "firecracker"],
            Some(DataLocality {
                residency: Some(DataResidency::Local),
                region: Some("local".into()),
                jurisdiction: Some(DataJurisdiction::Local),
            }),
            None,
            Some(pressure),
        ),
        make_typed(
            "boat",
            "boat",
            Some(32768),
            None,
            vec!["boat"],
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_typed(
            "boat-android",
            "boat",
            Some(32768),
            None,
            vec!["android", "gradle"],
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_typed(
            "boat-dev",
            "boat",
            Some(32768),
            None,
            vec!["forge-dev", "rust", "go"],
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_typed(
            "boat-stack-core",
            "boat",
            Some(32768),
            None,
            vec!["app-core"],
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_typed(
            "boat-stack-full",
            "boat",
            Some(32768),
            None,
            vec!["app-full"],
            None,
            Some(boat_econ.clone()),
            None,
        ),
        make_typed(
            "boat-stack-small",
            "boat",
            Some(32768),
            None,
            vec!["app-small"],
            None,
            Some(boat_econ),
            None,
        ),
        make_typed(
            "exe",
            "exe",
            Some(65536),
            None,
            vec!["persistent"],
            None,
            Some(exe_econ.clone()),
            None,
        ),
        make_typed(
            "exe-dev",
            "exe",
            Some(65536),
            None,
            vec!["forge-dev", "rust", "go"],
            None,
            Some(exe_econ),
            None,
        ),
        make_typed(
            "daytona",
            "daytona",
            Some(16384),
            Some(Cost {
                per_hour: 0.067,
                currency: "USD".into(),
            }),
            vec![],
            None,
            Some(payg_econ(0.067, DataResidency::Eu)),
            None,
        ),
        make_typed(
            "e2b",
            "e2b",
            Some(16384),
            Some(Cost {
                per_hour: 0.109,
                currency: "USD".into(),
            }),
            vec![],
            None,
            Some(payg_econ(0.109, DataResidency::Us)),
            None,
        ),
        make_typed(
            "modal",
            "modal",
            Some(16384),
            Some(Cost {
                per_hour: 0.166,
                currency: "USD".into(),
            }),
            vec![],
            None,
            Some(payg_econ(0.166, DataResidency::Us)),
            None,
        ),
        make_typed(
            "vercel",
            "vercel",
            Some(16384),
            Some(Cost {
                per_hour: 0.341,
                currency: "USD".into(),
            }),
            vec![],
            None,
            Some(payg_econ(0.341, DataResidency::Us)),
            None,
        ),
        make_typed("gcp", "gcp", Some(32768), None, vec![], None, None, None),
    ];
    assert_eq!(instances.len(), 14);

    let ids: Vec<String> = instances.iter().map(|i| i.id.to_string()).collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let unavailable = BTreeSet::from(["gcp".to_owned()]);
    let rig = open_compute_rig(instances, unavailable, "local");
    observe_all_inventory_and_providers(&rig.daemon, &id_refs, 14).await;

    let brief = rig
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
        .expect("compute-brief");

    assert_eq!(brief.rows.len(), 1);
    let current = &brief.rows[0];
    let encoded_len = serde_json::to_vec(current).expect("json").len();
    assert!(
        encoded_len <= 1536,
        "14-provider host brief ({encoded_len} bytes) exceeded 1536 bytes: {current}"
    );
    assert_eq!(current["catalog_omitted"], 1);

    let pools = current["active_pools"].as_array().expect("active_pools");
    let boat_pool = pools
        .iter()
        .find(|p| p["pool"] == "boat")
        .expect("boat pool");
    let boat_profile_ids: Vec<&str> = boat_pool["profiles"]
        .as_array()
        .expect("boat profiles")
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(
        boat_profile_ids.contains(&"boat-dev")
            && boat_profile_ids.contains(&"boat-android")
            && boat_profile_ids.contains(&"boat-stack-core"),
        "expected specialist boat profiles preserved: {boat_profile_ids:?}"
    );
    let exe_pool = pools.iter().find(|p| p["pool"] == "exe").expect("exe pool");
    let exe_profile_ids: Vec<&str> = exe_pool["profiles"]
        .as_array()
        .expect("exe profiles")
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(
        exe_profile_ids.contains(&"exe-dev"),
        "expected exe-dev preserved: {exe_profile_ids:?}"
    );

    let payg_instances: Vec<&str> = current["payg_summary"]["instances"]
        .as_array()
        .expect("payg instances")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(current["payg_summary"]["count"], 4);
    assert_eq!(
        payg_instances,
        vec![
            "daytona ($0.07/h, eu)",
            "e2b ($0.11/h, us)",
            "modal ($0.17/h, us)",
        ]
    );
    assert_eq!(current["policy"]["payg_requires_approval"], true);

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_run_tears_down_ephemeral_machine_and_releases_placement_when_exec_errors() {
    use crate::world::rows;
    use sw_kernel::{Code, OperationState, Reverse, Terminal, TerminalKind, Undone};

    #[derive(Debug)]
    struct FailExec;
    impl Execute for FailExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
                Err(EffectError::new(
                    Code::Failed,
                    SW_EFFECT_FAILED,
                    "simulated guest exec crash",
                ))
            })
        }
    }

    #[derive(Debug)]
    struct RecordMachineOp(Arc<Mutex<Vec<String>>>);
    impl Execute for RecordMachineOp {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let m = call.arguments["machine"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            let log = self.0.clone();
            Box::pin(async move {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(m.clone());
                let mut output = Map::new();
                output.insert("machine".into(), json!(m));
                Ok(Receipt {
                    provider: "machines".into(),
                    native: json!({"ok": true}),
                    output,
                    summary: format!("ok {m}"),
                    resource_generation: None,
                })
            })
        }
    }

    let created = Arc::new(Mutex::new(Vec::new()));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T00:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.instance(make_instance(
        "local",
        Some(16384),
        None,
        vec!["rust"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Local),
            region: Some("local".into()),
            jurisdiction: Some(DataJurisdiction::Local),
        }),
        None,
        Some(ScriptedPressure::new(PressureBand::Saturated, 1.8, 2048, 3)),
    ));
    composer.instance(make_instance(
        "exe-eu",
        Some(32768),
        None,
        vec!["rust"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        Some(ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-28T00:00:00Z".into()),
            tiers: vec![],
            allowance: None,
            quotas: None,
            account_scope: Some("scope-pool".into()),
            server_ttl_exempt: true,
            data_locality: None,
            notes: None,
        })),
        None,
    ));
    let mut inv = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(Inventory {
            unavailable: BTreeSet::new(),
        })),
        "local",
    );
    inv.instance = Some("/instance".into());
    inv.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(inv);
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

    composer.adapter("machines");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
        any.clone(),
        any.clone(),
        Effect::NonReplayable(Arc::new(FailExec)),
        "machines",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(RecordMachineOp(created.clone()))),
        "machines",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(RecordMachineOp(deleted.clone()))),
        "machines",
    ));

    register_with_tracker(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("id")),
            contract_version: 8,
            follow: false,
        },
        Arc::new(ProviderFreshnessTracker::new()),
    )
    .expect("compute registers");

    let comp = composer.compose(1).expect("compose");
    let allow_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let allow_policy = sw_kernel::policy::Policy {
        layers: vec![sw_kernel::policy::Layer::parse("test", allow_yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    };
    let Started { daemon, thread, .. } = driver::open(
        &comp,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(102)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    observe_all_inventory_and_providers(&daemon, &["local", "exe-eu"], 2).await;

    let op = accepted(
        &daemon,
        intent(
            "offload-exec-err",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
                "keep": false
            }),
        ),
    )
    .await;
    let done = settled(&daemon, op).await;
    assert!(
        matches!(done.state, OperationState::Settled(Terminal::Failed(_))),
        "failed machine.exec.v1 must settle offload.run.v1 as Failed, got {:?}",
        done.state
    );
    assert_eq!(
        created.lock().unwrap_or_else(PoisonError::into_inner).len(),
        1,
        "ephemeral machine must be created"
    );
    assert_eq!(
        deleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        "failed machine.exec.v1 must delete the ephemeral machine before concluding Failed"
    );
    let ledgers = rows(&daemon, "placements").await;
    assert_eq!(
        ledgers
            .iter()
            .find(|r| r["instance"] == "exe-eu")
            .expect("exe-eu ledger")["reserved_mib"],
        0,
        "failed machine.exec.v1 must release placement reservation before concluding Failed"
    );

    // Also verify offload.run.v1 compensation survives empty `children` (cache shedding) via `output`!
    let offload_decl = comp
        .registry
        .get(&CapabilityName::new(sw_family_compute::OFFLOAD_RUN).expect("cap"))
        .expect("offload decl");
    let comp_spec = offload_decl.compensation.as_ref().expect("compensation");
    let args_val = json!({"instance": "exe-eu", "keep": true});
    let mut kept_out = Map::new();
    kept_out.insert("placement".into(), json!("op_01JBQB3C4D5E6F7G8H9J0K1M2N"));
    kept_out.insert("instance".into(), json!("exe-eu"));
    kept_out.insert("owner".into(), json!("example@gate"));
    kept_out.insert("released".into(), json!(false));
    let rev = (comp_spec.reverse)(&Undone {
        operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 7),
        arguments: &args_val,
        state: TerminalKind::Succeeded,
        summary: "",
        output: &kept_out,
        children: &[],
    });
    assert_eq!(
        rev,
        Ok(Reverse::With(json!({
            "owner": "example@gate",
            "instance": "exe-eu",
            "placement": "op_01JBQB3C4D5E6F7G8H9J0K1M2N"
        })))
    );
    kept_out.insert("released".into(), json!(true));
    let rev_released = (comp_spec.reverse)(&Undone {
        operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 7),
        arguments: &args_val,
        state: TerminalKind::Succeeded,
        summary: "",
        output: &kept_out,
        children: &[],
    });
    assert!(matches!(rev_released, Ok(Reverse::NoEffect(_))));

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_run_deletes_ephemeral_machine_and_releases_placement_when_create_fails_mid_allocation()
 {
    use crate::world::rows;
    use sw_kernel::{Code, OperationState, Terminal};

    #[derive(Debug)]
    struct FailAfterAllocCreate(Arc<Mutex<Vec<String>>>);
    impl Execute for FailAfterAllocCreate {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let m = call.arguments["machine"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            let log = self.0.clone();
            Box::pin(async move {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(m.clone());
                Err(EffectError::new(
                    Code::Failed,
                    SW_EFFECT_FAILED,
                    format!("simulated post-allocation provisioning error on {m}"),
                ))
            })
        }
    }

    #[derive(Debug)]
    struct RecordDeleteOp(Arc<Mutex<Vec<String>>>);
    impl Execute for RecordDeleteOp {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let m = call.arguments["machine"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned();
            let log = self.0.clone();
            Box::pin(async move {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(m.clone());
                let mut output = Map::new();
                output.insert("machine".into(), json!(m));
                Ok(Receipt {
                    provider: "machines".into(),
                    native: json!({"deleted": true}),
                    output,
                    summary: format!("deleted {m}"),
                    resource_generation: None,
                })
            })
        }
    }

    let attempted_creates = Arc::new(Mutex::new(Vec::new()));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T00:10:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.instance(make_instance(
        "local",
        Some(16384),
        None,
        vec!["rust"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Local),
            region: Some("local".into()),
            jurisdiction: Some(DataJurisdiction::Local),
        }),
        None,
        Some(ScriptedPressure::new(PressureBand::Saturated, 1.9, 2048, 3)),
    ));
    composer.instance(make_instance(
        "exe-eu",
        Some(32768),
        None,
        vec!["rust"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        Some(ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-28T00:10:00Z".into()),
            tiers: vec![],
            allowance: None,
            quotas: None,
            account_scope: Some("scope-pool".into()),
            server_ttl_exempt: true,
            data_locality: None,
            notes: None,
        })),
        None,
    ));
    let mut inv = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(Inventory {
            unavailable: BTreeSet::new(),
        })),
        "local",
    );
    inv.instance = Some("/instance".into());
    inv.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(inv);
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

    composer.adapter("machines");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(FailAfterAllocCreate(attempted_creates.clone()))),
        "machines",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(RecordDeleteOp(deleted.clone()))),
        "machines",
    ));

    register_with_tracker(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("id")),
            contract_version: 8,
            follow: false,
        },
        Arc::new(ProviderFreshnessTracker::new()),
    )
    .expect("compute registers");

    let comp = composer.compose(1).expect("compose");
    let allow_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    let allow_policy = sw_kernel::policy::Policy {
        layers: vec![sw_kernel::policy::Layer::parse("test", allow_yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    };
    let Started { daemon, thread, .. } = driver::open(
        &comp,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(103)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    observe_all_inventory_and_providers(&daemon, &["local", "exe-eu"], 2).await;

    let op = accepted(
        &daemon,
        intent(
            "offload-create-err",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
                "keep": false
            }),
        ),
    )
    .await;
    let done = settled(&daemon, op).await;
    assert!(
        matches!(done.state, OperationState::Settled(Terminal::Failed(_))),
        "failed machine.create.v1 must settle offload.run.v1 as Failed, got {:?}",
        done.state
    );
    let attempted = attempted_creates
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        !attempted.is_empty()
            && attempted.iter().all(|m| {
                m.strip_prefix("exe-eu/").is_some_and(|name| {
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
            }),
        "ephemeral offload machine names must contain only lowercase [a-z0-9-] after instance prefix: {attempted:?}"
    );
    assert_eq!(
        deleted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        attempted,
        "failed machine.create.v1 must still trigger idempotent machine.delete.v1 to clean up leaked provider resources"
    );
    let ledgers = rows(&daemon, "placements").await;
    assert_eq!(
        ledgers
            .iter()
            .find(|r| r["instance"] == "exe-eu")
            .expect("exe-eu ledger")["reserved_mib"],
        0,
        "failed machine.create.v1 must release placement reservation"
    );

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_advise_lightweight_go_command_fits_daytona_small_tier_under_budget() {
    let daytona_econ = ScriptedEconomics::ok(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::Payg,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-12-05T00:00:00Z".into()),
        tiers: vec![
            PriceTier {
                size: "small".into(),
                vcpu: 1,
                memory_mib: 1024,
                running_usd_per_hour: 0.0666,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "medium".into(),
                vcpu: 2,
                memory_mib: 4096,
                running_usd_per_hour: 0.1659,
                stopped_usd_per_day: Some(0.0078),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "large".into(),
                vcpu: 4,
                memory_mib: 8192,
                running_usd_per_hour: 0.3317,
                stopped_usd_per_day: Some(0.013),
                available: Some(true),
                unavailable_reason: None,
            },
        ],
        allowance: None,
        quotas: None,
        account_scope: Some("daytona-acct".into()),
        server_ttl_exempt: false,
        data_locality: None,
        notes: None,
    });

    let instances = vec![
        make_instance("local", Some(16384), None, vec![], false, None, None, None),
        make_instance(
            "daytona",
            Some(16384),
            None,
            vec![],
            false,
            None,
            Some(daytona_econ),
            None,
        ),
    ];
    let rig = open_compute_rig(instances, BTreeSet::new(), "local");
    let d = &rig.daemon;
    observe_all_inventory_and_providers(d, &["local", "daytona"], 2).await;

    // 1. Lightweight `command_class: "go"` without `memory_mib` defaults to 1024 MiB
    //    and fits Daytona's `small` tier ($0.0666/h) under `$0.15/h`.
    let op_go_class = accepted(
        d,
        intent(
            "adv-daytona-go-class",
            "compute.advise.v1",
            json!({
                "command_class": "go",
                "instance": "daytona",
                "mode": "remote",
                "allow_payg": true,
                "budget_per_hour": 0.15
            }),
        ),
    )
    .await;
    let res_go_class = settled(d, op_go_class).await.result.expect("go class");
    assert_eq!(
        res_go_class.output["decision"], "remote",
        "expected daytona remote selection, got {:?}",
        res_go_class.output
    );
    assert_eq!(res_go_class.output["instance"], "daytona");
    assert!(
        res_go_class.output["estimated_hourly_usd"]
            .as_f64()
            .is_some_and(|rate| rate <= 0.15),
        "expected small-tier hourly rate <= 0.15, got {:?}",
        res_go_class.output
    );

    // 2. Full ad-hoc command `go test ./...` without `memory_mib` also fits under `$0.15/h`.
    let op_go_cmd = accepted(
        d,
        intent(
            "adv-daytona-go-cmd",
            "compute.advise.v1",
            json!({
                "command": "go test ./...",
                "instance": "daytona",
                "mode": "remote",
                "allow_payg": true,
                "budget_per_hour": 0.15
            }),
        ),
    )
    .await;
    let res_go_cmd = settled(d, op_go_cmd).await.result.expect("go cmd");
    assert_eq!(res_go_cmd.output["decision"], "remote");
    assert_eq!(res_go_cmd.output["instance"], "daytona");

    // 3. Heavy `cargo` command still infers 8192 MiB (`large`, $0.3317/h) and exceeds `$0.15/h`.
    let op_cargo = accepted(
        d,
        intent(
            "adv-daytona-cargo-budget",
            "compute.advise.v1",
            json!({
                "command_class": "cargo",
                "instance": "daytona",
                "mode": "remote",
                "allow_payg": true,
                "budget_per_hour": 0.15
            }),
        ),
    )
    .await;
    let res_cargo = settled(d, op_cargo).await.result.expect("cargo budget");
    assert_eq!(res_cargo.output["decision"], "refused");
    assert!(
        res_cargo.output["reason"]
            .as_str()
            .is_some_and(|r| r.contains("budget")),
        "expected budget refusal for 8192 MiB cargo workload, got {:?}",
        res_cargo.output
    );

    // 4. Explicit `memory_mib: 4096` overrides lightweight default (`medium`, $0.1659/h > $0.15/h).
    let op_explicit = accepted(
        d,
        intent(
            "adv-daytona-go-explicit-4096",
            "compute.advise.v1",
            json!({
                "command_class": "go",
                "memory_mib": 4096,
                "instance": "daytona",
                "mode": "remote",
                "allow_payg": true,
                "budget_per_hour": 0.15
            }),
        ),
    )
    .await;
    let res_explicit = settled(d, op_explicit).await.result.expect("explicit 4096");
    assert_eq!(res_explicit.output["decision"], "refused");

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn advise_distinguishes_local_git_checkout_from_declared_workload_and_preserves_guards() {
    let local = make_instance(
        "local",
        Some(32768),
        None,
        vec!["local"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Local),
            region: Some("local".into()),
            jurisdiction: Some(DataJurisdiction::Local),
        }),
        None,
        Some(ScriptedPressure::new(PressureBand::Saturated, 1.4, 4096, 2)),
    );
    let boat = make_instance(
        "boat-dev",
        Some(32768),
        None,
        vec!["rust", "python"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: Some(DataJurisdiction::UsEntity),
        }),
        Some(ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-27T10:00:00Z".into()),
            tiers: vec![PriceTier {
                size: "default".into(),
                vcpu: 8,
                memory_mib: 32768,
                running_usd_per_hour: 0.036,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: Some(Allowance {
                included_remaining_usd: Some(18.0),
                included_total_usd: Some(20.0),
                wallet_usd: None,
                renews_at: None,
            }),
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: 0,
                    limit: 100,
                    remaining: Some(100),
                    overage_usd_per_unit: None,
                }),
                starts_day: Some(QuotaWindow {
                    used: 10,
                    limit: 200,
                    remaining: Some(190),
                    overage_usd_per_unit: None,
                }),
                can_start: Some(true),
                ..Quotas::default()
            }),
            account_scope: Some("boat-acct".into()),
            server_ttl_exempt: false,
            data_locality: None,
            notes: None,
        })),
        None,
    );
    let daytona = make_instance(
        "daytona",
        Some(32768),
        Some(Cost {
            per_hour: 0.07,
            currency: "USD".into(),
        }),
        vec!["eu-only"],
        false,
        Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        }),
        Some(ScriptedEconomics::ok(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::Payg,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-27T10:00:00Z".into()),
            tiers: vec![PriceTier {
                size: "std".into(),
                vcpu: 4,
                memory_mib: 16384,
                running_usd_per_hour: 0.07,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            }],
            allowance: None,
            quotas: None,
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: None,
            notes: None,
        })),
        None,
    );
    let rig = open_compute_rig(vec![local, boat, daytona], BTreeSet::new(), "local");
    observe_all_inventory_and_providers(&rig.daemon, &["local", "boat-dev", "daytona"], 3).await;
    let d = &rig.daemon;

    // 1. Ad-hoc remote command (no declared workload): prefers included_pool over payg and
    //    recommends `sw dev up/run/down` so local git checkouts do not run in an empty sandbox.
    let op_adhoc = accepted(
        d,
        intent(
            "adv-adhoc-remote",
            "compute.advise.v1",
            json!({"command": "python3 -m unittest -v", "mode": "remote"}),
        ),
    )
    .await;
    let res_adhoc = settled(d, op_adhoc).await.result.expect("adhoc advise");
    assert_eq!(res_adhoc.output["decision"], "remote");
    assert_eq!(res_adhoc.output["instance"], "boat-dev");
    assert_eq!(res_adhoc.output["billing_model"], "included_pool");
    assert_eq!(
        res_adhoc.output["next_action"],
        "sw dev up --provider boat-dev && sw dev run -- <cmd> && sw dev down"
    );
    let adhoc_reason = res_adhoc.output["reason"].as_str().expect("reason");
    assert!(
        adhoc_reason.contains("sw dev up --provider boat-dev")
            && adhoc_reason.contains("workloads.yaml")
            && adhoc_reason.contains("write approval"),
        "remote advise reason must clearly distinguish local checkout sync and write approval: {adhoc_reason}"
    );
    let adhoc_actions: Vec<&str> = res_adhoc.output["next_actions"]
        .as_array()
        .expect("next_actions")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(adhoc_actions.contains(&"sw offload run --mode remote --instance boat-dev"));

    // 2. Declared workload: next_action stays `sw offload run --mode remote --instance boat-dev`
    //    while keeping `sw dev up/run/down` in `next_actions`.
    let op_wl = accepted(
        d,
        intent(
            "adv-declared-workload",
            "compute.advise.v1",
            json!({"workload": "rust-check", "command": "cargo test", "mode": "remote"}),
        ),
    )
    .await;
    let res_wl = settled(d, op_wl).await.result.expect("workload advise");
    assert_eq!(res_wl.output["decision"], "remote");
    assert_eq!(res_wl.output["instance"], "boat-dev");
    assert_eq!(
        res_wl.output["next_action"],
        "sw offload run --mode remote --instance boat-dev"
    );
    let wl_actions: Vec<&str> = res_wl.output["next_actions"]
        .as_array()
        .expect("next_actions")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        wl_actions.contains(&"sw dev up --provider boat-dev && sw dev run -- <cmd> && sw dev down")
    );

    // 3. Bound sandbox reuse without declared workload recommends `sw dev run -- <cmd>` (no invalid `--target`).
    let op_bound = accepted(
        d,
        intent(
            "adv-bound-adhoc",
            "compute.advise.v1",
            json!({"command": "pytest", "bound_target": "boat-dev/rdev-1"}),
        ),
    )
    .await;
    let res_bound = settled(d, op_bound).await.result.expect("bound advise");
    assert_eq!(res_bound.output["decision"], "reuse_bound");
    assert_eq!(res_bound.output["next_action"], "sw dev run -- <cmd>");
    assert!(
        !res_bound.output["next_action"]
            .as_str()
            .unwrap_or_default()
            .contains("--target"),
        "bound next_action must not emit non-existent --target flag"
    );

    // 4. EU residency requiring PAYG still triggers explicit ask_approval (zero silent spend)
    //    and notes both sw dev up/run/down and sw offload run --allow-payg.
    let op_payg = accepted(
        d,
        intent(
            "adv-payg-eu",
            "compute.advise.v1",
            json!({"command": "pytest", "mode": "remote", "residency": "eu"}),
        ),
    )
    .await;
    let res_payg = settled(d, op_payg).await.result.expect("payg advise");
    assert_eq!(res_payg.output["decision"], "ask_approval");
    assert_eq!(res_payg.output["needs_approval"], true);
    assert_eq!(res_payg.output["instance"], "daytona");
    assert_eq!(
        res_payg.output["next_action"],
        "sw offload run --instance daytona --allow-payg"
    );
    let payg_actions: Vec<&str> = res_payg.output["next_actions"]
        .as_array()
        .expect("next_actions")
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(
        payg_actions
            .contains(&"sw dev up --provider daytona && sw dev run -- <cmd> && sw dev down")
    );

    rig.daemon.stop();
    let _ = rig.thread.join();
}
