//! Wave 1 R5 cross-family integration tests:
//! 1. Unified atomic daily PAYG spend tracker shared between `machine.create.v1` and
//!    `placement.apply.v1` / `offload.run.v1`: enforced in BOTH orders (`create` -> `apply` AND
//!    `apply` -> `create`), with zero double-charging when `offload.run.v1` runs both.
//! 2. `daemon.operation(id)` falls back to SQLite (`Kernel::operation_from_store`) after F202
//!    settled-record eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    BillingModel, Constraints, Cost, CoverageScope, DailySpendTracker, DataLocality, DataResidency,
    Economics, EconomicsSource, ExecChunk, ExecSession, Executor, Factory, Instance, InstanceId,
    Inventory, InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, LookupContext,
    MachineState, ManualClock, OperationContext, PageCoverage, Persistence, PlacementTerms,
    Platform, ProviderEconomics, ProviderError, ProviderKind, Resource, ResourceGeneration,
    ResourceId, RunReply, RunRequest, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_family_compute::{
    PersonAllowancePolicy as ComputeAllowancePolicy, Settings as ComputeSettings,
    register_with_policy_and_spend,
};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, PersonAllowancePolicy as MachineAllowancePolicy,
    Settings as MachineSettings, register_with_durability,
};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey,
    KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind,
};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"w1-r5-spend"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct StaticPaygEcon;

impl Economics for StaticPaygEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        Box::pin(async {
            Ok(ProviderEconomics {
                currency: "USD".into(),
                billing_model: BillingModel::Payg,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: Some("2026-11-28T01:00:00Z".into()),
                tiers: vec![],
                allowance: None,
                quotas: None,
                account_scope: Some("acct-payg".into()),
                server_ttl_exempt: false,
                data_locality: None,
                notes: None,
            })
        })
    }
}

#[derive(Clone, Default)]
struct PaygMockProvider(Arc<Mutex<BTreeMap<String, Resource>>>);

impl PaygMockProvider {
    fn res(name: &str, state: MachineState, metadata: BTreeMap<String, String>) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(1),
            state,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(2048),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata,
        }
    }
}

impl Inventory for PaygMockProvider {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let resources = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        Box::pin(async move {
            Ok(InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Lifecycle for PaygMockProvider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let meta = map
            .get(&request.resource)
            .map(|r| r.metadata.clone())
            .unwrap_or_default();
        let state = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        let res = Self::res(&request.resource, state, meta);
        map.insert(request.resource.clone(), res.clone());
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: request.action,
                resource: res,
                changed: true,
                repeated: false,
                native: json!({}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "payg".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for PaygMockProvider {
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
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let res = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "sbx".into());
                let r = Self::res(&n, MachineState::Stopped, metadata);
                map.insert(n, r.clone());
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource: r,
                    repeated: false,
                    native: json!({}),
                })
            }
            AllocationRequest::Delete { id, generation } => {
                let n = id.0.strip_prefix("res_").unwrap_or(&id.0).to_owned();
                map.remove(&n);
                let mut r = Self::res(&n, MachineState::Stopped, BTreeMap::new());
                r.generation = ResourceGeneration(generation.0 + 1);
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    resource: r,
                    repeated: false,
                    native: json!({}),
                })
            }
        };
        Box::pin(async move { res })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "payg".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Executor for PaygMockProvider {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        _request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(b"ok\n".to_vec()),
                ExecChunk::Exit(0),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "payg".into(),
                    native: json!({}),
                },
            })
        })
    }
}

async fn run_op(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
) -> sw_kernel::Operation {
    let op = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit")
        .operation();
    for _ in 0..50_000 {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record;
        }
        tokio::task::yield_now().await;
    }
    panic!("op {key} did not settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_daily_spend_enforces_both_orders_without_double_charging_and_survives_f202_eviction()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let spend = Arc::new(DailySpendTracker::open_durable(
        Some(dir.path().join("daily-spend.json")),
        |path, bytes| {
            let _ = sw_store::durable::replace(path, bytes);
        },
    ));
    let provider = PaygMockProvider::default();

    let factory = Factory {
        kind: ProviderKind::new("cloud").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut inst = Instance::new(InstanceId::new("payg-1").expect("id"), &factory);
    inst.inventory = Some(Arc::new(provider.clone()));
    inst.lifecycle = Some(Arc::new(provider.clone()));
    inst.allocator = Some(Arc::new(provider.clone()));
    inst.executor = Some(Arc::new(provider));
    inst.placement = PlacementTerms {
        capacity_mib: Some(32768),
        cost: Some(Cost {
            per_hour: 0.40,
            currency: "USD".into(),
        }),
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Us),
            region: Some("us-east-1".into()),
            jurisdiction: None,
        }),
        idle_action: Default::default(),
        tags: vec!["rust".into()],
        catalog_only: false,
    };
    inst.economics = Some(Arc::new(StaticPaygEcon));

    // Cap = $0.15/day; each 15-minute run at $0.40/hr costs $0.10.
    // So ONE run ($0.10) succeeds, and a SECOND run ($0.20 > $0.15) MUST be refused in EITHER order!
    let mut composer = Composer::new();
    composer.instance(inst);
    register_with_durability(
        &mut composer,
        &MachineSettings {
            host: "payg-1".into(),
            idle_timeout: None,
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
        &ContextOptions::default(),
        &DurabilityOptions {
            allowance: Some(MachineAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: Some(0.15),
                max_usd_per_day: Some(0.15),
                max_lease_seconds: Some(900),
                max_concurrent_sandboxes: None,
            }),
            daily_spend: Some(spend.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register machines");
    register_with_policy_and_spend(
        &mut composer,
        ComputeSettings {
            primary: Some(InstanceId::new("payg-1").expect("id")),
            contract_version: 8,
            follow: false,
        },
        Some(ComputeAllowancePolicy {
            allow_billing_models: vec!["payg".into()],
            max_usd_per_run: Some(0.15),
            max_usd_per_day: Some(0.15),
            max_lease_seconds: Some(900),
            max_concurrent_sandboxes: None,
        }),
        spend.clone(),
    )
    .expect("register compute");

    let comp = composer.compose(1).expect("compose");
    // Low retained settled limit so we also prove `daemon.operation(id)` falls back to SQLite!
    let kcfg = KernelConfig {
        tail: 2,
        ..KernelConfig::default()
    };
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("unified.db"),
            policy: allow_all(),
            kernel: kcfg,
            ids: Box::new(RngIds::seeded(808)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me: Principal = "example@mac".parse().expect("principal");

    // Seed inventory & providers view.
    let inv = run_op(
        &daemon,
        &me,
        "inv-1",
        "inventory.observe.v1",
        json!({"instance": "payg-1"}),
    )
    .await;
    assert_eq!(inv.result.expect("inv").state, TerminalKind::Succeeded);
    let _obs = daemon
        .submit(Intent {
            principal: me.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new("obs-prov").expect("key"),
            capability: CapabilityName::new("providers.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit providers.observe");
    for _ in 0..5_000 {
        let page = daemon
            .view(sw_kernel::ViewRequest {
                view: "providers".into(),
                ..Default::default()
            })
            .await
            .expect("providers");
        if !page.rows.is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Order A (Day 1): direct `machine.create.v1` ($0.10) succeeds -> `placement.apply.v1` ($0.10) refused!
    let create_a = run_op(
        &daemon,
        &me,
        "order-a-create",
        "machine.create.v1",
        json!({"machine": "payg-1/vm-a", "lease_until": "2026-11-28T01:15:00Z"}),
    )
    .await;
    assert_eq!(
        create_a.result.as_ref().expect("create_a").state,
        TerminalKind::Succeeded,
        "order A create must succeed: {:?}",
        create_a.result
    );
    let plan_a = daemon
        .plan_placement(json!({"memory_mib": 2048, "providers": ["payg-1"], "allow_payg": true}))
        .await
        .expect("plan_a");
    let mut apply_a = plan_a["apply"].clone();
    apply_a["shards"] = json!(1);
    apply_a["lease_minutes"] = json!(15);
    let apply_res_a = run_op(&daemon, &me, "order-a-apply", "placement.apply.v1", apply_a).await;
    assert_eq!(
        apply_res_a.result.as_ref().expect("apply_a").state,
        TerminalKind::Failed,
        "order A placement.apply.v1 after direct create must exceed shared $0.15/day cap"
    );
    assert_eq!(
        apply_res_a
            .result
            .expect("res")
            .error
            .expect("err")
            .reason
            .as_str(),
        "SW_PLACEMENT_ALLOWANCE"
    );

    // Advance to Day 2!
    // Order B (Day 2): `placement.apply.v1` ($0.10) succeeds -> direct `machine.create.v1` ($0.10) refused!
    clock.advance(SignedDuration::from_hours(24));
    let plan_b = daemon
        .plan_placement(json!({"memory_mib": 2048, "providers": ["payg-1"], "allow_payg": true}))
        .await
        .expect("plan_b");
    let mut apply_b = plan_b["apply"].clone();
    apply_b["shards"] = json!(1);
    apply_b["lease_minutes"] = json!(15);
    let apply_res_b = run_op(&daemon, &me, "order-b-apply", "placement.apply.v1", apply_b).await;
    assert_eq!(
        apply_res_b.result.as_ref().expect("apply_b").state,
        TerminalKind::Succeeded,
        "order B placement.apply.v1 on Day 2 must succeed: {:?}",
        apply_res_b.result
    );
    let create_b = run_op(
        &daemon,
        &me,
        "order-b-create",
        "machine.create.v1",
        json!({"machine": "payg-1/vm-b", "lease_until": "2026-11-29T01:15:00Z"}),
    )
    .await;
    assert_eq!(
        create_b.result.as_ref().expect("create_b").state,
        TerminalKind::Failed,
        "order B direct machine.create.v1 after placement.apply.v1 must exceed shared $0.15/day cap"
    );
    let create_b_err = create_b.result.expect("res").error.expect("err");
    assert!(
        create_b_err.message.contains("SW_MACHINE_ALLOWANCE"),
        "expected SW_MACHINE_ALLOWANCE in error message, got: {create_b_err:?}"
    );

    // Advance to Day 3!
    // Order C (Day 3): `offload.run.v1` (costing $0.10 <= $0.15) MUST SUCCEED without double-charging
    // when it runs BOTH `placement.apply.v1` and child `machine.create.v1`!
    clock.advance(SignedDuration::from_hours(24));
    let offload_c = run_op(
        &daemon,
        &me,
        "order-c-offload",
        "offload.run.v1",
        json!({
            "workload": "rust-check",
            "command": ["true"],
            "mode": "remote",
            "memory_mib": 2048,
            "allow_payg": true,
            "lease_minutes": 15
        }),
    )
    .await;
    assert_eq!(
        offload_c.result.as_ref().expect("offload_c").state,
        TerminalKind::Succeeded,
        "offload.run.v1 must NOT double-charge daily spend across placement.apply + child machine.create: {:?}",
        offload_c.result
    );

    // Eviction check: with `max_settled_records = 2`, the very first `create_a` operation was
    // evicted from in-memory `Core.records`, yet `daemon.operation(create_a.id)` MUST still read
    // it back from SQLite!
    let evicted_read = daemon
        .operation(create_a.id)
        .await
        .expect("daemon.operation query")
        .expect("evicted operation must still be readable via SQLite fallback");
    assert_eq!(evicted_read.record.id, create_a.id);
    assert_eq!(
        evicted_read.record.result.expect("res").state,
        TerminalKind::Succeeded
    );

    daemon.stop();
    let _ = started.thread.join();
}
