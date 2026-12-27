//! M3 `ComputeAllowance` delegation enforcement and lease-stamping tests for `families/machines`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    BillingModel, Constraints, Cost, DataJurisdiction, DataLocality, DataResidency, Economics,
    EconomicsSource, Factory, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery,
    Isolation, Lifecycle, LifecycleAction, MachineState, ManualClock, OperationContext,
    PageCoverage, Persistence, PlacementTerms, Platform, ProviderEconomics, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, Standing, TransitionReceipt,
    TransitionRequest,
};
use sw_core::{Composer, DriverConfig, Open, Started, driver};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, META_LEASE_UNTIL, META_MANAGED, META_REAP_ACTION,
    PersonAllowancePolicy, Settings, register, register_with_durability,
};
use sw_kernel::{
    CapabilityName, ComputeAllowance, ContextId, CoverageStatus, DecisionId, Delegation,
    Disposition, Effect, EffectCall, EffectFuture, Intent, IntentKey, Interacted, KernelConfig,
    Observation, OperationId, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind, ViewRequest,
};
use sw_verb::snapshot::DirectCall;

#[derive(Debug)]
struct StubEcon(ProviderEconomics);

impl Economics for StubEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let econ = self.0.clone();
        Box::pin(async move { Ok(econ) })
    }
}

#[derive(Debug, Default)]
struct StubMachines {
    created_meta: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    machines: Mutex<BTreeMap<String, (String, u64)>>,
}

impl StubMachines {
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

impl Inventory for StubMachines {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let held = self.machines.lock().unwrap_or_else(PoisonError::into_inner);
        let metas = self
            .created_meta
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let page = InventoryPage {
            resources: held
                .iter()
                .map(|(n, (s, g))| {
                    let mut r = Self::res(n, s, *g);
                    if let Some(m) = metas.get(n) {
                        r.metadata = m.clone();
                    }
                    r
                })
                .collect(),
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

impl Lifecycle for StubMachines {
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

impl Allocator for StubMachines {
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
            AllocationRequest::Delete { id, generation } => {
                if let Err(e) = sw_compute::Verb::Delete
                    .admit(&id.0, &Standing::Listed(MachineState::from_word("stopped")))
                {
                    Err(e.into())
                } else {
                    Ok(AllocationReceipt {
                        action: Action::DELETE,
                        resource: Self::res(&id.0, "destroyed", generation.0 + 1),
                        repeated: false,
                        native: json!({}),
                    })
                }
            }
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

fn make_cloud_instance(
    id: &str,
    stub: Arc<StubMachines>,
    model: BillingModel,
    residency: DataResidency,
    jurisdiction: DataJurisdiction,
) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new(id).expect("kind"),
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
        build: Arc::new(|_, _, _| unreachable!("unused")),
    };
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    inst.inventory = Some(stub.clone());
    inst.allocator = Some(stub.clone());
    inst.lifecycle = Some(stub);
    inst.placement = PlacementTerms {
        capacity_mib: Some(32768),
        cost: (model == BillingModel::Payg).then_some(Cost {
            per_hour: 0.4,
            currency: "USD".into(),
        }),
        data_locality: Some(DataLocality {
            residency: Some(residency),
            region: Some(residency.as_str().into()),
            jurisdiction: Some(jurisdiction),
        }),
        idle_action: Default::default(),
        tags: Vec::new(),
        catalog_only: false,
    };
    inst.economics = Some(Arc::new(StubEcon(ProviderEconomics {
        currency: "USD".into(),
        billing_model: model,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: None,
        tiers: Vec::new(),
        allowance: None,
        quotas: None,
        account_scope: Some(format!("scope-{id}")),
        server_ttl_exempt: model == BillingModel::IncludedPool,
        data_locality: inst.placement.data_locality.clone(),
        notes: None,
    })));
    inst
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machine_create_and_stage_enforce_compute_allowance_and_stamp_default_lease() {
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T10:00:00Z".parse().expect("ts"),
    ));
    let payg_stub = Arc::new(StubMachines::default());
    let eu_stub = Arc::new(StubMachines::default());

    let mut composer = Composer::new();
    composer.instance(make_cloud_instance(
        "payg-us",
        payg_stub,
        BillingModel::Payg,
        DataResidency::Us,
        DataJurisdiction::UsEntity,
    ));
    composer.instance(make_cloud_instance(
        "pool-eu",
        eu_stub.clone(),
        BillingModel::IncludedPool,
        DataResidency::Eu,
        DataJurisdiction::EuSovereign,
    ));
    register(
        &mut composer,
        &Settings {
            host: "pool-eu".into(),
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
    let policy = crate::golden::policy();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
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
            allow_billing_models: vec!["included_pool".into()],
            payg_max_usd_per_run: None,
            max_concurrent_sandboxes: Some(4),
            default_lease_minutes: Some(90),
            require_residency: Some("eu".into()),
        }),
    };

    // 1. machine.create.v1 forwards additive lease_until, reap_action, and metadata to machine stage.
    let create_decl = composition
        .registry
        .get(&CapabilityName::new("machine.create.v1").expect("cap"))
        .expect("create decl");
    let composite = create_decl.composite.as_ref().expect("composite");
    let planned = (composite.plan)(
        &json!({
            "machine": "sbx-eu",
            "instance": "pool-eu",
            "lease_until": "2026-11-27T14:00:00Z",
            "reap_action": "stop",
            "metadata": {"custom.owner": "ci"}
        }),
        &[],
    );
    let machine_step = planned
        .children
        .iter()
        .find(|s| s.capability.as_str() == "machine.stage.machine.v1")
        .expect("machine step");
    assert_eq!(
        machine_step.arguments["lease_until"],
        "2026-11-27T14:00:00Z"
    );
    assert_eq!(machine_step.arguments["reap_action"], "stop");
    assert_eq!(machine_step.arguments["metadata"]["custom.owner"], "ci");

    // 2. machine.stage.machine.v1 enforces ComputeAllowance on payg-us.
    let stage_decl = composition
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").expect("cap"))
        .expect("stage decl");
    let Effect::ReconcilableWrite(stage_handler) = &stage_decl.effect else {
        panic!("expected ReconcilableWrite");
    };
    let direct_stage_bad = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 12),
        json!({"operation": "create", "machine": "sbx-bad", "instance": "payg-us"}),
    )
    .expect("direct stage bad");
    let err_stage = stage_handler
        .interact(
            EffectCall {
                delegation: Some(&delegation),
                ..direct_stage_bad.call()
            },
            None,
        )
        .await
        .expect_err("stage must enforce ComputeAllowance");
    assert_eq!(err_stage.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    // 4. machine.stage.machine.v1 stamps forge.lease_until from default_lease_minutes (10:00 + 90m = 11:30Z) when omitted!
    let direct_stage_ok = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 13),
        json!({"operation": "create", "machine": "sbx-eu", "instance": "pool-eu"}),
    )
    .expect("direct stage ok");
    let Interacted::Done(_) = stage_handler
        .interact(
            EffectCall {
                delegation: Some(&delegation),
                ..direct_stage_ok.call()
            },
            None,
        )
        .await
        .expect("stage ok")
    else {
        panic!("expected Done");
    };
    let meta = eu_stub
        .created_meta
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get("sbx-eu")
        .cloned()
        .expect("created meta");
    assert_eq!(meta.get(META_MANAGED).map(String::as_str), Some("true"));
    assert_eq!(
        meta.get(META_LEASE_UNTIL).map(String::as_str),
        Some("2026-11-27T11:30:00Z")
    );
    assert!(meta.contains_key(META_REAP_ACTION));

    // 5. PAYG cap compares per-run estimate (`per_hour * lease_hours * shards`) instead of raw hourly rate:
    // `payg-us` is $0.40/h -> 15m default lease = $0.10/run (allowed under $0.20 cap),
    // while 60m lease = $0.40/run (refused under $0.20 cap).
    let payg_short_lease = Delegation {
        for_person: "example@gate".parse().expect("principal"),
        ceiling: "offload".into(),
        expires: "2026-11-28T00:00:00Z".parse().expect("ts"),
        granted_by: DecisionId::from_parts(Timestamp::UNIX_EPOCH, 2),
        proxy: None,
        compute_allowance: Some(ComputeAllowance {
            allow_billing_models: vec!["payg".into()],
            payg_max_usd_per_run: Some(0.20),
            max_concurrent_sandboxes: Some(4),
            default_lease_minutes: None, // defaults to 15m = 0.25h => $0.10 <= $0.20
            require_residency: None,
        }),
    };
    let direct_payg_ok = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 14),
        json!({"operation": "create", "machine": "sbx-payg-short", "instance": "payg-us"}),
    )
    .expect("direct payg short");
    stage_handler
        .interact(
            EffectCall {
                delegation: Some(&payg_short_lease),
                ..direct_payg_ok.call()
            },
            None,
        )
        .await
        .expect("0.40/h * 0.25h = $0.10 must pass $0.20 per-run cap");

    let payg_long_lease = Delegation {
        compute_allowance: Some(ComputeAllowance {
            allow_billing_models: vec!["payg".into()],
            payg_max_usd_per_run: Some(0.20),
            max_concurrent_sandboxes: Some(4),
            default_lease_minutes: Some(60), // 1.0h => $0.40 > $0.20
            require_residency: None,
        }),
        ..payg_short_lease
    };
    let direct_payg_over = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 15),
        json!({"operation": "create", "machine": "sbx-payg-long", "instance": "payg-us"}),
    )
    .expect("direct payg long");
    let err_over = stage_handler
        .interact(
            EffectCall {
                delegation: Some(&payg_long_lease),
                ..direct_payg_over.call()
            },
            None,
        )
        .await
        .expect_err("0.40/h * 1.0h = $0.40 must exceed $0.20 per-run cap");
    assert_eq!(err_over.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    let _: Value = json!({"ok": true});
    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machine_create_enforces_person_allowance_without_delegation_daily_lease_bad_rates_and_context()
 {
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T10:00:00Z".parse().expect("ts"),
    ));
    let payg_stub = Arc::new(StubMachines::default());
    let bad_stub = Arc::new(StubMachines::default());

    let mut bad_inst = make_cloud_instance(
        "payg-nan",
        bad_stub,
        BillingModel::Payg,
        DataResidency::Us,
        DataJurisdiction::UsEntity,
    );
    bad_inst.placement.cost = Some(Cost {
        per_hour: f64::NAN,
        currency: "USD".into(),
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let mut composer = Composer::new();
    composer.instance(make_cloud_instance(
        "payg-us",
        payg_stub.clone(),
        BillingModel::Payg,
        DataResidency::Us,
        DataJurisdiction::UsEntity,
    ));
    composer.instance(bad_inst);
    composer.fold(sw_kernel::ViewDecl::new(
        sw_kernel::FoldSpec {
            view: "placements".into(),
            key: "/key".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        "/placements",
    ));
    register_with_durability(
        &mut composer,
        &Settings {
            host: "payg-us".into(),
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
        &ContextOptions::default(),
        &DurabilityOptions {
            allowance: Some(PersonAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: Some(0.20),
                max_usd_per_day: Some(0.25),
                max_lease_seconds: Some(1800), // 30m max
                max_concurrent_sandboxes: Some(4),
            }),
            daily_spend_path: Some(dir.path().join("daily-spend.json")),
            ..DurabilityOptions::default()
        },
    )
    .expect("register machines");

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: crate::golden::policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(43)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let stage_decl = composition
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").expect("cap"))
        .expect("stage decl");
    let Effect::ReconcilableWrite(stage_handler) = &stage_decl.effect else {
        panic!("expected ReconcilableWrite");
    };

    // 1. Explicit lease_until exceeding max_lease_seconds (60m > 30m) is REFUSED even with delegation=None!
    let direct_long = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 101),
        json!({
            "operation": "create",
            "machine": "sbx-long",
            "instance": "payg-us",
            "lease_until": "2026-11-27T11:00:00Z"
        }),
    )
    .expect("direct long");
    let err_long = stage_handler
        .interact(direct_long.call(), None)
        .await
        .expect_err("explicit lease exceeding max_lease_seconds must be refused");
    assert_eq!(err_long.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    // 2. NaN hourly rate fails closed with SW_MACHINE_ALLOWANCE!
    let direct_nan = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 102),
        json!({
            "operation": "create",
            "machine": "sbx-nan",
            "instance": "payg-nan"
        }),
    )
    .expect("direct nan");
    let err_nan = stage_handler
        .interact(direct_nan.call(), None)
        .await
        .expect_err("NaN rate must fail closed");
    assert_eq!(err_nan.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    // 3. Direct create WITHOUT delegation in non-default Context "acme":
    //    omitted lease_until stamps max_lease_seconds (30m -> $0.20 <= $0.20 run, <= $0.25 day)
    //    AND stamps metadata["sw.context"] = "acme"!
    let acme_ctx: ContextId = "acme".parse().expect("ctx");
    let direct_ok = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 103),
        json!({
            "operation": "create",
            "machine": "sbx-acme-1",
            "instance": "payg-us"
        }),
    )
    .expect("direct ok");
    stage_handler
        .interact(
            EffectCall {
                context: &acme_ctx,
                ..direct_ok.call()
            },
            None,
        )
        .await
        .expect("first 30m create ($0.20) must succeed");

    let meta = payg_stub
        .created_meta
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get("sbx-acme-1")
        .cloned()
        .expect("meta");
    assert_eq!(meta.get("sw.context").map(String::as_str), Some("acme"));
    assert_eq!(
        meta.get(META_LEASE_UNTIL).map(String::as_str),
        Some("2026-11-27T10:30:00Z")
    );

    // 4. Attempting to create an already-existing machine MUST NOT burn daily spend,
    //    while a second distinct machine on the same UTC day ($0.20 + $0.20 = $0.40 > $0.25)
    //    MUST be refused!
    let direct_day_over = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 104),
        json!({
            "operation": "create",
            "machine": "sbx-acme-2",
            "instance": "payg-us"
        }),
    )
    .expect("direct day over");
    let err_day = stage_handler
        .interact(direct_day_over.call(), None)
        .await
        .expect_err("second create on same UTC day must exceed $0.25 daily cap");
    assert_eq!(err_day.reason.as_str(), "SW_MACHINE_ALLOWANCE");

    // 5. Inventory observe populates `machines` View row with durable `context: "acme"` from metadata!
    let me = Principal::Daemon(daemon.info().id);
    let obs_sub = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new("obs-acme").expect("key"),
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            arguments: json!({"instance": "payg-us"}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit inventory");
    for _ in 0..50_000 {
        if let Some(op) = daemon.operation(obs_sub.operation()).await.expect("op")
            && matches!(op.record.state, OperationState::Settled(_))
        {
            assert_eq!(
                op.record.result.expect("res").state,
                TerminalKind::Succeeded
            );
            break;
        }
        tokio::task::yield_now().await;
    }
    let page = daemon
        .view(ViewRequest {
            view: "machines".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("machines view");
    let row = page
        .rows
        .iter()
        .find(|r| r["current"]["machine"] == "payg-us/sbx-acme-1")
        .expect("sbx-acme-1 row");
    assert_eq!(row["current"]["context"], json!("acme"));

    // 6. Advancing clock to the next UTC day resets daily cap so a new create succeeds!
    clock.advance(SignedDuration::from_hours(24));
    let direct_next_day = DirectCall::new(
        stage_decl,
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 105),
        json!({
            "operation": "create",
            "machine": "sbx-next-day",
            "instance": "payg-us"
        }),
    )
    .expect("direct next day");
    stage_handler
        .interact(direct_next_day.call(), None)
        .await
        .expect("next UTC day must reset daily spend cap");

    daemon.stop();
    let _ = thread.join();
}
