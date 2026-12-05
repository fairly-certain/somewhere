//! Wave 1 W1-C1 tests for `ComputeAllowance` unit-mismatch fix, atomic `spend:<person>`
//! concurrent spend reservations + release/expiry, and daemon-owned `offload.run.v1` `Composite`
//! execution & cancellation cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, BillingModel, Constraints, Cost, DataLocality, DataResidency, Economics,
    EconomicsSource, Factory, HostPressure, HostPressureSource, Instance, InstanceId, Isolation,
    ManualClock, Persistence, PlacementTerms, PressureBand, ProviderEconomics, ProviderError,
    ProviderKind,
};
use sw_core::{Composer, Daemon, DriverConfig, Exit, Open, Started, driver};
use sw_family_compute::{
    PersonAllowancePolicy, ProviderFreshnessTracker, Settings, register_with_policy,
    register_with_tracker,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ComputeAllowance, ContextId, Delegation, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId,
    OperationIntent, OperationState, Principal, Receipt, RngIds, SchemaDoc, Submitted, Terminal,
    ViewDecl,
};

use crate::world::{accepted, rows, settled, until};

#[derive(Debug)]
struct StaticEcon(ProviderEconomics);

impl Economics for StaticEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let econ = self.0.clone();
        Box::pin(async move { Ok(econ) })
    }
}

#[derive(Debug)]
struct StaticPressure(HostPressure);

impl HostPressureSource for StaticPressure {
    fn pressure(&self) -> HostPressure {
        self.0.clone()
    }
}

#[derive(Debug)]
struct SimpleInventory;

impl Execute for SimpleInventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("machines".into(), json!([]));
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

#[derive(Debug)]
struct StubExec {
    status: i32,
    started: Option<Arc<tokio::sync::Notify>>,
    gate: Option<Arc<tokio::sync::Notify>>,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl Execute for StubExec {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let args = call.arguments.clone();
        let status = self.status;
        let started = self.started.clone();
        let gate = self.gate.clone();
        let seen = self.seen.clone();
        Box::pin(async move {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(args.clone());
            if let Some(notify) = started {
                notify.notify_waiters();
            }
            if let Some(gate) = gate {
                gate.notified().await;
            }
            let machine = args["machine"].as_str().unwrap_or("unknown").to_owned();
            let mut output = Map::new();
            output.insert("machine".into(), json!(machine));
            output.insert("status".into(), json!(status));
            output.insert("stdout".into(), json!("ok"));
            output.insert("stderr".into(), json!(""));
            output.insert("truncated".into(), json!(false));
            output.insert("interactive".into(), json!(false));
            Ok(Receipt {
                provider: "machines".into(),
                native: json!({"status": status}),
                output,
                summary: format!("exited {status}"),
                resource_generation: None,
            })
        })
    }
}

fn factory() -> Factory {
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

fn payg_instance(id: &str, per_hour: f64) -> Instance {
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory());
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib: Some(32768),
        cost: Some(Cost {
            per_hour,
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
    inst.economics = Some(Arc::new(StaticEcon(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::Payg,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-28T00:00:00Z".into()),
        tiers: vec![],
        allowance: None,
        quotas: None,
        account_scope: Some(format!("scope-{id}")),
        server_ttl_exempt: false,
        data_locality: None,
        notes: None,
    })));
    inst
}

fn included_pool_instance(id: &str) -> Instance {
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory());
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib: Some(32768),
        cost: None,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: None,
        }),
        idle_action: Default::default(),
        tags: vec!["rust".into()],
        catalog_only: false,
    };
    inst.economics = Some(Arc::new(StaticEcon(ProviderEconomics {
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
    })));
    inst
}

fn local_instance(band: PressureBand) -> Instance {
    let mut inst = Instance::new(InstanceId::new("local").expect("id"), &factory());
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib: Some(16384),
        cost: None,
        data_locality: Some(DataLocality {
            residency: Some(DataResidency::Local),
            region: Some("local".into()),
            jurisdiction: None,
        }),
        idle_action: Default::default(),
        tags: vec!["rust".into()],
        catalog_only: false,
    };
    inst.host_pressure = Some(Arc::new(StaticPressure(HostPressure {
        cpu_load_ratio: if band == PressureBand::Saturated {
            1.5
        } else {
            0.2
        },
        mem_available_mib: if band == PressureBand::Saturated {
            2048
        } else {
            12288
        },
        mem_total_mib: 16384,
        active_heavy_jobs: if band == PressureBand::Saturated {
            3
        } else {
            0
        },
        band,
        observed_at: Timestamp::UNIX_EPOCH,
    })));
    inst
}

fn permissive_policy() -> Policy {
    policy_approving_offload("offload.*")
}

/// [`permissive_policy`] with its saved offload approval narrowed to `offload_action`, so
/// the shipped default layer still asks for every other offload capability.
fn policy_approving_offload(offload_action: &str) -> Policy {
    const CEILING: &str = "layer: ceiling\nversion: 1\nstatements:\n  - {id: allow-compute, when: {action: 'placement.*'}, effect: allow}\n  - {id: allow-advise, when: {action: 'compute.*'}, effect: allow}\n  - {id: allow-offload, when: {action: 'offload.*'}, effect: allow}\n  - {id: allow-exec, when: {action: 'machine.*'}, effect: allow}\n";
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::from([(
            "compute-run".to_owned(),
            Layer::parse("ceilings/compute-run.yaml", CEILING).expect("ceiling"),
        )]),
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
                    action: "placement.*".into(),
                    resources: vec!["*".into()],
                    context: "personal".parse().expect("personal ctx"),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "placement.*".into(),
                    resources: vec!["*".into()],
                    context: "acme".parse().expect("acme ctx"),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: offload_action.into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "machine.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "kernel.delegation.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "agent:*/*".into(),
                    action: "placement.*".into(),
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

#[derive(Debug)]
struct StubMachineOp {
    seen: Arc<Mutex<Vec<String>>>,
}

impl Execute for StubMachineOp {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let seen = self.seen.clone();
        Box::pin(async move {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(machine.clone());
            let mut output = Map::new();
            output.insert("machine".into(), json!(machine));
            Ok(Receipt {
                provider: "machines".into(),
                native: json!({"ok": true}),
                output,
                summary: format!("machine op {machine}"),
                resource_generation: None,
            })
        })
    }
}

struct TestRig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    thread: std::thread::JoinHandle<Exit>,
    created_machines: Arc<Mutex<Vec<String>>>,
    deleted_machines: Arc<Mutex<Vec<String>>>,
}

fn open_rig(instances: Vec<Instance>, primary: &str, exec: Option<Arc<StubExec>>) -> TestRig {
    open_rig_with_policy(instances, primary, exec, None)
}

fn open_rig_with_policy(
    instances: Vec<Instance>,
    primary: &str,
    exec: Option<Arc<StubExec>>,
    allowance: Option<PersonAllowancePolicy>,
) -> TestRig {
    open_rig_under(instances, primary, exec, allowance, permissive_policy())
}

fn open_rig_under(
    instances: Vec<Instance>,
    primary: &str,
    exec: Option<Arc<StubExec>>,
    allowance: Option<PersonAllowancePolicy>,
    policy: Policy,
) -> TestRig {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T00:00:00Z".parse().expect("ts"),
    ));
    let created_machines = Arc::new(Mutex::new(Vec::new()));
    let deleted_machines = Arc::new(Mutex::new(Vec::new()));
    let mut composer = Composer::new();
    for inst in instances {
        composer.instance(inst);
    }
    let mut inv = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(SimpleInventory)),
        primary,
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

    if let Some(exec_handler) = exec {
        composer.adapter("machines");
        let mut exec_decl = CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(exec_handler),
            "machines",
        );
        exec_decl.interruptible = true;
        composer.capability(exec_decl);
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: created_machines.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: deleted_machines.clone(),
            })),
            "machines",
        ));
    }

    let settings = Settings {
        primary: Some(InstanceId::new(primary).expect("id")),
        contract_version: 8,
        follow: false,
    };
    let tracker = Arc::new(ProviderFreshnessTracker::new());
    if allowance.is_some() {
        register_with_policy(&mut composer, settings, allowance)
            .expect("compute registers with policy");
    } else {
        register_with_tracker(&mut composer, settings, tracker).expect("compute registers");
    }

    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(101)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    TestRig {
        _dir: dir,
        daemon,
        clock,
        thread,
        created_machines,
        deleted_machines,
    }
}

async fn observe_providers(daemon: &Daemon, ids: &[&str]) {
    for id in ids {
        let op = accepted(
            daemon,
            person_intent(
                &format!("inv-{id}"),
                sw_family_compute::INVENTORY,
                json!({"instance": id}),
            ),
        )
        .await;
        settled(daemon, op).await;
    }
    accepted(
        daemon,
        person_intent("obs-providers", "providers.observe.v1", json!({})),
    )
    .await;
    until(daemon, "providers view populates", || async {
        rows(daemon, "providers").await.len() == ids.len()
    })
    .await;
}

fn person_intent(key: &str, cap: &str, args: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(cap).expect("cap"),
        arguments: args,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn grant_delegation(daemon: &Daemon, allowance: ComputeAllowance) -> Delegation {
    let expires: Timestamp = "2026-11-28T12:00:00Z".parse().expect("ts");
    let op = accepted(
        daemon,
        person_intent(
            "grant-delegation",
            "kernel.delegation.grant.v1",
            json!({
                "run": "agent:claude/run-spend",
                "ceiling": "compute-run",
                "expires": expires,
                "compute_allowance": allowance,
            }),
        ),
    )
    .await;
    let decision = daemon
        .operation(op)
        .await
        .expect("read")
        .expect("op")
        .decisions[0];
    until(daemon, "delegation holds", || async {
        daemon.grant(decision).await.is_ok_and(|g| g.at.holds())
    })
    .await;
    daemon.grant(decision).await.expect("grant").delegation
}

fn agent_intent(delegation: &Delegation, key: &str, cap: &str, args: Value) -> Intent {
    Intent {
        principal: "agent:claude/run-spend".parse().expect("agent"),
        delegation: Some(delegation.clone()),
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(cap).expect("cap"),
        arguments: args,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_allowance_enforces_run_spend_atomic_scope_release_and_expiry() {
    // Two PAYG instances at $0.40/h each. Cap = $0.15, default_lease_minutes = 15 (0.25h).
    // 1 shard = $0.40 * 0.25 * 1 = $0.10 (100_000 micro-USD) <= $0.15 (PASS)
    // 2 shards = $0.40 * 0.25 * 2 = $0.20 (200_000 micro-USD) > $0.15 (REFUSE)
    let rig = open_rig(
        vec![payg_instance("payg-a", 0.40), payg_instance("payg-b", 0.40)],
        "payg-a",
        None,
    );
    let d = &rig.daemon;
    observe_providers(d, &["payg-a", "payg-b"]).await;

    let delegation = grant_delegation(
        d,
        ComputeAllowance {
            allow_billing_models: vec!["payg".into()],
            payg_max_usd_per_run: Some(0.15),
            max_concurrent_sandboxes: Some(4),
            default_lease_minutes: Some(15),
            require_residency: None,
        },
    )
    .await;

    let plan_a = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-a"]}))
        .await
        .expect("plan a");
    let plan_b = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-b"]}))
        .await
        .expect("plan b");

    // 1. 2 shards ($0.40/h * 0.25h * 2 = $0.20 > $0.15) is refused with full diagnostic message.
    let mut too_many_shards = plan_a["apply"].clone();
    too_many_shards["shards"] = json!(2);
    too_many_shards["spend_scope"] = json!("spend:example@gate");
    let op_refused = accepted(
        d,
        agent_intent(
            &delegation,
            "apply-2-shards",
            "placement.apply.v1",
            too_many_shards,
        ),
    )
    .await;
    let res_refused = settled(d, op_refused).await;
    assert_eq!(
        res_refused.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
            "SW_PLACEMENT_ALLOWANCE"
        )))
    );
    let err_msg = res_refused
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.message.clone())
        .unwrap_or_default();
    for needle in [
        "per_hour",
        "lease_minutes",
        "shards",
        "estimated_run_usd",
        "max_usd",
    ] {
        assert!(
            err_msg.contains(needle),
            "expected {needle:?} in allowance error: {err_msg}"
        );
    }

    // 2. Two CONCURRENT 1-shard applies ($0.10 each) on DIFFERENT instances under the SAME
    // spend_scope serialize on the spend:<person> Lease so ONLY ONE admits ($0.10 <= $0.15)
    // and the second is refused ($0.20 > $0.15)!
    let mut apply_a = plan_a["apply"].clone();
    apply_a["shards"] = json!(1);
    apply_a["lease_minutes"] = json!(15);
    apply_a["spend_scope"] = json!("spend:example@gate");
    let mut apply_b = plan_b["apply"].clone();
    apply_b["shards"] = json!(1);
    apply_b["lease_minutes"] = json!(15);
    apply_b["spend_scope"] = json!("spend:example@gate");

    let (sub_a, sub_b) = tokio::join!(
        d.submit(agent_intent(
            &delegation,
            "conc-a",
            "placement.apply.v1",
            apply_a
        )),
        d.submit(agent_intent(
            &delegation,
            "conc-b",
            "placement.apply.v1",
            apply_b
        )),
    );
    let mut succeeded_op: Option<(OperationId, String)> = None;
    let mut refused_count = 0usize;
    for (inst, sub) in [("payg-a", sub_a), ("payg-b", sub_b)] {
        let Submitted::Accepted { operation, .. } = sub.expect("submitted") else {
            panic!("expected accepted");
        };
        let op = settled(d, operation).await;
        match op.state {
            OperationState::Settled(Terminal::Succeeded) => {
                let res = op.result.expect("result");
                assert_eq!(res.output["placement"]["reserved_micro_usd"], 100_000);
                assert_eq!(res.output["placement"]["shards"], 1);
                assert_eq!(
                    res.output["placement"]["spend_scope"],
                    "spend:person:example@gate"
                );
                assert!(res.output["placement"]["expires_at"].is_string());
                succeeded_op = Some((operation, inst.to_owned()));
            }
            OperationState::Settled(Terminal::Failed(ref reason))
                if reason.as_str() == "SW_PLACEMENT_ALLOWANCE" =>
            {
                refused_count += 1;
            }
            other => panic!("unexpected state for {inst}: {other:?}"),
        }
    }
    let (winner_op, winner_inst) = succeeded_op.expect("exactly one winner");
    assert_eq!(
        refused_count, 1,
        "second concurrent apply must be refused by spend cap"
    );

    // 3. Releasing the winner frees the spend reservation so a subsequent apply succeeds!
    let rel_op = accepted(
        d,
        person_intent(
            "release-winner",
            "placement.release.v1",
            json!({
                "instance": winner_inst,
                "placement": winner_op.to_string(),
                "spend_scope": "spend:example@gate",
            }),
        ),
    )
    .await;
    assert_eq!(
        settled(d, rel_op).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    let plan_after_rel = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-a"]}))
        .await
        .expect("plan after release");
    let mut apply_after_rel = plan_after_rel["apply"].clone();
    apply_after_rel["shards"] = json!(1);
    apply_after_rel["lease_minutes"] = json!(15);
    apply_after_rel["spend_scope"] = json!("spend:example@gate");
    let op_re = accepted(
        d,
        agent_intent(
            &delegation,
            "apply-after-release",
            "placement.apply.v1",
            apply_after_rel,
        ),
    )
    .await;
    assert_eq!(
        settled(d, op_re).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    // 4. Advance clock past the 15-minute lease expiry: stale reservation auto-expires and a
    // new apply succeeds without an explicit release!
    rig.clock.advance(SignedDuration::from_mins(16));
    let plan_after_exp = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-b"]}))
        .await
        .expect("plan after expiry");
    let mut apply_after_exp = plan_after_exp["apply"].clone();
    apply_after_exp["shards"] = json!(1);
    apply_after_exp["lease_minutes"] = json!(15);
    apply_after_exp["spend_scope"] = json!("spend:example@gate");
    let op_exp = accepted(
        d,
        agent_intent(
            &delegation,
            "apply-after-expiry",
            "placement.apply.v1",
            apply_after_exp,
        ),
    )
    .await;
    assert_eq!(
        settled(d, op_exp).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_run_composite_executes_sanitizes_and_cleans_up_on_success_failure_and_cancel() {
    // Part A: Success path (advise -> plan -> reserve -> execute -> cleanup) + Law 8 redaction.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let exec_ok = Arc::new(StubExec {
        status: 0,
        started: None,
        gate: None,
        seen: seen.clone(),
    });
    let rig = open_rig(
        vec![
            local_instance(PressureBand::Saturated),
            included_pool_instance("exe-eu"),
        ],
        "local",
        Some(exec_ok),
    );
    let d = &rig.daemon;
    observe_providers(d, &["local", "exe-eu"]).await;

    let secret = "ghp_offload_secret_token_999";
    let op_ok = accepted(
        d,
        person_intent(
            "offload-ok",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test", "--token", secret],
                "mode": "remote",
                "memory_mib": 4096,
                "shards": 1,
                "lease_minutes": 15,
                "keep": false,
                "spend_scope": "spend:example@gate"
            }),
        ),
    )
    .await;
    let settled_ok = settled(d, op_ok).await;
    assert_eq!(
        settled_ok.state,
        OperationState::Settled(Terminal::Succeeded),
        "{:?}",
        settled_ok.result
    );
    let out = &settled_ok.result.as_ref().expect("result").output;
    assert_eq!(out["decision"], "remote");
    assert_eq!(out["instance"], "exe-eu");
    assert_eq!(out["released"], true);
    assert_eq!(out["exit_status"], 0);
    assert_eq!(out["command_head"], "cargo test");
    let result_json = serde_json::to_string(&settled_ok.result).expect("json");
    assert!(
        !result_json.contains(secret),
        "Law 8 violated: raw command secret leaked into offload result: {result_json}"
    );
    let ledgers = rows(d, "placements").await;
    let exe_ledger = ledgers
        .iter()
        .find(|r| r["instance"] == "exe-eu")
        .expect("exe-eu ledger");
    assert_eq!(
        exe_ledger["reserved_mib"], 0,
        "cleanup must release reservation"
    );
    assert_eq!(
        seen.lock().unwrap_or_else(PoisonError::into_inner).len(),
        1,
        "execute child must run once"
    );
    assert_eq!(
        rig.created_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "unbound offload must create 1 ephemeral machine"
    );
    assert_eq!(
        rig.deleted_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "keep=false offload must delete the ephemeral machine"
    );

    // Part B: keep=true retains the reservation; ask_approval on PAYG-only pauses cleanly.
    let op_keep = accepted(
        d,
        person_intent(
            "offload-keep",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "check"],
                "mode": "remote",
                "memory_mib": 4096,
                "keep": true,
            }),
        ),
    )
    .await;
    let settled_keep = settled(d, op_keep).await;
    assert_eq!(
        settled_keep.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        settled_keep.result.as_ref().unwrap().output["released"],
        false
    );
    let ledgers_keep = rows(d, "placements").await;
    let exe_keep = ledgers_keep
        .iter()
        .find(|r| r["instance"] == "exe-eu")
        .expect("exe-eu ledger");
    assert_eq!(exe_keep["reserved_mib"], 4096);

    rig.daemon.stop();
    let _ = rig.thread.join();

    // Part C: Non-zero command exit status fails offload.run.v1 AFTER running placement.release.v1.
    let exec_fail = Arc::new(StubExec {
        status: 2,
        started: None,
        gate: None,
        seen: Arc::new(Mutex::new(Vec::new())),
    });
    let rig_fail = open_rig(
        vec![
            local_instance(PressureBand::Saturated),
            included_pool_instance("exe-eu"),
        ],
        "local",
        Some(exec_fail),
    );
    observe_providers(&rig_fail.daemon, &["local", "exe-eu"]).await;
    let op_fail = accepted(
        &rig_fail.daemon,
        person_intent(
            "offload-exit-2",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
            }),
        ),
    )
    .await;
    let settled_fail = settled(&rig_fail.daemon, op_fail).await;
    assert!(
        matches!(
            settled_fail.state,
            OperationState::Settled(Terminal::Failed(_))
        ),
        "non-zero workload exit status must fail offload.run.v1 closed: {:?}",
        settled_fail.result
    );
    let fail_err = settled_fail
        .result
        .as_ref()
        .expect("result")
        .error
        .as_ref()
        .expect("error");
    assert!(
        fail_err.message.contains("exited with status 2")
            && fail_err.message.contains("placement reservation released"),
        "unexpected error: {fail_err:?}"
    );
    let ledgers_fail = rows(&rig_fail.daemon, "placements").await;
    assert_eq!(
        ledgers_fail
            .iter()
            .find(|r| r["instance"] == "exe-eu")
            .expect("ledger")["reserved_mib"],
        0
    );
    rig_fail.daemon.stop();
    let _ = rig_fail.thread.join();

    // Part D: Cancellation while execute is in-flight runs Composite.cleanup (placement.release.v1)!
    let seen_cancel = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new(tokio::sync::Notify::new());
    let exec_block = Arc::new(StubExec {
        status: 0,
        started: None,
        gate: Some(gate.clone()),
        seen: seen_cancel.clone(),
    });
    let rig_cancel = open_rig(
        vec![
            local_instance(PressureBand::Saturated),
            included_pool_instance("exe-eu"),
        ],
        "local",
        Some(exec_block),
    );
    let dc = &rig_cancel.daemon;
    observe_providers(dc, &["local", "exe-eu"]).await;

    let op_cancel = accepted(
        dc,
        person_intent(
            "offload-cancel",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
                "spend_scope": "spend:example@gate",
            }),
        ),
    )
    .await;

    // Wait until reserve succeeded (reserved_mib == 4096) and execute has started.
    until(
        dc,
        "reservation held and execute started before cancel",
        || async {
            let reserved = rows(dc, "placements")
                .await
                .iter()
                .any(|r| r["instance"] == "exe-eu" && r["reserved_mib"] == 4096);
            let exec_started = !seen_cancel
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty();
            reserved && exec_started
        },
    )
    .await;

    dc.deliver(
        op_cancel,
        OperationIntent::Cancel {
            key: IntentKey::new("cancel-offload").expect("key"),
        },
        "example@gate".parse().expect("principal"),
    )
    .await
    .expect("cancel delivered");

    let settled_cancel = settled(dc, op_cancel).await;
    assert_eq!(
        settled_cancel.state,
        OperationState::Settled(Terminal::Cancelled),
        "{:?}",
        settled_cancel.result
    );
    let cancel_out = &settled_cancel.result.as_ref().expect("result").output;
    assert_eq!(cancel_out["released"], true);
    let ledgers_cancel = rows(dc, "placements").await;
    assert_eq!(
        ledgers_cancel
            .iter()
            .find(|r| r["instance"] == "exe-eu")
            .expect("ledger")["reserved_mib"],
        0,
        "cancellation cleanup must release placement reservation"
    );
    assert_eq!(
        rig_cancel
            .deleted_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "cancellation cleanup must also delete the ephemeral machine"
    );

    rig_cancel.daemon.stop();
    let _ = rig_cancel.thread.join();

    // Part E: PAYG-only with allow_payg=false fails closed with allowance refusal without reserving anything.
    let rig_payg = open_rig(vec![payg_instance("payg-only", 0.50)], "payg-only", None);
    observe_providers(&rig_payg.daemon, &["payg-only"]).await;
    let op_ask = accepted(
        &rig_payg.daemon,
        person_intent(
            "offload-ask-payg",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
                "allow_payg": false,
            }),
        ),
    )
    .await;
    let settled_ask = settled(&rig_payg.daemon, op_ask).await;
    assert!(
        matches!(
            settled_ask.state,
            OperationState::Settled(Terminal::Failed(_))
        ),
        "ask_approval must fail offload.run.v1 closed rather than settling Succeeded: {:?}",
        settled_ask.result
    );
    let ask_err = settled_ask
        .result
        .as_ref()
        .expect("result")
        .error
        .as_ref()
        .expect("error");
    assert_eq!(ask_err.reason.as_str(), "SW_PLACEMENT_ALLOWANCE");
    assert!(
        ask_err.message.contains("next_action:") || ask_err.message.contains("PAYG"),
        "ask_approval refusal must explain reason and next_action: {ask_err:?}"
    );
    assert!(rows(&rig_payg.daemon, "placements").await.is_empty());

    rig_payg.daemon.stop();
    let _ = rig_payg.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compute_allowance_derives_server_spend_scope_enforces_daily_cross_context_lease_and_bad_rates()
 {
    let rig = open_rig_with_policy(
        vec![
            payg_instance("payg-a", 0.40),
            payg_instance("payg-b", 0.40),
            payg_instance("payg-nan", f64::NAN),
            payg_instance("payg-neg", -0.50),
        ],
        "payg-a",
        None,
        Some(PersonAllowancePolicy {
            allow_billing_models: vec!["payg".into()],
            max_usd_per_run: Some(0.15),
            max_usd_per_day: Some(0.18),
            max_lease_seconds: Some(900), // 15m hard ceiling
            max_concurrent_sandboxes: Some(4),
        }),
    );
    let d = &rig.daemon;
    observe_providers(d, &["payg-a", "payg-b", "payg-nan", "payg-neg"]).await;

    let plan_a = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-a"], "allow_payg": true}))
        .await
        .expect("plan a");
    assert!(plan_a["apply"].is_object(), "plan_a={plan_a}");
    let plan_b = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-b"], "allow_payg": true}))
        .await
        .expect("plan b");
    assert!(plan_b["apply"].is_object(), "plan_b={plan_b}");

    // 1. Explicit lease_minutes=30 (> max_lease_seconds=900s = 15m) is refused even with no delegation!
    let mut long_lease = plan_a["apply"].clone();
    long_lease["lease_minutes"] = json!(30);
    let op_long = accepted(
        d,
        person_intent("apply-long-lease", "placement.apply.v1", long_lease),
    )
    .await;
    assert_eq!(
        settled(d, op_long).await.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
            "SW_PLACEMENT_ALLOWANCE"
        )))
    );

    // 2. Two concurrent applies with DIFFERENT caller-spoofed spend_scope strings AND different
    //    contexts ("personal" vs "acme") STILL serialize on server-derived "spend:person:example@gate"
    //    so only ONE succeeds ($0.10 <= $0.15) and the other is refused ($0.20 > $0.15)!
    let mut spoof_a = plan_a["apply"].clone();
    spoof_a["shards"] = json!(1);
    spoof_a["lease_minutes"] = json!(15);
    spoof_a["spend_scope"] = json!("spoof-bucket-alpha");
    let mut spoof_b = plan_b["apply"].clone();
    spoof_b["shards"] = json!(1);
    spoof_b["lease_minutes"] = json!(15);
    spoof_b["spend_scope"] = json!("spoof-bucket-beta");

    let mut intent_a = person_intent("spoof-a", "placement.apply.v1", spoof_a);
    intent_a.context = "personal".parse::<ContextId>().expect("ctx");
    let mut intent_b = person_intent("spoof-b", "placement.apply.v1", spoof_b);
    intent_b.context = "acme".parse::<ContextId>().expect("ctx");

    let (sub_a, sub_b) = tokio::join!(d.submit(intent_a), d.submit(intent_b));
    let mut winner: Option<(OperationId, String)> = None;
    let mut refused = 0usize;
    for (inst, sub) in [("payg-a", sub_a), ("payg-b", sub_b)] {
        let Submitted::Accepted { operation, .. } = sub.expect("sub") else {
            panic!("expected accepted");
        };
        let op = settled(d, operation).await;
        match op.state {
            OperationState::Settled(Terminal::Succeeded) => {
                let res = op.result.expect("result");
                assert_eq!(
                    res.output["placement"]["spend_scope"], "spend:person:example@gate",
                    "caller spend_scope must be ignored"
                );
                winner = Some((operation, inst.to_owned()));
            }
            OperationState::Settled(Terminal::Failed(ref r))
                if r.as_str() == "SW_PLACEMENT_ALLOWANCE" =>
            {
                refused += 1;
            }
            other => panic!("unexpected state for {inst}: {other:?}"),
        }
    }
    let (winner_op, winner_inst) = winner.expect("one winner");
    assert_eq!(refused, 1, "spoofed spend_scope must not bypass person cap");

    // 3. Releasing the winner does NOT refund the UTC-day spend bucket ($0.10 already spent today):
    //    a sequential run in ANOTHER context ("acme") costing $0.10 ($0.10 + $0.10 = $0.20 > $0.18)
    //    MUST be refused!
    let rel = accepted(
        d,
        person_intent(
            "rel-daily-1",
            "placement.release.v1",
            json!({"instance": winner_inst, "placement": winner_op.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(d, rel).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    let plan_seq = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-a"], "allow_payg": true}))
        .await
        .expect("plan seq");
    let mut apply_seq = plan_seq["apply"].clone();
    apply_seq["shards"] = json!(1);
    apply_seq["lease_minutes"] = json!(15);
    let mut seq_intent = person_intent("seq-same-day", "placement.apply.v1", apply_seq);
    seq_intent.context = "acme".parse::<ContextId>().expect("ctx");
    let op_seq = accepted(d, seq_intent).await;
    assert_eq!(
        settled(d, op_seq).await.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
            "SW_PLACEMENT_ALLOWANCE"
        ))),
        "sequential run after clean release must still honor UTC-day max_usd_per_day across contexts"
    );

    // 4. Advancing clock to the next UTC day resets daily spend so a new apply succeeds!
    rig.clock.advance(SignedDuration::from_hours(24));
    let plan_next = d
        .plan_placement(json!({"memory_mib": 4096, "providers": ["payg-a"], "allow_payg": true}))
        .await
        .expect("plan next day");
    let mut apply_next = plan_next["apply"].clone();
    apply_next["shards"] = json!(1);
    apply_next["lease_minutes"] = json!(15);
    let op_next = accepted(
        d,
        person_intent("seq-next-day", "placement.apply.v1", apply_next),
    )
    .await;
    assert_eq!(
        settled(d, op_next).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    // 5. Non-finite (NaN) and negative hourly rates fail closed!
    for bad in ["payg-nan", "payg-neg"] {
        let plan_bad = d
            .plan_placement(json!({"memory_mib": 4096, "providers": [bad], "allow_payg": true}))
            .await
            .expect("plan bad");
        if plan_bad["apply"].is_object() {
            let mut apply_bad = plan_bad["apply"].clone();
            apply_bad["shards"] = json!(1);
            apply_bad["lease_minutes"] = json!(15);
            let op_bad = accepted(
                d,
                person_intent(&format!("apply-{bad}"), "placement.apply.v1", apply_bad),
            )
            .await;
            assert_eq!(
                settled(d, op_bad).await.state,
                OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
                    "SW_PLACEMENT_ALLOWANCE"
                ))),
                "{bad} must fail closed"
            );
        } else {
            assert!(
                plan_bad["selected"].is_null(),
                "{bad} must not be selected when apply is absent: {plan_bad}"
            );
        }
    }

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[derive(Debug)]
struct GatedMachineOp {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    fail: bool,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Execute for GatedMachineOp {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let started = self.started.clone();
        let release = self.release.clone();
        let fail = self.fail;
        let seen = self.seen.clone();
        Box::pin(async move {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(machine.clone());
            started.notify_waiters();
            release.notified().await;
            if fail {
                return Err(EffectError::new(
                    sw_kernel::Code::Failed,
                    sw_kernel::reason::SW_EFFECT_FAILED,
                    format!("simulated failure for {machine}"),
                ));
            }
            let mut output = Map::new();
            output.insert("machine".into(), json!(machine));
            Ok(Receipt {
                provider: "machines".into(),
                native: json!({"ok": true}),
                output,
                summary: format!("gated machine op {machine}"),
                resource_generation: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_cancel_drains_live_create_failed_delete_fails_closed_and_cleanup_is_child_only() {
    // Part 1: Direct root invocation of `offload.cleanup.v1` is refused fail-closed at Admit!
    {
        let rig = open_rig(vec![included_pool_instance("exe-eu")], "exe-eu", None);
        let err = rig
            .daemon
            .submit(person_intent(
                "direct-cleanup-root",
                sw_family_compute::OFFLOAD_CLEANUP,
                json!({
                    "instance": "exe-eu",
                    "placement": "op_01M6X65KM0E1M3GKF9ERYNRNT9",
                    "machines": ["exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9"]
                }),
            ))
            .await
            .expect_err("direct root offload.cleanup.v1 must be refused at admission");
        let sw_core::CoreError::Refused(refusal) = err else {
            panic!("expected CoreError::Refused, got {err:?}");
        };
        assert_eq!(refusal.reason.as_str(), "SW_REQUEST_PLACEMENT");
        assert!(
            refusal.message.contains("only be dispatched as a child of"),
            "well-formed arguments at the root are refused for the missing parent: {}",
            refusal.message
        );
        rig.daemon.stop();
        let _ = rig.thread.join();
    }

    // Part 2: Cancel `offload.run.v1` WHILE `machine.create.v1` is still in flight (non-interruptible).
    // Prove `offload.run.v1` drains `create-0` before dispatching `offload.cleanup.v1`, then deletes
    // the created sandbox and releases the placement (0 sandboxes, 0 active placements).
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let create_started = Arc::new(tokio::sync::Notify::new());
        let create_release = Arc::new(tokio::sync::Notify::new());
        let created_machines = Arc::new(Mutex::new(Vec::new()));
        let deleted_machines = Arc::new(Mutex::new(Vec::new()));

        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);

        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(StubExec {
                status: 0,
                started: None,
                gate: None,
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(GatedMachineOp {
                started: create_started.clone(),
                release: create_release.clone(),
                fail: false,
                seen: created_machines.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: deleted_machines.clone(),
            })),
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
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("drain.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(202)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        let op = accepted(
            &daemon,
            person_intent(
                "offload-cancel-during-create",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "rust-check",
                    "command": ["cargo", "test"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;

        until(&daemon, "machine.create.v1 started", || async {
            !created_machines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        })
        .await;

        // Deliver Cancel while `create-0` is STILL blocked in flight.
        daemon
            .deliver(
                op,
                OperationIntent::Cancel {
                    key: IntentKey::new("cancel-live-create").expect("key"),
                },
                "example@gate".parse().expect("principal"),
            )
            .await
            .expect("deliver cancel");

        // Yield several cycles: while `create-0` is live, placement must STILL be held (draining)
        // and delete must NOT have missed the machine.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(
            !daemon
                .operation(op)
                .await
                .expect("read")
                .expect("present")
                .record
                .settled(),
            "offload.run.v1 must wait for live create-0 to drain before settling"
        );
        assert!(
            deleted_machines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "cleanup must not dispatch before create-0 settles"
        );

        // Now release `create-0` to finish succeeding -> `offload.cleanup.v1` deletes it + releases placement!
        create_release.notify_waiters();
        let done = settled(&daemon, op).await;
        assert_eq!(done.state, OperationState::Settled(Terminal::Cancelled));
        assert_eq!(
            deleted_machines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1,
            "drained create-0 sandbox must be deleted by offload.cleanup.v1"
        );
        let ledgers = rows(&daemon, "placements").await;
        assert_eq!(
            ledgers
                .iter()
                .find(|r| r["instance"] == "exe-eu")
                .expect("ledger")["reserved_mib"],
            0,
            "placement must be released after draining create-0"
        );

        daemon.stop();
        let _ = thread.join();
    }

    // Part 3: Failed `machine.delete.v1` during `offload.run.v1` teardown MUST still release
    // the placement AND settle `offload.run.v1` as `Failed` (NOT `Succeeded`)!
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let created_machines = Arc::new(Mutex::new(Vec::new()));
        let deleted_attempts = Arc::new(Mutex::new(Vec::new()));
        let instant_release = Arc::new(tokio::sync::Notify::new());
        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);

        #[derive(Debug)]
        struct FailingDelete(Arc<Mutex<Vec<String>>>);
        impl Execute for FailingDelete {
            fn execute<'a>(
                &'a self,
                call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                let machine = call.arguments["machine"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned();
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(machine.clone());
                Box::pin(async move {
                    Err(EffectError::new(
                        sw_kernel::Code::Failed,
                        sw_kernel::reason::SW_EFFECT_FAILED,
                        format!("provider refused delete of {machine}"),
                    ))
                })
            }
        }

        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(StubExec {
                status: 0,
                started: None,
                gate: None,
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: created_machines.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(FailingDelete(deleted_attempts.clone()))),
            "machines",
        ));
        let _ = instant_release;
        register_with_tracker(
            &mut composer,
            Settings {
                primary: Some(InstanceId::new("local").expect("id")),
                contract_version: 8,
                follow: false,
            },
            Arc::new(ProviderFreshnessTracker::new()),
        )
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("fail-del.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(203)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        let op = accepted(
            &daemon,
            person_intent(
                "offload-delete-fails",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "rust-check",
                    "command": ["cargo", "test"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done = settled(&daemon, op).await;
        assert!(
            matches!(done.state, OperationState::Settled(Terminal::Failed(_))),
            "failed machine.delete.v1 must fail offload.run.v1 closed, got {:?}",
            done.state
        );
        assert_eq!(
            deleted_attempts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
        let ledgers = rows(&daemon, "placements").await;
        assert_eq!(
            ledgers
                .iter()
                .find(|r| r["instance"] == "exe-eu")
                .expect("ledger")["reserved_mib"],
            0,
            "placement.release.v1 must still execute even when machine.delete.v1 fails"
        );

        daemon.stop();
        let _ = thread.join();
    }

    // -------------------------------------------------------------------------
    // Part F: offload.run.v1 accepts optional cwd, env, and timeout_seconds,
    // forwards them to machine.exec.v1, and includes exact exit status on failure.
    // -------------------------------------------------------------------------
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let exec_seen = Arc::new(Mutex::new(Vec::<Value>::new()));
        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);
        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(StubExec {
                status: 42,
                started: None,
                gate: None,
                seen: exec_seen.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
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
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("offload-cwd-env-timeout.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(204)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        let op = accepted(
            &daemon,
            person_intent(
                "offload-cwd-env-42",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "cwd": "/workspace/app",
                    "env": { "CI": "true", "NODE_ENV": "test" },
                    "timeout_seconds": 120,
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done = settled(&daemon, op).await;
        assert!(
            matches!(done.state, OperationState::Settled(Terminal::Failed(_))),
            "expected Failed on exit_status 42, got {:?}",
            done.state
        );
        let err_msg = done
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.message.as_str())
            .unwrap_or_default();
        assert!(
            err_msg.contains("offload command exited with status 42"),
            "expected deterministic exit status 42 in failure message, got {err_msg:?}"
        );
        let seen = exec_seen.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["timeout_seconds"], json!(120));
        assert_eq!(
            seen[0]["argv"],
            json!([
                "env",
                "CI=true",
                "NODE_ENV=test",
                "sh",
                "-c",
                "cd \"$1\" && shift && exec \"$@\"",
                "sw-offload",
                "/workspace/app",
                "pnpm",
                "test"
            ])
        );

        daemon.stop();
        let _ = thread.join();
    }

    // -------------------------------------------------------------------------
    // Part G: offload.run.v1 validates declared `artifacts` at admission, hashes
    // remote artifacts before teardown into non-reserved `output_artifacts`, and
    // fails closed (with guaranteed teardown) when a declared artifact is missing.
    // -------------------------------------------------------------------------
    {
        #[derive(Debug)]
        struct ArtifactExec {
            missing_artifact: Arc<std::sync::atomic::AtomicBool>,
            events: Arc<Mutex<Vec<String>>>,
        }
        impl Execute for ArtifactExec {
            fn execute<'a>(
                &'a self,
                call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                let argv: Vec<String> = call.arguments["argv"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                let is_hash = argv.iter().any(|a| a == "sw-offload-hash");
                let fail_missing = self
                    .missing_artifact
                    .load(std::sync::atomic::Ordering::SeqCst);
                self.events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(if is_hash { "hash" } else { "exec" }.into());
                Box::pin(async move {
                    let mut output = Map::new();
                    if is_hash {
                        if fail_missing {
                            output.insert("status".into(), json!(1));
                            output.insert(
                                "stderr".into(),
                                json!("missing or non-regular artifact: dist/out.txt\n"),
                            );
                        } else {
                            let h1 = "a".repeat(64);
                            let h2 = "b".repeat(64);
                            output.insert("status".into(), json!(0));
                            output.insert(
                                "stdout".into(),
                                json!(format!(
                                    "sha256:{h1}\tdist/out.txt\nsha256:{h2}\tdist/report.xml\n"
                                )),
                            );
                        }
                    } else {
                        output.insert("status".into(), json!(0));
                    }
                    Ok(Receipt {
                        provider: "exe-eu".into(),
                        native: json!({}),
                        output,
                        summary: "artifact exec".into(),
                        resource_generation: None,
                    })
                })
            }
        }
        #[derive(Debug)]
        struct RecordingDelete(Arc<Mutex<Vec<String>>>);
        impl Execute for RecordingDelete {
            fn execute<'a>(
                &'a self,
                _call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push("delete".into());
                Box::pin(async move {
                    Ok(Receipt {
                        provider: "exe-eu".into(),
                        native: json!({}),
                        output: Map::new(),
                        summary: "deleted".into(),
                        resource_generation: None,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let missing_artifact = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);
        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(ArtifactExec {
                missing_artifact: missing_artifact.clone(),
                events: events.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(RecordingDelete(events.clone()))),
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
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("offload-artifacts.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(205)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        // 1. Unsafe traversal / absolute artifact paths are rejected at admission.
        for bad in ["../escape.txt", "/etc/passwd"] {
            let err = daemon
                .submit(person_intent(
                    &format!("bad-art-{bad}"),
                    sw_family_compute::OFFLOAD_RUN,
                    json!({
                        "workload": "test",
                        "command": ["pnpm", "test"],
                        "artifacts": [bad],
                        "mode": "remote",
                        "memory_mib": 4096,
                    }),
                ))
                .await
                .expect_err("unsafe artifact path must be refused at admission");
            assert!(
                err.to_string().contains("artifact") || err.to_string().contains(".."),
                "unexpected admission error for {bad:?}: {err}"
            );
        }

        // 2. Valid declared artifacts are hashed BEFORE delete and returned at top-level
        //    non-reserved `output_artifacts` on the real kernel result wire.
        let op_ok = accepted(
            &daemon,
            person_intent(
                "offload-artifacts-ok",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "artifacts": ["dist/out.txt", "dist/report.xml"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_ok = settled(&daemon, op_ok).await;
        assert_eq!(done_ok.state, OperationState::Settled(Terminal::Succeeded));
        let res_rec = done_ok.result.as_ref().expect("settled result");
        let wire_json = serde_json::to_value(res_rec).expect("serialize ResultRecorded");
        let expected_artifacts = json!([
            { "path": "dist/out.txt", "sha256": format!("sha256:{}", "a".repeat(64)) },
            { "path": "dist/report.xml", "sha256": format!("sha256:{}", "b".repeat(64)) },
        ]);
        assert_eq!(
            res_rec.output["output_artifacts"], expected_artifacts,
            "output_artifacts must be recorded on ResultRecorded.output"
        );
        assert_eq!(
            wire_json["output_artifacts"], expected_artifacts,
            "output_artifacts must serialize directly at top-level result.output_artifacts without kernel relocation"
        );
        assert_eq!(
            *events.lock().unwrap_or_else(PoisonError::into_inner),
            vec!["exec", "hash", "delete"],
            "hash-artifacts must run strictly between exec and sandbox deletion"
        );

        // 3. Missing declared remote artifact fails closed AND still deletes sandbox + releases placement.
        events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        missing_artifact.store(true, std::sync::atomic::Ordering::SeqCst);
        let op_miss = accepted(
            &daemon,
            person_intent(
                "offload-artifacts-missing",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "artifacts": ["dist/out.txt"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_miss = settled(&daemon, op_miss).await;
        assert!(
            matches!(
                done_miss.state,
                OperationState::Settled(Terminal::Failed(_))
            ),
            "missing remote artifact must fail closed, got {:?}",
            done_miss.state
        );
        assert_eq!(
            *events.lock().unwrap_or_else(PoisonError::into_inner),
            vec!["exec", "hash", "delete"],
            "sandbox must still be deleted when artifact hashing fails"
        );
        let ledgers = rows(&daemon, "placements").await;
        assert_eq!(
            ledgers
                .iter()
                .find(|r| r["instance"] == "exe-eu")
                .expect("ledger")["reserved_mib"],
            0,
            "placement reservation must be released even when artifact hashing fails"
        );

        daemon.stop();
        let _ = thread.join();
    }

    // -------------------------------------------------------------------------
    // Part H: Multi-shard reuse_bound targets the bound machine verbatim across
    // all shards, hashes declared artifacts relative to the `/workspace/<slug>`
    // checkout root (not `cwd`), aggregates artifacts & `content_base64` across
    // multi-shard ephemeral sandboxes, and fails closed on missing/conflicting digests.
    // -------------------------------------------------------------------------
    {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum MultiMode {
            Normal,
            Conflict,
            MissingShard1,
        }
        #[derive(Debug)]
        struct MultiShardExec {
            mode: Arc<Mutex<MultiMode>>,
            seen: Arc<Mutex<Vec<(String, Value)>>>,
        }
        impl Execute for MultiShardExec {
            fn execute<'a>(
                &'a self,
                call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                let key = call.key.to_string();
                let args = call.arguments.clone();
                let machine = args["machine"].as_str().unwrap_or_default().to_owned();
                let mode = *self.mode.lock().unwrap_or_else(PoisonError::into_inner);
                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((key.clone(), args));
                Box::pin(async move {
                    let mut output = Map::new();
                    output.insert("status".into(), json!(0));
                    if key == "hash-artifacts" {
                        let h = "c".repeat(64);
                        output.insert(
                            "stdout".into(),
                            json!(format!("sha256:{h}\tpackages/api/report.json\tcmVwb3J0\n")),
                        );
                    } else if key == "hash-artifacts-0" {
                        let h0 = "1".repeat(64);
                        output.insert(
                            "stdout".into(),
                            json!(format!("sha256:{h0}\tout/shard-0.xml\tc2hhcmQw\n")),
                        );
                    } else if key == "hash-artifacts-1" {
                        let h1 = "2".repeat(64);
                        match mode {
                            MultiMode::Normal => {
                                output.insert(
                                    "stdout".into(),
                                    json!(format!("sha256:{h1}\tout/shard-1.xml\tc2hhcmQx\n")),
                                );
                            }
                            MultiMode::Conflict => {
                                let conflict = "9".repeat(64);
                                output.insert(
                                    "stdout".into(),
                                    json!(format!(
                                        "sha256:{conflict}\tout/shard-0.xml\nsha256:{h1}\tout/shard-1.xml\n"
                                    )),
                                );
                            }
                            MultiMode::MissingShard1 => {
                                output.insert("stdout".into(), json!(""));
                            }
                        }
                    }
                    Ok(Receipt {
                        provider: if machine.starts_with("docker/") {
                            "docker".into()
                        } else {
                            "exe-eu".into()
                        },
                        native: json!({}),
                        output,
                        summary: "multi-shard exec".into(),
                        resource_generation: None,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let mode = Arc::new(Mutex::new(MultiMode::Normal));
        let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);
        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(MultiShardExec {
                mode: mode.clone(),
                seen: seen.clone(),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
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
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("offload-multishard.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(206)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        // 1. reuse_bound with machine="docker/app-12345678", shards=4, cwd="/workspace/demo/packages/api":
        //    all 4 execute-0..3 target "docker/app-12345678" verbatim, and hash-artifacts cds into "/workspace/demo".
        let op_bound = accepted(
            &daemon,
            person_intent(
                "offload-bound-4shards",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "machine": "docker/app-12345678",
                    "shards": 4,
                    "cwd": "/workspace/demo/packages/api",
                    "artifacts": ["packages/api/report.json"],
                    "mode": "auto",
                }),
            ),
        )
        .await;
        let done_bound = settled(&daemon, op_bound).await;
        assert_eq!(
            done_bound.state,
            OperationState::Settled(Terminal::Succeeded)
        );
        {
            let calls = seen.lock().unwrap_or_else(PoisonError::into_inner);
            let exec_calls: Vec<&(String, Value)> = calls
                .iter()
                .filter(|(k, _)| k.starts_with("execute-"))
                .collect();
            assert_eq!(exec_calls.len(), 4, "expected 4 shard executions");
            for (k, v) in &exec_calls {
                assert_eq!(
                    v["machine"],
                    json!("docker/app-12345678"),
                    "{k} must target bound machine verbatim, never synthesize -shard-N"
                );
            }
            let hash_call = calls
                .iter()
                .find(|(k, _)| k == "hash-artifacts")
                .expect("single hash-artifacts call on bound machine");
            assert_eq!(hash_call.1["machine"], json!("docker/app-12345678"));
            let hash_argv: Vec<&str> = hash_call.1["argv"]
                .as_array()
                .expect("argv")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(
                hash_argv[4], "/workspace/demo",
                "hash base dir must be canonical /workspace/<slug> root, not cwd subdir: {hash_argv:?}"
            );
            assert_eq!(hash_argv[5], "packages/api/report.json");
        }
        let bound_res =
            serde_json::to_value(done_bound.result.as_ref().expect("res")).expect("json");
        assert_eq!(
            bound_res["output_artifacts"],
            json!([{
                "path": "packages/api/report.json",
                "sha256": format!("sha256:{}", "c".repeat(64)),
                "content_base64": "cmVwb3J0",
            }])
        );

        // 2. 2-shard ephemeral remote offload aggregates artifacts across shard 0 and shard 1.
        seen.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let op_2s = accepted(
            &daemon,
            person_intent(
                "offload-remote-2shards-ok",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "shards": 2,
                    "artifacts": ["out/shard-0.xml", "out/shard-1.xml"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_2s = settled(&daemon, op_2s).await;
        assert_eq!(done_2s.state, OperationState::Settled(Terminal::Succeeded));
        let rec_2s = done_2s.result.as_ref().expect("res");
        let res_2s = serde_json::to_value(rec_2s).expect("json");
        let actual_2s_artifacts =
            if let Some(arr) = res_2s.get("output_artifacts").filter(|v| !v.is_null()) {
                arr.clone()
            } else {
                let art_ref = rec_2s
                    .artifacts
                    .last()
                    .expect("spilled multi-shard offload output artifact")
                    .reference
                    .to_string();
                let page = daemon
                    .view(sw_kernel::ViewRequest {
                        view: "evidence".into(),
                        operation: None,
                        budget: sw_kernel::Budget {
                            rows: None,
                            bytes: Some(64 * 1024),
                        },
                        offset: 0,
                        principal: Some("alice@laptop".parse().expect("principal")),
                        delegation: None,
                        arguments: BTreeMap::from([
                            ("ref".into(), art_ref),
                            ("selector".into(), "/output_artifacts".into()),
                        ]),
                        context: ContextId::default(),
                    })
                    .await
                    .expect("read spilled output_artifacts");
                Value::Array(
                    page.rows
                        .into_iter()
                        .map(|row| row.get("value").cloned().unwrap_or(row))
                        .collect(),
                )
            };
        assert_eq!(
            actual_2s_artifacts,
            json!([
                {
                    "path": "out/shard-0.xml",
                    "sha256": format!("sha256:{}", "1".repeat(64)),
                    "content_base64": "c2hhcmQw",
                },
                {
                    "path": "out/shard-1.xml",
                    "sha256": format!("sha256:{}", "2".repeat(64)),
                    "content_base64": "c2hhcmQx",
                },
            ])
        );

        // 3. Conflicting digests across shards fail closed after teardown.
        *mode.lock().unwrap_or_else(PoisonError::into_inner) = MultiMode::Conflict;
        let op_conflict = accepted(
            &daemon,
            person_intent(
                "offload-remote-2shards-conflict",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "shards": 2,
                    "artifacts": ["out/shard-0.xml", "out/shard-1.xml"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_conflict = settled(&daemon, op_conflict).await;
        assert!(matches!(
            done_conflict.state,
            OperationState::Settled(Terminal::Failed(_))
        ));
        let conflict_msg = done_conflict
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.message.as_str())
            .unwrap_or_default();
        assert!(
            conflict_msg.contains("conflicting SHA-256"),
            "expected conflicting digest error, got {conflict_msg:?}"
        );

        // 4. Artifact missing across ALL shards fails closed after teardown.
        *mode.lock().unwrap_or_else(PoisonError::into_inner) = MultiMode::MissingShard1;
        let op_miss_all = accepted(
            &daemon,
            person_intent(
                "offload-remote-2shards-missing",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "shards": 2,
                    "artifacts": ["out/shard-0.xml", "out/shard-1.xml"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_miss_all = settled(&daemon, op_miss_all).await;
        assert!(matches!(
            done_miss_all.state,
            OperationState::Settled(Terminal::Failed(_))
        ));
        let miss_msg = done_miss_all
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| e.message.as_str())
            .unwrap_or_default();
        assert!(
            miss_msg.contains("out/shard-1.xml") && miss_msg.contains("missing"),
            "expected missing artifact error naming out/shard-1.xml, got {miss_msg:?}"
        );

        daemon.stop();
        let _ = thread.join();
    }

    // -------------------------------------------------------------------------
    // Part I: Kernel Composite bulk-member rehydration for `hash-artifacts`
    // (`> BULK_INLINE` stdout), 0-byte inline artifact (`content_base64: ""`),
    // `checkout_dir` validation/forwarding, and relative-cwd git toplevel hashing.
    // -------------------------------------------------------------------------
    {
        #[derive(Debug)]
        struct BulkArtifactExec {
            seen: Arc<Mutex<Vec<(String, Value)>>>,
            large_b64: String,
            large_sha: String,
        }
        impl Execute for BulkArtifactExec {
            fn execute<'a>(
                &'a self,
                call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
                let key = call.key.to_string();
                let args = call.arguments.clone();
                let large_b64 = self.large_b64.clone();
                let large_sha = self.large_sha.clone();
                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((key.clone(), args.clone()));
                Box::pin(async move {
                    let mut output = Map::new();
                    output.insert("machine".into(), json!("exe-eu/m1"));
                    output.insert("status".into(), json!(0));
                    if key == "hash-artifacts" {
                        let empty_sha =
                            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
                        let is_double_spill = args["argv"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "dist/double-spill.bin"));
                        let large_path = if is_double_spill {
                            "dist/double-spill.bin"
                        } else {
                            "dist/large.bin"
                        };
                        output.insert(
                            "stdout".into(),
                            json!(format!(
                                "sha256:{large_sha}\t{large_path}\t{large_b64}\nsha256:{empty_sha}\tdist/empty.txt\t\n"
                            )),
                        );
                        if is_double_spill {
                            // 3,500 B stderr (> BULK_INLINE) forces BOTH stdout and stderr to
                            // spill AND pushes the post-spill output past MAX_PAYLOAD * 3/4
                            // (3,072 B), emptying result.output into whole-document retention.
                            output.insert("stderr".into(), json!("E".repeat(3_500)));
                        }
                    }
                    Ok(Receipt {
                        provider: "exe-eu".into(),
                        native: json!({}),
                        output,
                        summary: "bulk artifact exec".into(),
                        resource_generation: None,
                    })
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        // 3,000 zero bytes -> 4,000 'A' base64 chars (> 2,048 byte BULK_INLINE threshold).
        let large_b64 = "A".repeat(4_000);
        let large_sha = "d".repeat(64);
        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        let mut composer = Composer::new();
        composer.instance(local_instance(PressureBand::Saturated));
        composer.instance(included_pool_instance("exe-eu"));
        let mut inv = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(SimpleInventory)),
            "local",
        );
        inv.instance = Some("/instance".into());
        inv.publishes = vec!["machines".into(), "operation".into()];
        composer.capability(inv);
        let mut machines_view = ViewDecl::new(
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
        machines_view.source = Some("/instance".into());
        composer.fold(machines_view);
        composer.adapter("machines");
        let mut exec_decl = CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::NonReplayable(Arc::new(BulkArtifactExec {
                seen: seen.clone(),
                large_b64: large_b64.clone(),
                large_sha: large_sha.clone(),
            })),
            "machines",
        );
        exec_decl.bulk = vec!["stdout".into(), "stderr".into()];
        composer.capability(exec_decl);
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::IdempotentWrite(Arc::new(StubMachineOp {
                seen: Arc::new(Mutex::new(Vec::new())),
            })),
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
        .expect("register compute");
        let comp = composer.compose(1).expect("compose");
        let Started { daemon, thread, .. } = driver::open(
            &comp,
            Open {
                path: &dir.path().join("offload-bulk-rehydrate.db"),
                policy: permissive_policy(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(207)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        observe_providers(&daemon, &["local", "exe-eu"]).await;

        // 1. Invalid `checkout_dir` is rejected at admission.
        for bad_checkout in ["", "   ", "../escape", "/workspace/../etc"] {
            daemon
                .submit(person_intent(
                    &format!("bad-checkout-{bad_checkout}"),
                    sw_family_compute::OFFLOAD_RUN,
                    json!({
                        "workload": "test",
                        "command": ["pnpm", "test"],
                        "checkout_dir": bad_checkout,
                        "mode": "remote",
                        "memory_mib": 4096,
                    }),
                ))
                .await
                .expect_err("invalid checkout_dir must be refused at admission");
        }

        // 2. Bulk-spilled (> 2048 B) stdout + 0-byte artifact + explicit `checkout_dir`.
        let op_bulk = accepted(
            &daemon,
            person_intent(
                "offload-bulk-rehydrate",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "checkout_dir": "workspace/app",
                    "cwd": "packages/api",
                    "artifacts": ["dist/large.bin", "dist/empty.txt"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_bulk = settled(&daemon, op_bulk).await;
        assert_eq!(
            done_bulk.state,
            OperationState::Settled(Terminal::Succeeded),
            "offload.run.v1 must rehydrate bulk-spilled stdout and accept 0-byte artifact: {:?}",
            done_bulk.result
        );

        // Verify the child `hash-artifacts` Operation ACTUALLY spilled its `stdout` member!
        let rec_bulk = done_bulk.result.as_ref().expect("bulk result");
        let art_ref = rec_bulk
            .artifacts
            .last()
            .expect("spilled offload result")
            .reference
            .to_string();
        let steps_page = daemon
            .view(sw_kernel::ViewRequest {
                view: "evidence".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: Some(64 * 1024),
                },
                offset: 0,
                principal: Some("alice@laptop".parse().expect("principal")),
                delegation: None,
                arguments: BTreeMap::from([
                    ("ref".into(), art_ref.clone()),
                    ("selector".into(), "/steps".into()),
                ]),
                context: ContextId::default(),
            })
            .await
            .expect("read steps");
        let hash_op_id: OperationId = steps_page
            .rows
            .iter()
            .filter_map(|r| r.get("value").or(Some(r)))
            .find(|s| s["key"] == "hash-artifacts")
            .expect("hash-artifacts step")["operation"]
            .as_str()
            .expect("op id")
            .parse()
            .expect("parse op id");
        let hash_child_rec = daemon
            .operation(hash_op_id)
            .await
            .expect("read child")
            .expect("child exists")
            .record;
        let hash_child_stdout =
            &hash_child_rec.result.as_ref().expect("child result").output["stdout"];
        assert!(
            hash_child_stdout.is_object() && hash_child_stdout.get("omitted_bytes").is_some(),
            "hash-artifacts persisted stdout must be bulk-spilled object, got {hash_child_stdout:?}"
        );

        // Verify both the 4,000-char base64 artifact and the 0-byte artifact survived rehydration!
        let arts_page = daemon
            .view(sw_kernel::ViewRequest {
                view: "evidence".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: Some(64 * 1024),
                },
                offset: 0,
                principal: Some("alice@laptop".parse().expect("principal")),
                delegation: None,
                arguments: BTreeMap::from([
                    ("ref".into(), art_ref),
                    ("selector".into(), "/output_artifacts".into()),
                ]),
                context: ContextId::default(),
            })
            .await
            .expect("read output_artifacts");
        let arts: Vec<Value> = arts_page
            .rows
            .into_iter()
            .map(|r| r.get("value").cloned().unwrap_or(r))
            .collect();
        assert_eq!(
            arts,
            vec![
                json!({
                    "path": "dist/large.bin",
                    "sha256": format!("sha256:{large_sha}"),
                    "content_base64": large_b64,
                }),
                json!({
                    "path": "dist/empty.txt",
                    "sha256": format!("sha256:{empty_sha}"),
                    "content_base64": "",
                }),
            ]
        );

        // Verify relative `checkout_dir = "workspace/app"` + `cwd = "packages/api"` resolution.
        {
            let calls = seen.lock().unwrap_or_else(PoisonError::into_inner);
            let exec_call = calls.iter().find(|(k, _)| k == "execute").expect("execute");
            assert_eq!(exec_call.1["dir"], json!("workspace/app/packages/api"));
            let hash_call = calls
                .iter()
                .find(|(k, _)| k == "hash-artifacts")
                .expect("hash-artifacts");
            assert_eq!(hash_call.1["dir"], json!("workspace/app"));
        }

        // 3. Relative `cwd` WITHOUT `checkout_dir` uses `git -C "$1" rev-parse --show-toplevel`!
        seen.lock().unwrap_or_else(PoisonError::into_inner).clear();
        let op_rel = accepted(
            &daemon,
            person_intent(
                "offload-rel-cwd-git-toplevel",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "cwd": "workspace/app/packages/api",
                    "artifacts": ["dist/large.bin", "dist/empty.txt"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_rel = settled(&daemon, op_rel).await;
        assert_eq!(done_rel.state, OperationState::Settled(Terminal::Succeeded));
        {
            let calls = seen.lock().unwrap_or_else(PoisonError::into_inner);
            let hash_call = calls
                .iter()
                .find(|(k, _)| k == "hash-artifacts")
                .expect("hash-artifacts");
            let hash_argv: Vec<&str> = hash_call.1["argv"]
                .as_array()
                .expect("argv")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert!(
                hash_argv[2].contains("git -C \"$1\" rev-parse --show-toplevel"),
                "relative cwd without checkout_dir must resolve git toplevel: {hash_argv:?}"
            );
            assert_eq!(hash_argv[4], "workspace/app/packages/api");
        }

        // 4. Double-spill: BOTH stdout (> 2,048 B) AND stderr (3,500 B > 2,048 B) spill into
        //    bulk artifacts AND their combined post-spill document exceeds MAX_PAYLOAD * 3/4
        //    (3,072 B), emptying `hash-artifacts` `result.output` into whole-document retention.
        //    `offload.run.v1` must rehydrate BOTH the whole-retained document AND the spilled
        //    `stdout` bulk artifact cleanly!
        let op_double = accepted(
            &daemon,
            person_intent(
                "offload-double-spill",
                sw_family_compute::OFFLOAD_RUN,
                json!({
                    "workload": "test",
                    "command": ["pnpm", "test"],
                    "checkout_dir": "workspace/app",
                    "artifacts": ["dist/double-spill.bin", "dist/empty.txt"],
                    "mode": "remote",
                    "memory_mib": 4096,
                }),
            ),
        )
        .await;
        let done_double = settled(&daemon, op_double).await;
        assert_eq!(
            done_double.state,
            OperationState::Settled(Terminal::Succeeded),
            "offload.run.v1 must rehydrate whole-retained document + bulk-spilled stdout/stderr: {:?}",
            done_double.result
        );
        let rec_double = done_double.result.as_ref().expect("double result");
        let double_art_ref = rec_double
            .artifacts
            .last()
            .expect("spilled double offload result")
            .reference
            .to_string();
        let double_steps_page = daemon
            .view(sw_kernel::ViewRequest {
                view: "evidence".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: Some(64 * 1024),
                },
                offset: 0,
                principal: Some("alice@laptop".parse().expect("principal")),
                delegation: None,
                arguments: BTreeMap::from([
                    ("ref".into(), double_art_ref.clone()),
                    ("selector".into(), "/steps".into()),
                ]),
                context: ContextId::default(),
            })
            .await
            .expect("read double steps");
        let double_hash_op_id: OperationId = double_steps_page
            .rows
            .iter()
            .filter_map(|r| r.get("value").or(Some(r)))
            .find(|s| s["key"] == "hash-artifacts")
            .expect("hash-artifacts step")["operation"]
            .as_str()
            .expect("op id")
            .parse()
            .expect("parse op id");
        let double_hash_child = daemon
            .operation(double_hash_op_id)
            .await
            .expect("read double child")
            .expect("double child exists")
            .record;
        let double_hash_res = double_hash_child.result.as_ref().expect("double child res");
        assert!(
            double_hash_res.output.is_empty(),
            "double-spill hash-artifacts child must empty result.output into whole-document retention, got {:?}",
            double_hash_res.output
        );
        let double_arts_page = daemon
            .view(sw_kernel::ViewRequest {
                view: "evidence".into(),
                operation: None,
                budget: sw_kernel::Budget {
                    rows: None,
                    bytes: Some(64 * 1024),
                },
                offset: 0,
                principal: Some("alice@laptop".parse().expect("principal")),
                delegation: None,
                arguments: BTreeMap::from([
                    ("ref".into(), double_art_ref),
                    ("selector".into(), "/output_artifacts".into()),
                ]),
                context: ContextId::default(),
            })
            .await
            .expect("read double output_artifacts");
        let double_arts: Vec<Value> = double_arts_page
            .rows
            .into_iter()
            .map(|r| r.get("value").cloned().unwrap_or(r))
            .collect();
        assert_eq!(
            double_arts,
            vec![
                json!({
                    "path": "dist/double-spill.bin",
                    "sha256": format!("sha256:{large_sha}"),
                    "content_base64": large_b64,
                }),
                json!({
                    "path": "dist/empty.txt",
                    "sha256": format!("sha256:{empty_sha}"),
                    "content_base64": "",
                }),
            ]
        );

        daemon.stop();
        let _ = thread.join();
    }
}

/// `offload.cleanup.v1` sent by hand under a live `offload.run.v1`: `child_of` passes, since
/// the parent is an offload, so the arguments check alone stands between the sender and a
/// machine a person made.
async fn cleanup_under(
    daemon: &Daemon,
    parent: OperationId,
    key: &str,
    arguments: Value,
) -> Result<Submitted, sw_core::CoreError> {
    let mut intent = person_intent(key, sw_family_compute::OFFLOAD_CLEANUP, arguments);
    intent.parent = Some(parent);
    daemon.submit(intent).await
}

/// The ask of an `offload.cleanup.v1` that waits on a person, as the `decisions` View rows it.
async fn cleanup_ask(daemon: &Daemon) -> Option<Value> {
    daemon
        .view(crate::world::whole("decisions"))
        .await
        .expect("the decisions View")
        .rows
        .into_iter()
        .find(|r| r["action"] == sw_family_compute::OFFLOAD_CLEANUP)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_cleanup_admits_only_the_placements_sandboxes_and_its_ask_names_them() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let gate = Arc::new(tokio::sync::Notify::new());
    // The saved approval covers the run alone: the shipped default layer asks a person for
    // the cleanup of a cancelled one, as it does on a person's own daemon.
    let rig = open_rig_under(
        vec![
            local_instance(PressureBand::Saturated),
            included_pool_instance("exe-eu"),
        ],
        "local",
        Some(Arc::new(StubExec {
            status: 0,
            started: None,
            gate: Some(gate.clone()),
            seen: seen.clone(),
        })),
        None,
        policy_approving_offload(sw_family_compute::OFFLOAD_RUN),
    );
    let daemon = &rig.daemon;
    observe_providers(daemon, &["local", "exe-eu"]).await;

    let run = accepted(
        daemon,
        person_intent(
            "offload-live",
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
            }),
        ),
    )
    .await;
    until(daemon, "the run's command starts", || async {
        !seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    })
    .await;

    let placement = crate::world::record(daemon, run)
        .await
        .children
        .iter()
        .find(|c| c.key.as_str() == "reserve")
        .and_then(|c| c.id)
        .expect("the run reserved a placement")
        .to_string();
    let sandbox = format!(
        "exe-eu/offload-{}",
        placement.trim_start_matches("op_").to_ascii_lowercase()
    );
    assert_eq!(
        *rig.created_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec![sandbox.clone()],
        "the run names its one sandbox after its placement"
    );

    // (i) A cleanup sent by hand under the live run is refused for any machine that is not
    // the placement's own sandbox, however well formed the rest is.
    let foreign: [(&str, Value, &str); 6] = [
        (
            "firecracker",
            json!(["firecracker/int-1234"]),
            "SW_REQUEST_PLACEMENT",
        ),
        (
            "persistent",
            json!(["boat/ml-lab-base"]),
            "SW_REQUEST_PLACEMENT",
        ),
        (
            "mixed",
            json!([sandbox, "firecracker/int-1234"]),
            "SW_REQUEST_PLACEMENT",
        ),
        (
            "made-up",
            json!(["exe-eu/offload-direct"]),
            "SW_REQUEST_PLACEMENT",
        ),
        (
            "other-placement",
            json!(["exe-eu/offload-01m6x65km0e1m3gkf9erynrnt9"]),
            "SW_REQUEST_PLACEMENT",
        ),
        // No machine at all is not a cleanup: the schema refuses it before the check.
        ("none", json!([]), "SW_ARGUMENTS_INVALID"),
    ];
    for (name, machines, reason) in foreign {
        let refused = cleanup_under(
            daemon,
            run,
            &format!("by-hand-{name}"),
            json!({"instance": "exe-eu", "placement": placement, "machines": machines}),
        )
        .await
        .expect_err("a cleanup of a machine the placement did not make is refused");
        let sw_core::CoreError::Refused(refusal) = refused else {
            panic!("{name}: expected CoreError::Refused, got {refused:?}");
        };
        assert_eq!(refusal.reason.as_str(), reason, "{name}");
        if name == "firecracker" {
            assert!(
                refusal.message.contains("\"firecracker/int-1234\"")
                    && refusal.message.contains(&placement)
                    && refusal.message.contains(&sandbox),
                "the refusal names the machine and what the cleanup may delete: {}",
                refusal.message
            );
        }
    }
    // The sandbox's own name does not carry over to another instance or placement.
    for (name, arguments) in [
        (
            "other-instance",
            json!({"instance": "local", "placement": placement, "machines": [sandbox]}),
        ),
        (
            "placement-not-an-id",
            json!({"instance": "exe-eu", "placement": "run", "machines": ["exe-eu/offload-run"]}),
        ),
    ] {
        let refused = cleanup_under(daemon, run, &format!("by-hand-{name}"), arguments)
            .await
            .expect_err("refused");
        assert!(
            matches!(&refused, sw_core::CoreError::Refused(r) if r.reason.as_str() == "SW_REQUEST_PLACEMENT"),
            "{name}: {refused:?}"
        );
    }
    assert!(
        rig.deleted_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "a refused cleanup deletes nothing"
    );
    assert!(
        !crate::world::record(daemon, run).await.settled(),
        "a refused cleanup leaves the live run alone"
    );

    // (iii) Cancelling the run dispatches its own cleanup, whose ask names the instance, the
    // placement and the machine before anything is deleted.
    daemon
        .deliver(
            run,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-live").expect("key"),
            },
            "example@gate".parse().expect("principal"),
        )
        .await
        .expect("cancel delivered");
    until(daemon, "the cleanup asks a person", || async {
        cleanup_ask(daemon).await.is_some()
    })
    .await;
    let ask = cleanup_ask(daemon).await.expect("the cleanup's ask");
    let target = format!("placement:exe-eu/{placement}(delete={sandbox})");
    assert_eq!(ask["subject"], json!(format!("offload:{target}")));
    assert_eq!(
        ask["save_pattern"],
        json!(format!("offload.cleanup.v1 for example@gate on {target}")),
        "an always reply saves an approval of this placement's cleanup and no other"
    );
    assert_eq!(
        ask["summary"],
        json!(format!("offload.cleanup.v1: {target}.")),
        "the ask names the instance, the placement and the machine to delete"
    );
    assert!(
        rig.deleted_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "nothing is deleted before the person answers"
    );

    // (ii) Approved, the cleanup deletes exactly that sandbox and releases the placement.
    let cleanup: OperationId = ask["operation"]
        .as_str()
        .expect("the ask's Operation")
        .parse()
        .expect("an Operation ID");
    daemon
        .deliver(
            cleanup,
            OperationIntent::Answer {
                key: IntentKey::new(ask["answer_key"].as_str().expect("answer key")).expect("key"),
                reply: Some(sw_kernel::Reply::Once),
                code: None,
            },
            "example@gate".parse().expect("principal"),
        )
        .await
        .expect("answered");
    let done = settled(daemon, run).await;
    assert_eq!(
        done.state,
        OperationState::Settled(Terminal::Cancelled),
        "{:?}",
        done.result
    );
    assert_eq!(
        *rig.deleted_machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec![sandbox.clone()],
        "the cleanup deletes the run's sandbox and nothing else"
    );
    let cleaned = settled(daemon, cleanup).await;
    assert_eq!(cleaned.state, OperationState::Settled(Terminal::Succeeded));
    let result = cleaned.result.as_ref().expect("the cleanup's result");
    assert_eq!(result.output["machines"], json!([sandbox]));
    assert_eq!(result.output["placement"], json!(placement));
    assert_eq!(result.output["released"], json!(true));
    assert_eq!(
        result.summary,
        format!("Offload cleanup on exe-eu: deleted {sandbox}; placement {placement} released.")
    );
    assert_eq!(
        rows(daemon, "placements")
            .await
            .iter()
            .find(|r| r["instance"] == "exe-eu")
            .expect("ledger")["reserved_mib"],
        0,
        "the cleanup releases the placement"
    );

    rig.daemon.stop();
    let _ = rig.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloud_providers_without_explicit_capacity_mib_are_plannable_and_honor_pinned_instance() {
    use sw_compute::{PriceTier, QuotaWindow, Quotas};

    let mut boat = included_pool_instance("boat");
    boat.placement.capacity_mib = None;
    boat.economics = Some(Arc::new(StaticEcon(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::IncludedPool,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-28T00:00:00Z".into()),
        tiers: vec![
            PriceTier {
                size: "default".into(),
                vcpu: 4,
                memory_mib: 8192,
                running_usd_per_hour: 0.036,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "large".into(),
                vcpu: 8,
                memory_mib: 16384,
                running_usd_per_hour: 0.072,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
        ],
        allowance: None,
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 100,
                remaining: Some(100),
                overage_usd_per_unit: None,
            }),
            ..Quotas::default()
        }),
        account_scope: Some("scope-boat".into()),
        server_ttl_exempt: false,
        data_locality: None,
        notes: None,
    })));
    let mut daytona = payg_instance("daytona", 0.067);
    daytona.placement.capacity_mib = None;
    daytona.economics = Some(Arc::new(StaticEcon(ProviderEconomics {
        currency: "USD".into(),
        billing_model: BillingModel::Payg,
        source: EconomicsSource::ProviderDefault,
        as_of: None,
        observed_at: Some("2026-11-28T00:00:00Z".into()),
        tiers: vec![PriceTier {
            size: "large".into(),
            vcpu: 4,
            memory_mib: 8192,
            running_usd_per_hour: 0.067,
            stopped_usd_per_day: Some(0.0),
            available: Some(true),
            unavailable_reason: None,
        }],
        allowance: None,
        quotas: Some(Quotas {
            active_sandboxes: Some(QuotaWindow {
                used: 0,
                limit: 100,
                remaining: Some(100),
                overage_usd_per_unit: None,
            }),
            ..Quotas::default()
        }),
        account_scope: Some("scope-daytona".into()),
        server_ttl_exempt: false,
        data_locality: None,
        notes: None,
    })));
    let local = local_instance(PressureBand::Quiet);

    let rig = open_rig(vec![local, boat, daytona], "local", None);
    let d = &rig.daemon;
    observe_providers(d, &["local", "boat", "daytona"]).await;

    let run_advise = |intent_id: &'static str, args: Value| async move {
        let op = accepted(d, person_intent(intent_id, "compute.advise.v1", args)).await;
        let done = settled(d, op).await;
        assert_eq!(
            done.state,
            sw_kernel::OperationState::Settled(Terminal::Succeeded),
            "{done:?}"
        );
        Value::Object(done.result.expect("result").output)
    };

    // 1. Remote auto-routing selects Boat using derived cloud capacity (not capacity_unknown).
    let remote = run_advise(
        "cloud-cap-remote",
        json!({
            "command": "go test ./...",
            "mode": "remote",
        }),
    )
    .await;
    assert_eq!(remote["decision"], "remote", "{remote}");
    assert_eq!(remote["instance"], "boat", "{remote}");

    // 2. Pinning --instance boat in auto mode (even on a trivial command) routes to boat, not local.
    let pinned_boat = run_advise(
        "cloud-cap-pinned-boat",
        json!({
            "command": "git status",
            "instance": "boat",
            "mode": "auto",
        }),
    )
    .await;
    assert_eq!(pinned_boat["decision"], "remote", "{pinned_boat}");
    assert_eq!(pinned_boat["instance"], "boat", "{pinned_boat}");

    // 3. Pinning PAYG instance without allow_payg asks for approval (not capacity_unknown).
    let pinned_payg = run_advise(
        "cloud-cap-pinned-payg",
        json!({
            "command": "go test ./...",
            "instance": "daytona",
            "allow_payg": false,
        }),
    )
    .await;
    assert_eq!(pinned_payg["decision"], "ask_approval", "{pinned_payg}");
    assert_eq!(pinned_payg["instance"], "daytona", "{pinned_payg}");

    // 4. Pinning an unknown instance refuses clearly instead of falling back to local.
    let pinned_missing = run_advise(
        "cloud-cap-pinned-missing",
        json!({
            "command": "go test ./...",
            "instance": "does-not-exist",
        }),
    )
    .await;
    assert_eq!(pinned_missing["decision"], "refused", "{pinned_missing}");
    assert!(
        pinned_missing["reason"]
            .as_str()
            .is_some_and(|r| r.contains("does-not-exist")),
        "{pinned_missing}"
    );

    rig.daemon.stop();
    let _ = rig.thread.join();
}
