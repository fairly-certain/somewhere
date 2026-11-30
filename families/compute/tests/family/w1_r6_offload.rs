//! Wave 1 R6 Item 5 regression test for `offload.run.v1`:
//! When `machine.delete.v1` (in `Planned::wait_for`) is refused at Stage 1 Admit,
//! `placement.release.v1` STILL runs and releases the placement reservation AND
//! `offload.run.v1` settles `Failed`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, BillingModel, Constraints, DataJurisdiction, DataLocality, DataResidency,
    Economics, EconomicsSource, Factory, HostPressure, HostPressureSource, Instance, InstanceId,
    Isolation, ManualClock, Persistence, PressureBand, ProviderEconomics, ProviderError,
    ProviderKind,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_compute::{ProviderFreshnessTracker, Settings, register_with_tracker};
use sw_kernel::{
    ArgumentsCheck, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, KernelConfig, OperationState, ProviderClass, Reason, Receipt, RngIds,
    SchemaDoc, SourceRefused, Terminal, ViewDecl, ViewRequest,
};

use crate::world::{accepted, intent, settled, until};

#[derive(Debug)]
struct StaticPressure(HostPressure);

impl HostPressureSource for StaticPressure {
    fn pressure(&self) -> HostPressure {
        self.0.clone()
    }
}

#[derive(Debug)]
struct StaticEcon(ProviderEconomics);

impl Economics for StaticEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let econ = self.0.clone();
        Box::pin(async move { Ok(econ) })
    }
}

#[derive(Debug)]
struct EmptyInventory;

impl Execute for EmptyInventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call
            .arguments
            .get("instance")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_owned();
        let mut output = Map::new();
        output.insert("instance".into(), json!(instance));
        output.insert("machines".into(), json!([]));
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "empty".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct OkOp(Arc<Mutex<Vec<String>>>);

impl Execute for OkOp {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call
            .arguments
            .get("machine")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(machine.clone());
        let mut output = Map::new();
        output.insert("machine".into(), json!(machine));
        output.insert("exit_status".into(), json!(0));
        Box::pin(async move {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn make_inst(
    name: &str,
    max_mem: Option<u32>,
    locality: DataLocality,
    econ: Option<ProviderEconomics>,
    pressure: Option<HostPressure>,
) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: max_mem,
            allocation: Allocation::Allocate,
            hosts: vec!["linux/amd64".into()],
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut inst = Instance::new(InstanceId::new(name).expect("id"), &factory);
    inst.placement.capacity_mib = max_mem.map(u64::from);
    inst.placement.data_locality = Some(locality);
    if let Some(e) = econ {
        inst.economics = Some(Arc::new(StaticEcon(e)));
    }
    if let Some(p) = pressure {
        inst.host_pressure = Some(Arc::new(StaticPressure(p)));
    }
    inst
}

async fn view_rows(daemon: &Daemon, view: &str) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: view.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("view")
        .rows
        .into_iter()
        .filter_map(|r| r.get("current").cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offload_delete_refused_at_stage1_admit_still_releases_placement_and_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T10:00:00Z".parse().expect("ts"),
    ));
    let created = Arc::new(Mutex::new(Vec::<String>::new()));
    let execed = Arc::new(Mutex::new(Vec::<String>::new()));
    let delete_ran = Arc::new(Mutex::new(Vec::<String>::new()));

    let mut composer = Composer::new();
    composer.instance(make_inst(
        "local",
        Some(16384),
        DataLocality {
            residency: Some(DataResidency::Local),
            region: Some("local".into()),
            jurisdiction: Some(DataJurisdiction::Local),
        },
        None,
        Some(HostPressure {
            cpu_load_ratio: 1.8,
            mem_available_mib: 2048,
            mem_total_mib: 32768,
            active_heavy_jobs: 3,
            band: PressureBand::Saturated,
            observed_at: Timestamp::UNIX_EPOCH,
        }),
    ));
    composer.instance(make_inst(
        "exe-eu",
        Some(32768),
        DataLocality {
            residency: Some(DataResidency::Eu),
            region: Some("fra1".into()),
            jurisdiction: Some(DataJurisdiction::EuSovereign),
        },
        Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::IncludedPool,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-11-28T00:00:00Z".into()),
            tiers: vec![],
            allowance: None,
            quotas: None,
            account_scope: Some("scope-r6".into()),
            server_ttl_exempt: true,
            data_locality: None,
            notes: None,
        }),
        None,
    ));

    let mut inv = CapabilityDecl::new(
        CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(EmptyInventory)),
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
        Effect::IdempotentWrite(Arc::new(OkOp(created.clone()))),
        "machines",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
        any.clone(),
        any.clone(),
        Effect::NonReplayable(Arc::new(OkOp(execed.clone()))),
        "machines",
    ));
    // `machine.delete.v1` is REFUSED AT STAGE 1 ADMIT via ArgumentsCheck!
    let mut delete_decl = CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(OkOp(delete_ran.clone()))),
        "machines",
    );
    delete_decl.admits = Some(ArgumentsCheck(Arc::new(|_| {
        Err(SourceRefused::new(
            Reason::new("SW_TEST_DELETE_ADMIT_REFUSED"),
            "synthetic stage-1 admit refusal for machine.delete.v1",
        ))
    })));
    composer.capability(delete_decl);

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
        evaluator: sw_digest::digest(r#"{"evaluator":"r6-offload"}"#).expect("digest"),
    };
    let Started { daemon, thread, .. } = driver::open(
        &comp,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(303)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    for inst in ["local", "exe-eu"] {
        let op = accepted(
            &daemon,
            intent(
                &format!("inv-{inst}"),
                sw_family_compute::INVENTORY,
                json!({"instance": inst}),
            ),
        )
        .await;
        let _ = settled(&daemon, op).await;
    }
    let _ = accepted(
        &daemon,
        intent(
            "obs-providers",
            sw_family_compute::PROVIDERS_OBSERVE,
            json!({}),
        ),
    )
    .await;
    until(&daemon, "providers view populates", || async {
        view_rows(&daemon, "providers").await.len() >= 2
    })
    .await;

    let op = accepted(
        &daemon,
        intent(
            "offload-delete-admit-refused",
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
        "stage-1 admit refusal of machine.delete.v1 MUST settle offload.run.v1 as Failed, got {:?}",
        done.state
    );
    assert_eq!(
        created.lock().unwrap_or_else(PoisonError::into_inner).len(),
        1,
        "expected ephemeral machine create; done.result={:?}",
        done.result
    );
    assert_eq!(
        execed.lock().unwrap_or_else(PoisonError::into_inner).len(),
        1
    );
    assert!(
        delete_ran
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "delete effect itself must not have executed after Stage 1 Admit refusal"
    );

    // Crucial check: `placement.release.v1` MUST STILL have run and released the placement!
    let ledgers = view_rows(&daemon, "placements").await;
    let exe_ledger = ledgers
        .iter()
        .find(|r| r["instance"] == "exe-eu")
        .expect("exe-eu placement ledger");
    assert_eq!(
        exe_ledger["reserved_mib"],
        json!(0),
        "placement.release.v1 MUST still release placement even when machine.delete.v1 is refused at Stage 1 Admit: {exe_ledger}"
    );
    let err_msg = done
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.message.as_str())
        .unwrap_or("");
    assert!(
        err_msg.contains("teardown completed and placement reservation released"),
        "expected placement release confirmation in offload error message, got: {err_msg:?}"
    );

    daemon.stop();
    let _ = thread.join();
}
