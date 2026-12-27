//! Wave 1 R5 closure tests for `families/machines`:
//! - Failed `lifecycle.adopt` does not mutate machine context ownership.
//! - Capture restore (`from`) preserves `forge.context` and `lease_until` metadata.
//! - Durable `machine-contexts.json` survives daemon restart and is cleared on `machine.delete.v1`.
//! - Staging `program.absent` error refunds daily PAYG spend rather than leaking daily budget.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    BillingModel, CaptureId, CaptureReceipt, CaptureRequest, Captures, Constraints, Cost,
    CoverageScope, DailySpendTracker, Economics, EconomicsSource, ExportedCapture, Factory,
    ImportedCapture, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation,
    Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext,
    PageCoverage, Persistence, PlacementTerms, Platform, ProviderEconomics, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, RestoreInto, TransitionReceipt,
    TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, META_LEASE_UNTIL, PersonAllowancePolicy, Program, Settings,
    register_with_durability,
};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, Disposition, EffectFuture, Intent, IntentKey,
    KernelConfig, Observation, OperationState, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind, ViewRequest,
};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"r5"}"#).expect("digest"),
    }
}

async fn run_op(
    daemon: &Daemon,
    me: &Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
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
            context,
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

#[derive(Debug, Default)]
struct R5ProviderState {
    resources: BTreeMap<String, Resource>,
    fail_adopt: bool,
    restored_metadata: Vec<BTreeMap<String, String>>,
    restored_lease_until: Vec<Option<jiff::Timestamp>>,
}

#[derive(Clone, Default)]
struct R5Provider(Arc<Mutex<R5ProviderState>>);

impl R5Provider {
    fn lock(&self) -> std::sync::MutexGuard<'_, R5ProviderState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn make_res(name: &str, state: MachineState, metadata: BTreeMap<String, String>) -> Resource {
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

impl Inventory for R5Provider {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let resources = self.lock().resources.values().cloned().collect();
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

impl Lifecycle for R5Provider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut st = self.lock();
        let meta = st
            .resources
            .get(&request.resource)
            .map(|r| r.metadata.clone())
            .unwrap_or_default();
        let next_state = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        let res = Self::make_res(&request.resource, next_state, meta);
        st.resources.insert(request.resource.clone(), res.clone());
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
                    provider: "r5".into(),
                    native: json!({}),
                },
            })
        })
    }

    fn adopt<'a>(
        &'a self,
        _: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let fail = self.lock().fail_adopt;
        let name = resource.to_owned();
        Box::pin(async move {
            if fail {
                return Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: format!("adopt refused for {name}"),
                });
            }
            Ok(())
        })
    }
}

impl Allocator for R5Provider {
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
        let mut st = self.lock();
        let receipt = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "vm".into());
                let res = Self::make_res(&n, MachineState::Stopped, metadata);
                st.resources.insert(n, res.clone());
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource: res,
                    repeated: false,
                    native: json!({}),
                })
            }
            AllocationRequest::Delete { id, generation } => {
                let name = id.0.strip_prefix("res_").unwrap_or(&id.0).to_owned();
                st.resources.remove(&name);
                let mut res = Self::make_res(&name, MachineState::Stopped, BTreeMap::new());
                res.generation = ResourceGeneration(generation.0 + 1);
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    resource: res,
                    repeated: false,
                    native: json!({}),
                })
            }
        };
        Box::pin(async move { receipt })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "r5".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Captures for R5Provider {
    fn plan(&self, _request: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let mut st = self.lock();
        let res = match request {
            CaptureRequest::Restore {
                capture,
                into:
                    RestoreInto::New {
                        name,
                        metadata,
                        lease_until,
                        ..
                    },
            } => {
                st.restored_metadata.push(metadata.clone());
                st.restored_lease_until.push(lease_until);
                let mut stored_meta = metadata;
                if let Some(lu) = lease_until {
                    stored_meta
                        .entry(META_LEASE_UNTIL.to_owned())
                        .or_insert_with(|| lu.to_string());
                }
                let resource = Self::make_res(&name, MachineState::Stopped, stored_meta);
                st.resources.insert(name, resource.clone());
                Ok(CaptureReceipt {
                    action: Action::RESTORE,
                    capture,
                    resource,
                    repeated: false,
                    native: json!({}),
                })
            }
            CaptureRequest::Capture { resource, .. } => {
                let r = st.resources.get(&resource).cloned().unwrap_or_else(|| {
                    Self::make_res(&resource, MachineState::Stopped, BTreeMap::new())
                });
                Ok(CaptureReceipt {
                    action: Action::CHECKPOINT,
                    capture: CaptureId("cap_r5_1".into()),
                    resource: r,
                    repeated: false,
                    native: json!({}),
                })
            }
            _ => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "unsupported capture op in R5Provider".into(),
            }),
        };
        Box::pin(async move { res })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "r5".into(),
                    native: json!({}),
                },
            })
        })
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        capture.as_str().map(|s| CaptureId(s.to_owned()))
    }

    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Value,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "export unused".into(),
            })
        })
    }

    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "import unused".into(),
            })
        })
    }
}

fn build_r5_daemon(
    db: &std::path::Path,
    ctx_path: &std::path::Path,
    provider: R5Provider,
    seed: u64,
) -> Started {
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let factory = Factory {
        kind: ProviderKind::new("r5").expect("kind"),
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
    let mut inst = Instance::new(InstanceId::new("r5").expect("id"), &factory);
    inst.inventory = Some(Arc::new(provider.clone()));
    inst.lifecycle = Some(Arc::new(provider.clone()));
    inst.allocator = Some(Arc::new(provider.clone()));
    inst.captures = Some(Arc::new(provider));
    let mut composer = Composer::new();
    composer.instance(inst);
    register_with_durability(
        &mut composer,
        &Settings {
            host: "r5".into(),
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
            machine_contexts_path: Some(ctx_path.to_path_buf()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register machines");
    let comp = composer.compose(1).expect("compose");
    driver::open(
        &comp,
        Open {
            path: db,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_adopt_does_not_mutate_context_restore_preserves_metadata_and_contexts_persist_until_delete()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("r5-machines.db");
    let ctx_path = dir.path().join("machine-contexts.json");
    let provider = R5Provider::default();
    provider.lock().resources.insert(
        "unowned".into(),
        R5Provider::make_res("unowned", MachineState::Stopped, BTreeMap::new()),
    );
    provider.lock().fail_adopt = true;

    let started = build_r5_daemon(&db, &ctx_path, provider.clone(), 501);
    let daemon = started.daemon.clone();
    let me: Principal = "example@mac".parse().expect("principal");
    let acme: ContextId = "acme".parse().expect("acme");

    // Observe inventory first so `r5/unowned` is visible.
    let inv = run_op(
        &daemon,
        &me,
        "inv-1",
        "inventory.observe.v1",
        json!({"instance": "r5"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(inv.result.expect("inv").state, TerminalKind::Succeeded);

    // 1. Failed adopt in `acme` MUST NOT record `acme` ownership or write machine-contexts.json!
    let adopt_fail = run_op(
        &daemon,
        &me,
        "adopt-fail",
        "machine.adopt.v1",
        json!({"machine": "r5/unowned"}),
        acme.clone(),
    )
    .await;
    assert_eq!(adopt_fail.result.expect("res").state, TerminalKind::Failed);
    let default_rows = daemon
        .view(ViewRequest {
            view: "machines".into(),
            context: ContextId::default(),
            ..ViewRequest::default()
        })
        .await
        .expect("default view");
    assert!(
        default_rows.rows.iter().any(|r| {
            r.pointer("/current/machine").and_then(Value::as_str) == Some("r5/unowned")
                && r.pointer("/current/context").and_then(Value::as_str) != Some("acme")
        }),
        "failed adopt must not reassign r5/unowned to acme: {:?}",
        default_rows.rows
    );
    assert!(
        !ctx_path.exists()
            || !std::fs::read_to_string(&ctx_path)
                .unwrap_or_default()
                .contains("r5/unowned"),
        "failed adopt must not persist machine context"
    );

    // 2. Capture restore (`from`) in `acme` preserves `forge.context` and `lease_until`!
    let restore = run_op(
        &daemon,
        &me,
        "restore-acme",
        "machine.create.v1",
        json!({
            "machine": "r5/restored-vm",
            "from": "cap_r5_1",
            "lease_until": "2026-11-28T03:00:00Z"
        }),
        acme.clone(),
    )
    .await;
    assert_eq!(
        restore.result.as_ref().expect("restore").state,
        TerminalKind::Succeeded,
        "err={:?}",
        restore.result
    );
    {
        let st = provider.lock();
        assert_eq!(st.restored_metadata.len(), 1);
        assert_eq!(
            st.restored_metadata[0]
                .get("sw.context")
                .map(String::as_str),
            Some("acme"),
            "RestoreInto::New must receive sw.context=acme"
        );
        assert_eq!(
            st.restored_lease_until[0].map(|t| t.to_string()),
            Some("2026-11-28T03:00:00Z".into()),
            "RestoreInto::New must receive lease_until"
        );
    }

    // 3. Succeeding adopt persists `r5/unowned` -> `acme` in `machine-contexts.json`, survives restart,
    //    and is cleared on `machine.delete.v1`.
    provider.lock().fail_adopt = false;
    let adopt_ok = run_op(
        &daemon,
        &me,
        "adopt-ok",
        "machine.adopt.v1",
        json!({"machine": "r5/unowned"}),
        acme.clone(),
    )
    .await;
    assert_eq!(
        adopt_ok.result.expect("adopt").state,
        TerminalKind::Succeeded
    );
    let persisted = std::fs::read_to_string(&ctx_path).expect("machine-contexts.json written");
    assert!(persisted.contains("r5/unowned") && persisted.contains("acme"));

    daemon.stop();
    let _ = started.thread.join();

    // Restart daemon: provider inventory row has NO forge.context metadata, yet durable
    // machine-contexts.json restores `acme` ownership immediately on open!
    let restarted = build_r5_daemon(&db, &ctx_path, provider.clone(), 502);
    let d2 = restarted.daemon.clone();
    let inv2 = run_op(
        &d2,
        &me,
        "inv-2",
        "inventory.observe.v1",
        json!({"instance": "r5"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(inv2.result.expect("inv2").state, TerminalKind::Succeeded);
    let acme_rows = d2
        .view(ViewRequest {
            view: "machines".into(),
            context: acme.clone(),
            ..ViewRequest::default()
        })
        .await
        .expect("acme view after restart");
    assert!(
        acme_rows
            .rows
            .iter()
            .any(|r| r.pointer("/current/machine").and_then(Value::as_str) == Some("r5/unowned")),
        "durable machine-contexts.json must preserve acme ownership across restart: {:?}",
        acme_rows.rows
    );

    // Deleting `r5/unowned` removes its entry from `machine-contexts.json`!
    let del = run_op(
        &d2,
        &me,
        "del-unowned",
        "machine.delete.v1",
        json!({"machine": "r5/unowned"}),
        acme,
    )
    .await;
    assert_eq!(del.result.expect("del").state, TerminalKind::Succeeded);
    let after_del = std::fs::read_to_string(&ctx_path).expect("machine-contexts.json exists");
    assert!(
        !after_del.contains("r5/unowned"),
        "machine.delete.v1 must clear machine-contexts.json entry, got: {after_del}"
    );

    d2.stop();
    let _ = restarted.thread.join();
}

#[derive(Debug)]
struct FailingAbsentProvisioner;

impl sw_family_machines::stages::Provisioner for FailingAbsentProvisioner {
    fn plan(
        &self,
        _request: &sw_family_machines::stages::LifecycleRequest,
    ) -> Result<Vec<sw_family_machines::stages::Stage>, ProviderError> {
        Ok(vec![sw_family_machines::stages::Stage::Machine])
    }

    fn run_stage<'a>(
        &'a self,
        _op: &'a OperationContext,
        _request: &'a sw_family_machines::stages::LifecycleRequest,
        _stage: sw_family_machines::stages::Stage,
    ) -> EffectFuture<'a, Result<sw_family_machines::stages::StageReport, ProviderError>> {
        Box::pin(async { unreachable!("absent fails before run_stage") })
    }

    fn lookup_stage<'a>(
        &'a self,
        _at: &'a LookupContext,
        _request: &'a sw_family_machines::stages::LifecycleRequest,
        _stage: sw_family_machines::stages::Stage,
    ) -> EffectFuture<'a, Result<sw_family_machines::stages::StageLookup, ProviderError>> {
        Box::pin(async {
            Ok(sw_family_machines::stages::StageLookup::Absent {
                read: "absent".into(),
            })
        })
    }

    fn delete<'a>(
        &'a self,
        _op: &'a OperationContext,
        _machine: &'a str,
        _force: bool,
    ) -> EffectFuture<'a, Result<sw_family_machines::stages::Deleted, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "delete unused".into(),
            })
        })
    }

    fn absent<'a>(&'a self, _machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "simulated program.absent probe failure".into(),
            })
        })
    }
}

#[derive(Debug)]
struct PaygEcon;

impl Economics for PaygEcon {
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
                account_scope: None,
                server_ttl_exempt: false,
                data_locality: None,
                notes: None,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn program_absent_error_refunds_daily_payg_spend() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let spend = Arc::new(DailySpendTracker::open(None));
    let provider = R5Provider::default();
    let factory = Factory {
        kind: ProviderKind::new("r5").expect("kind"),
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
    let mut inst = Instance::new(InstanceId::new("payg-prog").expect("id"), &factory);
    inst.inventory = Some(Arc::new(provider.clone()));
    inst.lifecycle = Some(Arc::new(provider));
    inst.placement = PlacementTerms {
        capacity_mib: Some(8192),
        cost: Some(Cost {
            per_hour: 0.40,
            currency: "USD".into(),
        }),
        ..PlacementTerms::default()
    };
    inst.economics = Some(Arc::new(PaygEcon));

    let mut programs: BTreeMap<InstanceId, Program> = BTreeMap::new();
    programs.insert(
        InstanceId::new("payg-prog").expect("id"),
        Program {
            provisioner: Arc::new(FailingAbsentProvisioner),
            ready: None,
        },
    );
    let mut composer = Composer::new();
    composer.instance(inst);
    register_with_durability(
        &mut composer,
        &Settings {
            host: "payg-prog".into(),
            idle_timeout: None,
            managed_guests: BTreeSet::new(),
            idle_probe: BTreeSet::new(),
            programs,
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
                max_usd_per_run: Some(1.00),
                max_usd_per_day: Some(0.15),
                max_lease_seconds: Some(900),
                max_concurrent_sandboxes: None,
            }),
            daily_spend: Some(spend.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("prog.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(509)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me: Principal = "example@mac".parse().expect("principal");

    let op = run_op(
        &daemon,
        &me,
        "create-absent-err",
        "machine.create.v1",
        json!({"machine": "payg-prog/vm-1", "lease_until": "2026-11-28T01:15:00Z"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(op.result.expect("res").state, TerminalKind::Failed);
    let bucket = "daily_spend:person:example@mac:2026-11-28";
    assert_eq!(
        spend.spent(bucket),
        0,
        "daily spend MUST be refunded when program.absent returns Err"
    );

    daemon.stop();
    let _ = started.thread.join();
}
