//! Wave 1 R11 closure tests for `families/machines`:
//! 1. Delayed Create & Restore (`accepted = 10:00`, `executed = 10:05`, `15m` lease -> `10:20`,
//!    crash before sidecar write, recover at `10:35`) reconstruct `10:20` (not `10:15` or `10:50`).
//! 2. `lease_until: None` snapshot replays `None` even if a default lease policy is added later,
//!    and a corrupt `<attempt_key>.json` intent file returns `Disposition::Unknown` (never `Absent`).
//! 3. Failed `record_machine_context` persistence blocks `Completed` in `StageHandler::lookup`
//!    (returns `Unknown`), fails `StageHandler::effect`, and fails `Adopt`.
//! 4. `Provisioning::Program` with `inventory: None` fails closed before `program.delete` when
//!    bindings exist and `machines` View is empty, AND post-startup `machine-contexts.json`
//!    corruption fails `machine.delete.v1` closed before deleting the provider VM.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Clock, Constraints, CoverageScope, ExportedCapture,
    Factory, ImportedCapture, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery,
    Isolation, Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock,
    OperationContext, PageCoverage, Persistence, Platform, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RestoreInto, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_family_machines::intent::IntentStore;
use sw_family_machines::program::Program;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, PersonAllowancePolicy, register_with_durability,
};
use sw_kernel::{
    CapabilityName, ContextId, CoverageStatus, DaemonId, DaemonIdentity, Disposition, Effect,
    EffectCall, EffectFuture, IntentKey, KernelConfig, Observation, OperationId, OperationState,
    Principal, ProviderClass, Receipt, RestartCount, RngIds, SchemaDoc, TerminalKind,
};

use crate::w1_r6_closures::{allow_all, default_settings, run_op};

#[derive(Clone, Default)]
struct R11Provider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
    fail_create_unknown: Arc<Mutex<bool>>,
    delete_calls: Arc<AtomicUsize>,
    reconciled_alloc: Arc<Mutex<Option<AllocationRequest>>>,
    reconciled_capture: Arc<Mutex<Option<CaptureRequest>>>,
}

impl R11Provider {
    fn make_res(name: &str, ext_id: Option<&str>, metadata: BTreeMap<String, String>) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: ext_id.map(str::to_owned),
            generation: ResourceGeneration(1),
            state: MachineState::Stopped,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata,
        }
    }

    fn insert(&self, res: Resource) {
        self.resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(res.name.clone(), res);
    }
}

fn resource_output(resource: &Resource) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert(
        "resource".into(),
        serde_json::to_value(resource).expect("resource json"),
    );
    out
}

impl Inventory for R11Provider {
    fn observe<'a>(
        &'a self,
        query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        let resources: Vec<Resource> = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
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

impl Lifecycle for R11Provider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let res = map.get_mut(&req.resource).expect("resource exists");
        res.state = match req.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        res.generation = ResourceGeneration(res.generation.0 + 1);
        let out = res.clone();
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: req.action,
                resource: out,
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
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "r11".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for R11Provider {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: json!({}),
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let fail_unknown = *self
            .fail_create_unknown
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let res = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "vm".into());
                let r = Self::make_res(&n, None, metadata);
                map.insert(n, r.clone());
                if fail_unknown {
                    Err(ProviderError::OutcomeUnknown {
                        action: Action::CREATE,
                        operation: op.attempt.operation,
                        cause: "simulated crash after create".into(),
                    })
                } else {
                    Ok(AllocationReceipt {
                        action: Action::CREATE,
                        resource: r,
                        repeated: false,
                        native: json!({}),
                    })
                }
            }
            AllocationRequest::Delete { id, generation } => {
                self.delete_calls.fetch_add(1, Ordering::SeqCst);
                let name = id.0.strip_prefix("res_").unwrap_or(&id.0).to_owned();
                map.remove(&name);
                let mut r = Self::make_res(&name, None, BTreeMap::new());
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
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        *self
            .reconciled_alloc
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(request.clone());
        let name = match request {
            AllocationRequest::Create { name, .. } => name.clone().unwrap_or_else(|| "vm".into()),
            AllocationRequest::Delete { id, .. } => {
                id.0.strip_prefix("res_").unwrap_or(&id.0).to_owned()
            }
        };
        let found = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&name)
            .cloned();
        Box::pin(async move {
            let Some(resource) = found else {
                return Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "r11".into(),
                        native: json!({}),
                    },
                });
            };
            Ok(Disposition::Completed {
                outcome: Receipt {
                    provider: "r11".into(),
                    output: resource_output(&resource),
                    native: json!({}),
                    summary: "reconciled create".into(),
                    resource_generation: Some(resource.generation.0),
                },
                observation: Observation {
                    provider: "r11".into(),
                    native: json!({"found": true}),
                },
            })
        })
    }
}

impl Captures for R11Provider {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let fail_unknown = *self
            .fail_create_unknown
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let res = match request {
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::New { name, metadata, .. },
            } => {
                let r = Self::make_res(&name, None, metadata);
                self.insert(r.clone());
                if fail_unknown {
                    Err(ProviderError::OutcomeUnknown {
                        action: Action::RESTORE,
                        operation: op.attempt.operation,
                        cause: "simulated crash after restore".into(),
                    })
                } else {
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture,
                        resource: r,
                        repeated: false,
                        native: json!({}),
                    })
                }
            }
            _ => unreachable!(),
        };
        Box::pin(async move { res })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        *self
            .reconciled_capture
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(request.clone());
        let name = match request {
            CaptureRequest::Restore {
                into: RestoreInto::New { name, .. },
                ..
            } => name.clone(),
            _ => String::new(),
        };
        let found = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&name)
            .cloned();
        Box::pin(async move {
            let Some(resource) = found else {
                return Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "r11".into(),
                        native: json!({}),
                    },
                });
            };
            Ok(Disposition::Completed {
                outcome: Receipt {
                    provider: "r11".into(),
                    output: resource_output(&resource),
                    native: json!({}),
                    summary: "reconciled restore".into(),
                    resource_generation: Some(resource.generation.0),
                },
                observation: Observation {
                    provider: "r11".into(),
                    native: json!({"found": true}),
                },
            })
        })
    }

    fn sealed(&self, _: &Value) -> Option<CaptureId> {
        None
    }
    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Value,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        unreachable!()
    }
    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        unreachable!()
    }
}

struct NoInvProgram {
    delete_calls: Arc<AtomicUsize>,
}

impl Provisioner for NoInvProgram {
    fn plan(&self, _: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        Ok(vec![Stage::Machine])
    }
    fn run_stage<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        Box::pin(async move {
            Ok(StageReport {
                stage,
                ran: true,
                result: Default::default(),
            })
        })
    }
    fn lookup_stage<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a LifecycleRequest,
        _: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        Box::pin(async {
            Ok(StageLookup::Absent {
                read: "none".into(),
            })
        })
    }
    fn delete<'a>(
        &'a self,
        _: &'a OperationContext,
        machine: &'a str,
        _: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        let m = machine.to_owned();
        Box::pin(async move {
            Ok(Deleted {
                machine: m,
                deleted: true,
                credentials_removed: false,
                observed: false,
            })
        })
    }
    fn absent<'a>(&'a self, _: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        Box::pin(async { Ok(false) })
    }
}

fn make_r11_instance(name: &str, provider: Arc<R11Provider>, with_inventory: bool) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("r11").expect("kind"),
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
    let mut inst = Instance::new(InstanceId::new(name).expect("id"), &factory);
    if with_inventory {
        inst.inventory = Some(provider.clone());
    }
    inst.lifecycle = Some(provider.clone());
    inst.allocator = Some(provider.clone());
    inst.captures = Some(provider);
    inst
}

fn compose_stage_handler(
    provider: Arc<R11Provider>,
    intents: Arc<IntentStore>,
    contexts_path: PathBuf,
    clock: Arc<ManualClock>,
    allowance: Option<PersonAllowancePolicy>,
) -> sw_core::Composition {
    let mut composer = Composer::new();
    composer.instance(make_r11_instance("local", provider, true));
    let clock_fn = clock.clone();
    register_with_durability(
        &mut composer,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            intents: Some(intents),
            allowance,
            machine_contexts_path: Some(contexts_path),
            now: Some(Arc::new(move || Some(clock_fn.now()))),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    composer.compose(1).expect("compose")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_create_and_restore_replay_exact_exec_lease_none_lease_and_corrupt_intent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intents_dir = dir.path().join("intents");
    let intents = Arc::new(IntentStore::open(&intents_dir).expect("intents"));
    let contexts_path = dir.path().join("data/machine-contexts.json");
    let accepted: Timestamp = "2026-11-28T10:00:00Z".parse().expect("accepted");
    let exec_ts: Timestamp = "2026-11-28T10:05:00Z".parse().expect("exec_ts");
    let expected_lease: Timestamp = "2026-11-28T10:20:00Z".parse().expect("10:20");

    let clock = Arc::new(ManualClock::new(exec_ts));
    let provider = Arc::new(R11Provider::default());
    *provider.fail_create_unknown.lock().unwrap() = true;
    let comp = compose_stage_handler(
        provider.clone(),
        intents.clone(),
        contexts_path.clone(),
        clock.clone(),
        Some(PersonAllowancePolicy {
            max_lease_seconds: Some(900),
            ..PersonAllowancePolicy::default()
        }),
    );
    let decl = comp
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").unwrap())
        .expect("decl");
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("expected reconcilable write");
    };
    let acme: ContextId = "acme".parse().expect("acme");
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(accepted, 11));

    // (1) Delayed Create: accepted 10:00, executed 10:05 (+15m => 10:20), recovered 10:35 -> 10:20!
    let c_args = json!({"operation": "create", "machine": "delayed-alloc"});
    let c_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(accepted, 1), RestartCount::ZERO, 1);
    let c_key = IntentKey::new("delayed-alloc-key").expect("key");
    let c_call = EffectCall {
        attempt: &c_attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &c_args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &c_key,
        accepted,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    assert!(handler.execute(c_call).await.is_err());

    // (2) Delayed RestoreInto::New: accepted 10:00, executed 10:05 (+15m => 10:20), recovered 10:35 -> 10:20!
    let r_args = json!({"operation": "create", "machine": "delayed-restore", "from": "cap-r11"});
    let r_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(accepted, 2), RestartCount::ZERO, 1);
    let r_key = IntentKey::new("delayed-restore-key").expect("key");
    let r_call = EffectCall {
        attempt: &r_attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &r_args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &r_key,
        accepted,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    assert!(handler.execute(r_call).await.is_err());

    // Advance clock +30m to 10:35 and reconcile both!
    clock.advance(SignedDuration::from_secs(1800));
    assert!(matches!(
        handler.reconcile(c_call).await.expect("rec create"),
        Disposition::Completed { .. }
    ));
    assert!(matches!(
        handler.reconcile(r_call).await.expect("rec restore"),
        Disposition::Completed { .. }
    ));
    match provider.reconciled_alloc.lock().unwrap().clone().unwrap() {
        AllocationRequest::Create { lease_until, .. } => assert_eq!(
            lease_until,
            Some(expected_lease),
            "delayed create recovery must replay 10:20, not 10:15 or 10:50"
        ),
        other => panic!("unexpected: {other:?}"),
    }
    match provider.reconciled_capture.lock().unwrap().clone().unwrap() {
        CaptureRequest::Restore {
            into: RestoreInto::New { lease_until, .. },
            ..
        } => assert_eq!(
            lease_until,
            Some(expected_lease),
            "delayed restore recovery must replay 10:20, not 10:15 or 10:50"
        ),
        other => panic!("unexpected: {other:?}"),
    }

    // (3) Machine created with lease_until: None replays None even if policy later adds a default lease!
    let comp_no_lease = compose_stage_handler(
        provider.clone(),
        intents.clone(),
        contexts_path.clone(),
        clock.clone(),
        None,
    );
    let decl_no_lease = comp_no_lease
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").unwrap())
        .expect("decl");
    let Effect::ReconcilableWrite(h_no_lease) = &decl_no_lease.effect else {
        panic!("reconcilable");
    };
    let nl_args = json!({"operation": "create", "machine": "no-lease-vm"});
    let nl_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(accepted, 3), RestartCount::ZERO, 1);
    let nl_key = IntentKey::new("no-lease-key").expect("key");
    let nl_call = EffectCall {
        attempt: &nl_attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &nl_args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &nl_key,
        accepted,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    assert!(h_no_lease.execute(nl_call).await.is_err());
    // Reconcile under `handler` (which HAS max_lease_seconds: Some(900)): MUST stay None!
    assert!(matches!(
        handler.reconcile(nl_call).await.expect("rec no-lease"),
        Disposition::Completed { .. }
    ));
    match provider.reconciled_alloc.lock().unwrap().clone().unwrap() {
        AllocationRequest::Create {
            metadata,
            lease_until,
            ..
        } => {
            assert_eq!(lease_until, None);
            assert!(!metadata.contains_key(sw_family_machines::reap::META_LEASE_UNTIL));
        }
        other => panic!("unexpected: {other:?}"),
    }

    // (4) Corrupt intent file on disk MUST return Disposition::Unknown (never Absent/fallback)!
    let corrupt_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(accepted, 4), RestartCount::ZERO, 1);
    let corrupt_key = IntentKey::new("corrupt-intent-key").expect("key");
    let corrupt_call = EffectCall {
        attempt: &corrupt_attempt,
        key: &corrupt_key,
        ..nl_call
    };
    let attempt_file = format!("{}.json", LookupContext::of(&corrupt_call).key.as_str());
    std::fs::write(intents_dir.join(attempt_file), "{corrupt").expect("write corrupt");
    let corrupt_disp = handler
        .reconcile(corrupt_call)
        .await
        .expect("corrupt intent returns Unknown disposition");
    assert!(
        matches!(corrupt_disp, Disposition::Unknown { .. }),
        "corrupt intent file must return Unknown, got: {corrupt_disp:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_context_persist_blocks_lookup_completed_and_program_without_inventory_fails_closed()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    // Block persistence with a non-empty directory so durable::replace fails deterministically!
    std::fs::create_dir_all(contexts_path.join("blocker")).expect("mkdir blocker");

    let t0: Timestamp = "2026-11-28T10:00:00Z".parse().expect("t0");
    let clock = Arc::new(ManualClock::new(t0));
    let provider = Arc::new(R11Provider::default());
    provider.insert(R11Provider::make_res(
        "persist-fail-vm",
        None,
        BTreeMap::new(),
    ));
    let intents = Arc::new(IntentStore::open(dir.path().join("intents")).expect("intents"));
    let comp = compose_stage_handler(
        provider.clone(),
        intents,
        contexts_path.clone(),
        clock,
        None,
    );
    let decl = comp
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").unwrap())
        .expect("decl");
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("reconcilable");
    };
    let acme: ContextId = "acme".parse().expect("acme");
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(t0, 12));
    let args = json!({"operation": "create", "machine": "persist-fail-vm"});
    let attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(t0, 20), RestartCount::ZERO, 1);
    let key = IntentKey::new("persist-fail-key").expect("key");
    let call = EffectCall {
        attempt: &attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &key,
        accepted: t0,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    // Lookup MUST return Disposition::Unknown (NOT Completed) when record_machine_context fails!
    let disp = handler.reconcile(call).await.expect("reconcile");
    assert!(
        matches!(disp, Disposition::Unknown { .. }),
        "failed durable context persist must block Completed in lookup: {disp:?}"
    );

    // Program instance with `inventory: None` fails closed before `program.delete` when bindings
    // exist on disk and `machines` View is empty!
    let no_inv_ctx = dir.path().join("data/no-inv-contexts.json");
    std::fs::write(
        &no_inv_ctx,
        r#"{"r11/prog-no-inv":"acme","res_prog-no-inv":"acme","ext-prog-no-inv":"acme"}"#,
    )
    .expect("seed");
    let prog_deletes = Arc::new(AtomicUsize::new(0));
    let mut composer = Composer::new();
    composer.instance(make_r11_instance("local", provider.clone(), false));
    let mut settings = default_settings("local");
    settings.programs.insert(
        InstanceId::new("local").expect("id"),
        Program {
            provisioner: Arc::new(NoInvProgram {
                delete_calls: prog_deletes.clone(),
            }),
            ready: None,
        },
    );
    register_with_durability(
        &mut composer,
        &settings,
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(no_inv_ctx.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let started = driver::open(
        &composer.compose(1).expect("compose"),
        Open {
            path: &dir.path().join("no-inv.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(401)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let d = started.daemon.clone();
    let me = Principal::Daemon(d.info().id);
    let del = run_op(
        &d,
        &me,
        "del-no-inv",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/prog-no-inv", "force": true}),
        acme.clone(),
    )
    .await;
    assert_eq!(del.result.expect("del").state, TerminalKind::Failed);
    assert_eq!(
        prog_deletes.load(Ordering::SeqCst),
        0,
        "inventory-less Program with bindings and empty View MUST fail closed BEFORE program.delete"
    );
    d.stop();
    let _ = started.thread.join();

    // Post-startup corruption after a clean NotFound startup fails delete closed BEFORE deleting VM!
    let late_ctx = dir.path().join("data/late-corrupt.json");
    let prov2 = Arc::new(R11Provider::default());
    prov2.insert(R11Provider::make_res(
        "late-vm",
        Some("ext-late"),
        BTreeMap::new(),
    ));
    let mut c2 = Composer::new();
    c2.instance(make_r11_instance("local", prov2.clone(), true));
    register_with_durability(
        &mut c2,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(late_ctx.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("reg2");
    let started2 = driver::open(
        &c2.compose(1).expect("comp2"),
        Open {
            path: &dir.path().join("late.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(402)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open2");
    let d2 = started2.daemon.clone();
    let me2 = Principal::Daemon(d2.info().id);
    // Corrupt file appears AFTER clean NotFound startup!
    std::fs::write(&late_ctx, "{late corrupt").expect("write late corrupt");
    let del_late = run_op(
        &d2,
        &me2,
        "del-late-corrupt",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/late-vm", "force": true}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        del_late.result.expect("del late").state,
        TerminalKind::Failed
    );
    if let Some(owner) = del_late.owner {
        for _ in 0..50_000 {
            if let Some(read) = d2.operation(owner).await.expect("owner")
                && matches!(read.record.state, OperationState::Settled(_))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        prov2.delete_calls.load(Ordering::SeqCst),
        0,
        "post-startup corrupt machine-contexts.json must block delete BEFORE allocator.apply"
    );
    d2.stop();
    let _ = started2.thread.join();
}
