//! Wave 1 R10 final closure tests for `families/machines`:
//! - Item 3: Stage recovery (`Create` & `RestoreInto::New`) preserves `forge.context`,
//!   `machine-contexts.json`, and `t0`-anchored `lease_until` across a +30m clock jump.
//! - Item 2a: `StopFirst` forced delete where `stop` causes the VM to vanish immediately
//!   still stages and purges `qualified`, `resource.id`, and `external_id` on an empty DB.
//! - Item 2b: `Provisioning::Program` delete stages `resource.id` + `external_id` before
//!   `program.delete` and purges all aliases across a post-delete failure + fresh-DB retry.
//! - Item 2c: Corrupt `machine-contexts.json` fails `machine.delete.v1` and `machine.reap.v1`
//!   closed BEFORE deleting the provider VM, and recovers cleanly once repaired.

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

type Hook = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
struct R10Provider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
    stop_removes: Arc<Mutex<bool>>,
    fail_create_unknown: Arc<Mutex<bool>>,
    delete_calls: Arc<AtomicUsize>,
    on_stop: Arc<Mutex<Option<Hook>>>,
    reconciled_alloc: Arc<Mutex<Option<AllocationRequest>>>,
    reconciled_capture: Arc<Mutex<Option<CaptureRequest>>>,
}

impl R10Provider {
    fn make_res(
        name: &str,
        ext_id: Option<&str>,
        state: MachineState,
        metadata: BTreeMap<String, String>,
    ) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: ext_id.map(str::to_owned),
            generation: ResourceGeneration(1),
            state,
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

impl Inventory for R10Provider {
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

impl Lifecycle for R10Provider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        if matches!(req.action, LifecycleAction::Stop)
            && let Some(hook) = self
                .on_stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        {
            hook();
        }
        let remove_on_stop = *self
            .stop_removes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out = if remove_on_stop && matches!(req.action, LifecycleAction::Stop) {
            map.remove(&req.resource).expect("resource exists")
        } else {
            let res = map.get_mut(&req.resource).expect("resource exists");
            res.state = match req.action {
                LifecycleAction::Start => MachineState::Running,
                LifecycleAction::Stop => MachineState::Stopped,
            };
            res.generation = ResourceGeneration(res.generation.0 + 1);
            res.clone()
        };
        out.state = MachineState::Stopped;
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
                    provider: "r10".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for R10Provider {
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
                let r = Self::make_res(&n, None, MachineState::Stopped, metadata);
                map.insert(n, r.clone());
                if fail_unknown {
                    Err(ProviderError::OutcomeUnknown {
                        action: Action::CREATE,
                        operation: op.attempt.operation,
                        cause: "simulated crash after clone create".into(),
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
                let mut r = Self::make_res(&name, None, MachineState::Stopped, BTreeMap::new());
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
                        provider: "r10".into(),
                        native: json!({}),
                    },
                });
            };
            Ok(Disposition::Completed {
                outcome: Receipt {
                    provider: "r10".into(),
                    output: resource_output(&resource),
                    native: json!({}),
                    summary: "reconciled create".into(),
                    resource_generation: Some(resource.generation.0),
                },
                observation: Observation {
                    provider: "r10".into(),
                    native: json!({"found": true}),
                },
            })
        })
    }
}

impl Captures for R10Provider {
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
                let r = Self::make_res(&name, None, MachineState::Stopped, metadata);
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
            _ => unreachable!("only RestoreInto::New is exercised"),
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
                        provider: "r10".into(),
                        native: json!({}),
                    },
                });
            };
            Ok(Disposition::Completed {
                outcome: Receipt {
                    provider: "r10".into(),
                    output: resource_output(&resource),
                    native: json!({}),
                    summary: "reconciled restore".into(),
                    resource_generation: Some(resource.generation.0),
                },
                observation: Observation {
                    provider: "r10".into(),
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

struct FakeProgram {
    provider: Arc<R10Provider>,
    on_delete: Arc<Mutex<Option<Hook>>>,
}

impl Provisioner for FakeProgram {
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
        self.provider.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.provider
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(machine);
        if let Some(hook) = self
            .on_delete
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            hook();
        }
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

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        let missing = !self
            .provider
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(machine);
        Box::pin(async move { Ok(missing) })
    }
}

fn make_r10_instance(name: &str, provider: Arc<R10Provider>) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("r10").expect("kind"),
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
    inst.inventory = Some(provider.clone());
    inst.lifecycle = Some(provider.clone());
    inst.allocator = Some(provider.clone());
    inst.captures = Some(provider);
    inst
}

fn open_r10_daemon(
    db_path: &std::path::Path,
    provider: Arc<R10Provider>,
    contexts_path: PathBuf,
    program: Option<Program>,
    seed: u64,
    ts: &str,
) -> sw_core::Started {
    let mut composer = Composer::new();
    composer.instance(make_r10_instance("local", provider));
    let mut settings = default_settings("local");
    if let Some(p) = program {
        settings
            .programs
            .insert(InstanceId::new("local").expect("id"), p);
    }
    register_with_durability(
        &mut composer,
        &settings,
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path),
            designated_reaper: true,
            provider_reap_qualifications: [(
                InstanceId::new("local").expect("id"),
                sw_family_machines::reap::ProviderReapQualification::qualified(),
            )]
            .into(),
            owner_liveness: Some(Arc::new(|_, _| {
                sw_family_machines::reap::OwnerLiveness::Dead {
                    last_heartbeat: Some(Timestamp::UNIX_EPOCH),
                }
            })),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    driver::open(
        &comp,
        Open {
            path: db_path,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: Arc::new(ManualClock::new(ts.parse().expect("ts"))),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage_recovery_preserves_context_and_original_lease_across_clock_jump() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    let intents = Arc::new(IntentStore::open(dir.path().join("intents")).expect("intents"));
    let t0: Timestamp = "2026-11-28T10:00:00Z".parse().expect("t0");
    let expected_lease = t0
        .checked_add(SignedDuration::from_secs(900))
        .expect("t0+15m");
    let clock = Arc::new(ManualClock::new(t0));
    let provider = Arc::new(R10Provider::default());
    *provider.fail_create_unknown.lock().unwrap() = true;

    let mut composer = Composer::new();
    composer.instance(make_r10_instance("local", provider.clone()));
    register_with_durability(
        &mut composer,
        &default_settings("local"),
        &ContextOptions::default(),
        &DurabilityOptions {
            intents: Some(intents),
            allowance: Some(PersonAllowancePolicy {
                max_lease_seconds: Some(900),
                ..PersonAllowancePolicy::default()
            }),
            machine_contexts_path: Some(contexts_path.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("recovery.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(300)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let decl = comp
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").unwrap())
        .expect("stage decl");
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("expected reconcilable write");
    };

    let acme: ContextId = "acme".parse().expect("acme");
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(t0, 7));

    // (a) Allocate create at t0 in context `acme` with no explicit metadata -> crashes OutcomeUnknown.
    let alloc_args = json!({"operation": "create", "machine": "recover-alloc"});
    let alloc_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(t0, 101), RestartCount::ZERO, 1);
    let alloc_key = IntentKey::new("alloc-r10-1").expect("key");
    let alloc_call = EffectCall {
        attempt: &alloc_attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &alloc_args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &alloc_key,
        accepted: t0,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    assert!(handler.execute(alloc_call).await.is_err());

    // Advance wall clock by +30m before reconciling!
    clock.advance(SignedDuration::from_secs(1800));
    let alloc_reconcile = handler.reconcile(alloc_call).await.expect("reconcile");
    assert!(matches!(alloc_reconcile, Disposition::Completed { .. }));
    let seen_alloc = provider.reconciled_alloc.lock().unwrap().clone().unwrap();
    let AllocationRequest::Create {
        metadata,
        lease_until,
        ..
    } = seen_alloc
    else {
        panic!("unexpected request: {seen_alloc:?}");
    };
    assert_eq!(metadata.get("sw.context").map(String::as_str), Some("acme"));
    assert_eq!(lease_until, Some(expected_lease));
    assert_eq!(
        metadata.get("sw.lease_until").map(String::as_str),
        Some(expected_lease.to_string().as_str())
    );
    let persisted = std::fs::read_to_string(&contexts_path).expect("contexts persisted");
    assert!(persisted.contains("r10/recover-alloc") && persisted.contains("acme"));

    // (b) RestoreInto::New create (`from: "cap-r10"`) at t_restore -> reconcile at t_restore + 30m.
    let t_restore = clock.now();
    let expected_restore_lease = t_restore
        .checked_add(SignedDuration::from_secs(900))
        .expect("restore+15m");
    let restore_args = json!({
        "operation": "create",
        "machine": "recover-restore",
        "from": "cap-r10"
    });
    let restore_attempt = sw_kernel::faults::attempt(
        OperationId::from_parts(t_restore, 102),
        RestartCount::ZERO,
        1,
    );
    let restore_key = IntentKey::new("restore-r10-1").expect("key");
    let restore_call = EffectCall {
        attempt: &restore_attempt,
        daemon: &daemon,
        capability: &decl.name,
        arguments: &restore_args,
        provider: "local",
        fences: &[],
        children: &[],
        key: &restore_key,
        accepted: t_restore,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &acme,
    };
    assert!(handler.execute(restore_call).await.is_err());
    clock.advance(SignedDuration::from_secs(1800));
    let restore_reconcile = handler.reconcile(restore_call).await.expect("reconcile");
    assert!(matches!(restore_reconcile, Disposition::Completed { .. }));
    let seen_cap = provider.reconciled_capture.lock().unwrap().clone().unwrap();
    let CaptureRequest::Restore {
        into:
            RestoreInto::New {
                metadata,
                lease_until,
                ..
            },
        ..
    } = seen_cap
    else {
        panic!("unexpected capture request: {seen_cap:?}");
    };
    assert_eq!(metadata.get("sw.context").map(String::as_str), Some("acme"));
    assert_eq!(lease_until, Some(expected_restore_lease));
    assert_eq!(
        metadata.get("sw.lease_until").map(String::as_str),
        Some(expected_restore_lease.to_string().as_str())
    );
    let persisted_after = std::fs::read_to_string(&contexts_path).expect("contexts after restore");
    assert!(persisted_after.contains("r10/recover-restore"));

    started.daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_first_vanishing_delete_stages_and_purges_all_aliases_on_empty_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    std::fs::write(
        &contexts_path,
        r#"{"r10/stop-gone":"acme","res_stop-gone":"acme","ext-stop-gone":"acme","r10/keep-me":"acme"}"#,
    )
    .expect("seed contexts");

    let provider = Arc::new(R10Provider::default());
    *provider.stop_removes.lock().unwrap() = true;
    provider.insert(R10Provider::make_res(
        "stop-gone",
        Some("ext-stop-gone"),
        MachineState::Running,
        BTreeMap::new(),
    ));
    let cp = contexts_path.clone();
    *provider.on_stop.lock().unwrap() = Some(Box::new(move || {
        let staged = std::fs::read_to_string(&cp).expect("staged before stop");
        assert!(
            staged.contains("pending_removals")
                && staged.contains("res_stop-gone")
                && staged.contains("ext-stop-gone"),
            "StopFirst must durably stage aliases BEFORE stop: {staged}"
        );
    }));

    let started = open_r10_daemon(
        &dir.path().join("stop-first.db"),
        provider,
        contexts_path.clone(),
        None,
        301,
        "2026-11-28T11:00:00Z",
    );
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let del = run_op(
        &daemon,
        &me,
        "del-stop-gone",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/stop-gone", "force": true}),
        "acme".parse().expect("acme"),
    )
    .await;
    assert_eq!(del.result.expect("del").state, TerminalKind::Succeeded);
    let after = std::fs::read_to_string(&contexts_path).expect("read contexts");
    assert!(!after.contains("stop-gone") && !after.contains("pending_removals"));
    assert!(after.contains("r10/keep-me"));
    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn program_delete_stages_aliases_and_purges_across_fresh_db_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    std::fs::write(
        &contexts_path,
        r#"{"r10/prog-box":"acme","res_prog-box":"acme","ext-prog-box":"acme","r10/keep-prog":"acme"}"#,
    )
    .expect("seed contexts");

    let provider = Arc::new(R10Provider::default());
    provider.insert(R10Provider::make_res(
        "prog-box",
        Some("ext-prog-box"),
        MachineState::Stopped,
        BTreeMap::new(),
    ));
    let staged_snapshot = Arc::new(Mutex::new(String::new()));
    let snap = staged_snapshot.clone();
    let cp = contexts_path.clone();
    let prog_hook: Arc<Mutex<Option<Hook>>> = Arc::new(Mutex::new(Some(Box::new(move || {
        let staged = std::fs::read_to_string(&cp).expect("staged before program.delete");
        assert!(
            staged.contains("pending_removals")
                && staged.contains("res_prog-box")
                && staged.contains("ext-prog-box"),
            "Program delete must stage aliases BEFORE program.delete: {staged}"
        );
        *snap.lock().unwrap() = staged;
        std::fs::remove_file(&cp).expect("rm contexts");
        std::fs::create_dir_all(cp.join("blocker")).expect("mkdir blocker");
    }))));
    let program = Program {
        provisioner: Arc::new(FakeProgram {
            provider: provider.clone(),
            on_delete: prog_hook,
        }),
        ready: None,
    };

    let acme: ContextId = "acme".parse().expect("acme");
    let started = open_r10_daemon(
        &dir.path().join("prog-1.db"),
        provider.clone(),
        contexts_path.clone(),
        Some(program.clone()),
        311,
        "2026-11-28T11:00:00Z",
    );
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let failed = run_op(
        &daemon,
        &me,
        "prog-del-fail",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/prog-box", "force": true}),
        acme.clone(),
    )
    .await;
    assert_eq!(failed.result.expect("fail").state, TerminalKind::Failed);
    daemon.stop();
    let _ = started.thread.join();

    std::fs::remove_dir_all(&contexts_path).expect("rm blocker");
    std::fs::write(&contexts_path, staged_snapshot.lock().unwrap().as_str()).expect("restore");
    let started2 = open_r10_daemon(
        &dir.path().join("prog-2-empty.db"),
        provider,
        contexts_path.clone(),
        Some(program),
        312,
        "2026-11-28T11:05:00Z",
    );
    let daemon2 = started2.daemon.clone();
    let me2 = Principal::Daemon(daemon2.info().id);
    let retry = run_op(
        &daemon2,
        &me2,
        "prog-del-retry",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/prog-box", "force": true}),
        acme,
    )
    .await;
    assert_eq!(retry.result.expect("retry").state, TerminalKind::Succeeded);
    let after = std::fs::read_to_string(&contexts_path).expect("read after retry");
    assert!(!after.contains("prog-box") && !after.contains("pending_removals"));
    assert!(after.contains("r10/keep-prog"));
    daemon2.stop();
    let _ = started2.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_machine_contexts_fails_delete_and_reap_before_deleting_vm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    std::fs::write(&contexts_path, "{corrupt json").expect("write corrupt");

    let provider = Arc::new(R10Provider::default());
    let started = open_r10_daemon(
        &dir.path().join("corrupt.db"),
        provider.clone(),
        contexts_path.clone(),
        None,
        321,
        "2026-11-28T11:00:00Z",
    );
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let owner_daemon = daemon.info().id.to_string();
    provider.insert(R10Provider::make_res(
        "corrupt-vm",
        Some("ext-corrupt-vm"),
        MachineState::Stopped,
        BTreeMap::from([
            ("sw.managed".into(), "true".into()),
            ("sw.owner_daemon".into(), owner_daemon.clone()),
            ("sw.account_scope".into(), "acct_corrupt".into()),
            ("sw.lease_until".into(), "2026-11-28T10:30:00Z".into()),
            ("sw.reap_action".into(), "delete".into()),
        ]),
    ));

    let del_fail = run_op(
        &daemon,
        &me,
        "del-corrupt",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/corrupt-vm", "force": true}),
        ContextId::default(),
    )
    .await;
    assert_eq!(del_fail.result.expect("del").state, TerminalKind::Failed);
    if let Some(owner) = del_fail.owner {
        for _ in 0..50_000 {
            if let Some(read) = daemon.operation(owner).await.expect("owner")
                && matches!(read.record.state, OperationState::Settled(_))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0);

    let reap_fail = run_op(
        &daemon,
        &me,
        "reap-corrupt",
        sw_names::MACHINE_REAP_V1,
        json!({
            "machine": "local/corrupt-vm",
            "owner_daemon": owner_daemon,
            "lease_until": "2026-11-28T10:30:00Z",
            "reap_action": "delete",
            "account_scope": "acct_corrupt",
            "resource_generation": 1
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(reap_fail.result.expect("reap").state, TerminalKind::Failed);
    if let Some(owner) = reap_fail.owner {
        for _ in 0..50_000 {
            if let Some(read) = daemon.operation(owner).await.expect("owner")
                && matches!(read.record.state, OperationState::Settled(_))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0);

    std::fs::write(
        &contexts_path,
        r#"{"r10/corrupt-vm":"acme","res_corrupt-vm":"acme","ext-corrupt-vm":"acme","r10/keep-after-repair":"acme"}"#,
    )
    .expect("repair contexts");
    let del_ok = run_op(
        &daemon,
        &me,
        "del-after-repair",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "local/corrupt-vm", "force": true}),
        "acme".parse().expect("acme"),
    )
    .await;
    assert_eq!(
        del_ok.result.expect("del ok").state,
        TerminalKind::Succeeded
    );
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 1);
    let after = std::fs::read_to_string(&contexts_path).expect("read after repair");
    assert!(!after.contains("corrupt-vm") && after.contains("r10/keep-after-repair"));

    daemon.stop();
    let _ = started.thread.join();
}
