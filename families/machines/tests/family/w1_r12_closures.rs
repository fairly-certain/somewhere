//! Wave 1 R12 final closure tests for `families/machines`:
//! 1. Multi-instance same-kind isolation (`inst-a` and `inst-b`, both `kind = "boat"`, both
//!    hosting `"box"`): `inst-b`'s View row / `pending_removals` never authorize an inventory-less
//!    `Provisioning::Program` delete on `inst-a`; deleting `"box"` on `inst-a` purges `inst-a`
//!    aliases while preserving `inst-b`'s aliases and `boat/box -> beta`.
//! 2. `StartupIntentReconciler` (`Captures`-only without `Allocator`, no `forge.attempt` tag):
//!    abandons absent `Create`, reconciles `RestoreNew` via `Captures::reconcile` with exact
//!    `10:20` lease + `forge.context = "acme"` + `Lifecycle::adopt` + durable context binding,
//!    never falsely abandons when `Captures::reconcile` is `Unknown` and target exists in
//!    inventory, and skips `operation_id` in `skip_operations` (`recovery.interrupted`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope, ExportedCapture, Factory,
    ImportedCapture, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation,
    Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext,
    PageCoverage, Persistence, Platform, ProviderError, ProviderKind, ReapAction, Resource,
    ResourceGeneration, ResourceId, RestoreInto, Spec, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_family_machines::intent::{
    AllocationIntent, IntentResolution, IntentStore, PersistedIntentRequest,
};
use sw_family_machines::program::Program;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, Settings, StartupIntentReconcilerSlot,
    register_with_durability,
};
use sw_kernel::{
    ContextId, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture, KernelConfig,
    Observation, OperationId, Principal, ProviderClass, Receipt, RngIds, SchemaDoc, TerminalKind,
};

use crate::w1_r6_closures::{allow_all, default_settings, run_op};

#[derive(Clone, Default)]
struct BoatProvider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
    adopts: Arc<Mutex<Vec<String>>>,
    reconciled_captures: Arc<Mutex<Vec<CaptureRequest>>>,
    capture_unknown: Arc<Mutex<bool>>,
}

impl BoatProvider {
    fn make_res(name: &str, rid: &str, ext: &str, metadata: BTreeMap<String, String>) -> Resource {
        Resource {
            id: ResourceId(rid.to_owned()),
            name: name.to_owned(),
            external_id: Some(ext.to_owned()),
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

impl Inventory for BoatProvider {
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

impl Lifecycle for BoatProvider {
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
                    provider: "boat".into(),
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
        self.adopts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(resource.to_owned());
        Box::pin(async { Ok(()) })
    }
}

impl Allocator for BoatProvider {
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
        let mut map = self
            .resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let res = match plan.request {
            AllocationRequest::Create { name, metadata, .. } => {
                let n = name.unwrap_or_else(|| "vm".into());
                let r = Self::make_res(&n, &format!("res-{n}"), &format!("ext-{n}"), metadata);
                map.insert(n, r.clone());
                AllocationReceipt {
                    action: Action::CREATE,
                    resource: r,
                    repeated: false,
                    native: json!({}),
                }
            }
            AllocationRequest::Delete { id, generation } => {
                let removed = map
                    .iter()
                    .find(|(_, r)| r.id == id)
                    .map(|(k, _)| k.clone())
                    .and_then(|k| map.remove(&k));
                let mut r =
                    removed.unwrap_or_else(|| Self::make_res(&id.0, &id.0, "ext", BTreeMap::new()));
                r.generation = ResourceGeneration(generation.0 + 1);
                AllocationReceipt {
                    action: Action::DELETE,
                    resource: r,
                    repeated: false,
                    native: json!({}),
                }
            }
        };
        Box::pin(async move { Ok(res) })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "boat".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Captures for BoatProvider {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }
    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        _: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        unreachable!()
    }
    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        self.reconciled_captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        let force_unknown = *self
            .capture_unknown
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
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
            if force_unknown {
                return Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "boat".into(),
                        native: json!({"forced_unknown": true}),
                    },
                });
            }
            let Some(resource) = found else {
                return Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "boat".into(),
                        native: json!({}),
                    },
                });
            };
            let mut output = Map::new();
            output.insert(
                "resource".into(),
                serde_json::to_value(&resource).expect("resource json"),
            );
            Ok(Disposition::Completed {
                outcome: Receipt {
                    provider: "boat".into(),
                    output,
                    native: json!({}),
                    summary: "reconciled restore".into(),
                    resource_generation: Some(resource.generation.0),
                },
                observation: Observation {
                    provider: "boat".into(),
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

struct CountingProgram {
    delete_calls: Arc<AtomicUsize>,
    provider: Option<Arc<BoatProvider>>,
}

impl Provisioner for CountingProgram {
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
        if let Some(p) = &self.provider {
            p.resources
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(machine);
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
        let missing = self.provider.as_ref().is_some_and(|p| {
            !p.resources
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(machine)
        });
        Box::pin(async move { Ok(missing) })
    }
}

fn make_boat_instance(
    name: &str,
    provider: Arc<BoatProvider>,
    with_inventory: bool,
    with_allocator: bool,
    with_captures: bool,
) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("boat").expect("kind"),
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
    if with_allocator {
        inst.allocator = Some(provider.clone());
    }
    if with_captures {
        inst.captures = Some(provider);
    }
    inst
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_instance_same_kind_program_delete_and_purge_are_isolated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    let t0: Timestamp = "2026-11-28T11:00:00Z".parse().expect("t0");

    let prov_a = Arc::new(BoatProvider::default());
    let prov_b = Arc::new(BoatProvider::default());
    prov_b.insert(BoatProvider::make_res(
        "box",
        "res-b",
        "ext-b",
        BTreeMap::new(),
    ));

    // Phase 1: `inst-a` is an inventory-less Program; `inst-b` has `boat/box` in `machines` View
    // AND `inst-b::boat/box` in `pending_removals`.
    let prog_deletes = Arc::new(AtomicUsize::new(0));
    let mut composer = Composer::new();
    composer.instance(make_boat_instance(
        "inst-a",
        prov_a.clone(),
        false,
        false,
        false,
    ));
    composer.instance(make_boat_instance(
        "inst-b",
        prov_b.clone(),
        true,
        true,
        false,
    ));
    let mut settings: Settings = default_settings("inst-b");
    settings.programs.insert(
        InstanceId::new("inst-a").expect("id"),
        Program {
            provisioner: Arc::new(CountingProgram {
                delete_calls: prog_deletes.clone(),
                provider: None,
            }),
            ready: None,
        },
    );
    register_with_durability(
        &mut composer,
        &settings,
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let started = driver::open(
        &composer.compose(1).expect("compose"),
        Open {
            path: &dir.path().join("multi-1.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(501)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);
    let acme: ContextId = "acme".parse().expect("acme");
    let beta: ContextId = "beta".parse().expect("beta");

    // Populate `machines` View with `inst-b`'s `boat/box` (`res-b`, `ext-b`) and adopt into `beta`.
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "inv-b",
            sw_family_machines::INVENTORY,
            json!({"instance": "inst-b"}),
            ContextId::default()
        )
        .await
        .result
        .expect("inv")
        .state,
        TerminalKind::Succeeded
    );
    assert_eq!(
        run_op(
            &daemon,
            &me,
            "adopt-b",
            sw_family_machines::ADOPT,
            json!({"machine": "boat/box", "instance": "inst-b"}),
            beta.clone()
        )
        .await
        .result
        .expect("adopt")
        .state,
        TerminalKind::Succeeded
    );
    // Seed bindings for BOTH inst-a and inst-b, plus inst-b's pending_removals.
    std::fs::write(
        &contexts_path,
        serde_json::to_string(&json!({
            "bindings": {
                "instance:inst-a/box": "acme",
                "res-a": "acme",
                "ext-a": "acme",
                "instance:inst-b/box": "beta",
                "res-b": "beta",
                "ext-b": "beta",
                "boat/box": "beta"
            },
            "pending_removals": {
                "inst-b::boat/box": ["res-b", "ext-b"]
            }
        }))
        .unwrap(),
    )
    .expect("seed contexts");

    // Deleting `box` on inventory-less `inst-a` MUST fail closed (NOT use `inst-b`'s View row or
    // `inst-b`'s pending_removals!) and MUST NOT call `program.delete` or touch `inst-b`.
    let del_a_refused = run_op(
        &daemon,
        &me,
        "del-a-refused",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "boat/box", "instance": "inst-a", "force": true}),
        acme.clone(),
    )
    .await;
    assert_eq!(
        del_a_refused.result.expect("refused").state,
        TerminalKind::Failed
    );
    assert_eq!(
        prog_deletes.load(Ordering::SeqCst),
        0,
        "inst-b View row / pending_removals must NEVER authorize inst-a Program delete"
    );
    let untouched = std::fs::read_to_string(&contexts_path).expect("read untouched");
    assert!(
        untouched.contains("inst-b/box")
            && untouched.contains("res-b")
            && untouched.contains("ext-b")
            && untouched.contains("res-a"),
        "refused inst-a delete must leave all bindings intact: {untouched}"
    );
    daemon.stop();
    let _ = started.thread.join();

    // Phase 2: `inst-a` HAS its own authoritative inventory (`res-a`, `ext-a`).
    // Deleting `box` on `inst-a` purges `inst-a/box`, `res-a`, `ext-a` while preserving `inst-b`
    // (`inst-b/box`, `res-b`, `ext-b`, `boat/box -> beta`, and `inst-b::boat/box`)!
    prov_a.insert(BoatProvider::make_res(
        "box",
        "res-a",
        "ext-a",
        BTreeMap::new(),
    ));
    let mut c2 = Composer::new();
    c2.instance(make_boat_instance(
        "inst-a",
        prov_a.clone(),
        true,
        true,
        false,
    ));
    c2.instance(make_boat_instance(
        "inst-b",
        prov_b.clone(),
        true,
        true,
        false,
    ));
    register_with_durability(
        &mut c2,
        &default_settings("inst-b"),
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("reg2");
    let started2 = driver::open(
        &c2.compose(1).expect("comp2"),
        Open {
            path: &dir.path().join("multi-2.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(502)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open2");
    let d2 = started2.daemon.clone();
    let me2 = Principal::Daemon(d2.info().id);
    let del_a_ok = run_op(
        &d2,
        &me2,
        "del-a-ok",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "boat/box", "instance": "inst-a", "force": true}),
        acme,
    )
    .await;
    assert_eq!(
        del_a_ok.result.expect("del a ok").state,
        TerminalKind::Succeeded
    );

    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(&contexts_path).expect("read after"))
            .expect("json");
    let bindings = after.get("bindings").expect("bindings");
    assert!(bindings.get("instance:inst-a/box").is_none());
    assert!(bindings.get("res-a").is_none());
    assert!(bindings.get("ext-a").is_none());
    assert_eq!(
        bindings.get("instance:inst-b/box").and_then(Value::as_str),
        Some("beta")
    );
    assert_eq!(bindings.get("res-b").and_then(Value::as_str), Some("beta"));
    assert_eq!(bindings.get("ext-b").and_then(Value::as_str), Some("beta"));
    assert_eq!(
        bindings.get("boat/box").and_then(Value::as_str),
        Some("beta")
    );
    let pending = after.get("pending_removals").expect("pending");
    assert!(pending.get("inst-a::boat/box").is_none());
    assert!(pending.get("inst-b::boat/box").is_some());

    d2.stop();
    let _ = started2.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_reconciler_handles_captures_without_allocator_and_skips_interrupted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intents_dir = dir.path().join("allocation-intents");
    let contexts_path = dir.path().join("machine-contexts.json");
    let store = Arc::new(IntentStore::open(&intents_dir).expect("store"));
    let t0: Timestamp = "2026-11-28T10:05:00Z".parse().expect("t0");
    let lease_1020: Timestamp = "2026-11-28T10:20:00Z".parse().expect("10:20");

    // Provider has Captures + Lifecycle + Inventory, NO Allocator, and restored VM has NO
    // `forge.attempt` metadata tag!
    let provider = Arc::new(BoatProvider::default());
    provider.insert(BoatProvider::make_res(
        "restored-vm",
        "res-restored",
        "ext-restored",
        BTreeMap::new(),
    ));
    provider.insert(BoatProvider::make_res(
        "inconclusive-vm",
        "res-inc",
        "ext-inc",
        BTreeMap::new(),
    ));

    let inst_id = InstanceId::new("caponly").expect("id");
    let absent_create = AllocationIntent {
        attempt_key: "absent-create-key".into(),
        target_name: "never-made".into(),
        provider_instance: inst_id.clone(),
        created_at: t0,
        operation_id: OperationId::from_parts(t0, 1),
        restart: 0,
        fence: 1,
        request: Some(PersistedIntentRequest::Create {
            spec: Spec::default(),
            ttl_seconds: None,
        }),
        snapshot_recorded: true,
        effective_metadata: BTreeMap::from([("sw.attempt".into(), "absent-create-key".into())]),
        effective_lease_until: None,
        effective_reap_action: Some(ReapAction::Stop),
    };
    let restore_intent = AllocationIntent {
        attempt_key: "restore-1020-key".into(),
        target_name: "restored-vm".into(),
        provider_instance: inst_id.clone(),
        created_at: t0,
        operation_id: OperationId::from_parts(t0, 2),
        restart: 0,
        fence: 1,
        request: Some(PersistedIntentRequest::RestoreNew {
            capture: CaptureId("cap-r12".into()),
            spec: Spec::default(),
        }),
        snapshot_recorded: true,
        effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
        effective_lease_until: Some(lease_1020),
        effective_reap_action: Some(ReapAction::Delete),
    };
    let interrupted_op_id = OperationId::from_parts(t0, 3);
    let interrupted_intent = AllocationIntent {
        attempt_key: "interrupted-keep-key".into(),
        target_name: "inflight-vm".into(),
        provider_instance: inst_id.clone(),
        created_at: t0,
        operation_id: interrupted_op_id,
        restart: 0,
        fence: 1,
        request: Some(PersistedIntentRequest::RestoreNew {
            capture: CaptureId("cap-r12".into()),
            spec: Spec::default(),
        }),
        snapshot_recorded: true,
        effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
        effective_lease_until: Some(lease_1020),
        effective_reap_action: Some(ReapAction::Delete),
    };
    store.record(&absent_create).expect("rec create");
    store.record(&restore_intent).expect("rec restore");
    store.record(&interrupted_intent).expect("rec interrupted");

    let slot: StartupIntentReconcilerSlot = Arc::new(std::sync::OnceLock::new());
    let mut composer = Composer::new();
    composer.instance(make_boat_instance(
        "caponly",
        provider.clone(),
        true,
        false,
        true,
    ));
    register_with_durability(
        &mut composer,
        &default_settings("caponly"),
        &ContextOptions::default(),
        &DurabilityOptions {
            intents: Some(store.clone()),
            machine_contexts_path: Some(contexts_path.clone()),
            startup_reconciler: Some(slot.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let reconciler = slot.get().expect("startup reconciler populated").clone();
    let daemon_id = DaemonIdentity::alone(DaemonId::from_parts(t0, 9));
    let skip = BTreeSet::from([interrupted_op_id]);

    let resolutions = reconciler
        .reconcile_startup(&daemon_id, &skip)
        .await
        .expect("reconcile startup");
    assert_eq!(resolutions.len(), 3);
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::Abandoned { intent, .. } if intent.attempt_key == "absent-create-key"
    )));
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::Adopted { intent, adopted_via_lifecycle: true, .. }
            if intent.attempt_key == "restore-1020-key"
    )));
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::StillPending { intent, .. } if intent.attempt_key == "interrupted-keep-key"
    )));

    // Verify Captures::reconcile received the exact 10:20 lease and forge.context = acme!
    let caps = provider.reconciled_captures.lock().unwrap().clone();
    assert_eq!(caps.len(), 1);
    match &caps[0] {
        CaptureRequest::Restore {
            capture,
            into:
                RestoreInto::New {
                    name,
                    metadata,
                    reap_action,
                    lease_until,
                    ..
                },
        } => {
            assert_eq!(capture.0, "cap-r12");
            assert_eq!(name, "restored-vm");
            assert_eq!(metadata.get("sw.context").map(String::as_str), Some("acme"));
            assert_eq!(*lease_until, Some(lease_1020));
            assert_eq!(*reap_action, Some(ReapAction::Delete));
        }
        other => panic!("unexpected capture request: {other:?}"),
    }

    // Adopted via lifecycle, durable context persisted, absent/adopted intents removed, interrupted kept!
    assert_eq!(provider.adopts.lock().unwrap().as_slice(), &["restored-vm"]);
    let ctx_text = std::fs::read_to_string(&contexts_path).expect("contexts written");
    assert!(ctx_text.contains("instance:caponly/restored-vm") && ctx_text.contains("acme"));
    assert_eq!(store.get("absent-create-key").unwrap(), None);
    assert_eq!(store.get("restore-1020-key").unwrap(), None);
    assert!(store.get("interrupted-keep-key").unwrap().is_some());

    // Verify inconclusive Captures::reconcile (`Unknown`) NEVER falsely abandons a target present
    // in inventory without `forge.attempt`!
    *provider.capture_unknown.lock().unwrap() = true;
    let inc_intent = AllocationIntent {
        attempt_key: "inconclusive-restore-key".into(),
        target_name: "inconclusive-vm".into(),
        provider_instance: inst_id,
        created_at: t0,
        operation_id: OperationId::from_parts(t0, 4),
        restart: 0,
        fence: 1,
        request: Some(PersistedIntentRequest::RestoreNew {
            capture: CaptureId("cap-r12".into()),
            spec: Spec::default(),
        }),
        snapshot_recorded: true,
        effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
        effective_lease_until: Some(lease_1020),
        effective_reap_action: Some(ReapAction::Delete),
    };
    store.record(&inc_intent).expect("rec inc");
    let res2 = reconciler
        .reconcile_startup(&daemon_id, &skip)
        .await
        .expect("reconcile inc");
    assert!(res2.iter().any(|r| matches!(
        r,
        IntentResolution::StillPending { intent, .. } if intent.attempt_key == "inconclusive-restore-key"
    )));
    assert!(store.get("inconclusive-restore-key").unwrap().is_some());
}
