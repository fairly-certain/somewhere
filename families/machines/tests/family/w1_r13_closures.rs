//! Wave 1 R13 final closure tests for `families/machines`:
//! 1. Untagged target in complete inventory preserves the intent (`StillPending`) under SDK
//!    `Disposition::Absent` for BOTH `PersistedIntentRequest::RestoreNew` and pre-R12
//!    `request: None`, whereas a mismatched `forge.attempt` tag or absent machine abandons cleanly.
//! 2. `boat` (`id == kind == "boat"`) + `boat-forge-dev` (`kind == "boat"`):
//!    - Empty `bindings` map with ONLY `boat-forge-dev`'s View row refuses inventory-less
//!      `Provisioning::Program` delete on `boat` without calling `program.delete`.
//!    - Deleting `box` on `boat` removes `instance:boat/box`, `res-a`, `ext-a`, and
//!      `boat::boat/box` while preserving `instance:boat-forge-dev/box == "beta"`,
//!      `boat/box == "beta"`, `res-b == "beta"`, and `ext-b == "beta"`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope, ExportedCapture, Factory,
    ImportedCapture, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Isolation,
    Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext,
    PageCoverage, Persistence, Platform, ProviderError, ProviderKind, ReapAction, Resource,
    ResourceGeneration, ResourceId, Spec, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_family_machines::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, IntentProvider, IntentResolution, IntentStore,
    PersistedIntentRequest, reconcile_unsettled_intents,
};
use sw_family_machines::program::Program;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{ContextOptions, DurabilityOptions, Settings, register_with_durability};
use sw_kernel::{
    Budget, ContextId, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture,
    KernelConfig, Observation, OperationId, Principal, ProviderClass, RngIds, SchemaDoc,
    TerminalKind, ViewRequest,
};

use crate::w1_r6_closures::{allow_all, default_settings, run_op};

#[derive(Clone, Default)]
struct R13Provider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
}

impl R13Provider {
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

impl Inventory for R13Provider {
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

impl Lifecycle for R13Provider {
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
}

impl Allocator for R13Provider {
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
        let receipt = match plan.request {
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
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let key = at.key.as_str().to_owned();
        Box::pin(async move {
            Ok(Disposition::absent(
                Observation {
                    provider: "boat".into(),
                    native: json!({"lookup": "inventory"}),
                },
                format!("complete inventory lists no resource carrying sw.attempt={key}"),
            ))
        })
    }
}

impl Captures for R13Provider {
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
        at: &'a LookupContext,
        _: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let key = at.key.as_str().to_owned();
        Box::pin(async move {
            Ok(Disposition::absent(
                Observation {
                    provider: "boat".into(),
                    native: json!({"lookup": "inventory"}),
                },
                format!("complete inventory lists no restored resource carrying sw.attempt={key}"),
            ))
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

struct CountingNoInvProgram {
    delete_calls: Arc<AtomicUsize>,
}

impl Provisioner for CountingNoInvProgram {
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

fn make_boat_inst(
    id: &str,
    provider: Arc<R13Provider>,
    with_inventory: bool,
    with_allocator: bool,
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
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    if with_inventory {
        inst.inventory = Some(provider.clone());
    }
    inst.lifecycle = Some(provider.clone());
    if with_allocator {
        inst.allocator = Some(provider);
    }
    inst
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untagged_target_preserved_under_sdk_absent_and_pre_r12_format_while_mismatched_tag_abandons()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = IntentStore::open(dir.path().join("intents")).expect("store");
    let t0: Timestamp = "2026-11-28T10:05:00Z".parse().expect("t0");
    let lease_1020: Timestamp = "2026-11-28T10:20:00Z".parse().expect("10:20");
    let inst_id = InstanceId::new("exe").expect("id");

    let provider = Arc::new(R13Provider::default());
    // Untagged `box` exists in complete inventory (no `forge.attempt` metadata!).
    provider.insert(R13Provider::make_res(
        "box",
        "res-box",
        "ext-box",
        BTreeMap::new(),
    ));
    // `other-tag-box` carries a DIFFERENT attempt tag.
    provider.insert(R13Provider::make_res(
        "other-tag-box",
        "res-other",
        "ext-other",
        BTreeMap::from([(ATTEMPT_METADATA_KEY.into(), "different-attempt-key".into())]),
    ));

    // (1) New-format RestoreNew under SDK-style `Disposition::Absent`.
    store
        .record(&AllocationIntent {
            attempt_key: "sdk-absent-restore".into(),
            target_name: "box".into(),
            provider_instance: inst_id.clone(),
            created_at: t0,
            operation_id: OperationId::from_parts(t0, 1),
            restart: 0,
            fence: 1,
            request: Some(PersistedIntentRequest::RestoreNew {
                capture: CaptureId("cap-exe".into()),
                spec: Spec::default(),
            }),
            snapshot_recorded: true,
            effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
            effective_lease_until: Some(lease_1020),
            effective_reap_action: Some(ReapAction::Delete),
        })
        .expect("rec 1");

    // (2) Pre-R12 format (`request: None`, no `forge.attempt` in effective_metadata) under Absent.
    store
        .record(&AllocationIntent {
            attempt_key: "pre-r12-restore".into(),
            target_name: "box".into(),
            provider_instance: inst_id.clone(),
            created_at: t0,
            operation_id: OperationId::from_parts(t0, 2),
            restart: 0,
            fence: 1,
            request: None,
            snapshot_recorded: true,
            effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
            effective_lease_until: Some(lease_1020),
            effective_reap_action: Some(ReapAction::Delete),
        })
        .expect("rec 2");

    // (3) Contrast: target exists with DIFFERENT `forge.attempt` -> Abandoned.
    store
        .record(&AllocationIntent {
            attempt_key: "mismatched-tag-key".into(),
            target_name: "other-tag-box".into(),
            provider_instance: inst_id.clone(),
            created_at: t0,
            operation_id: OperationId::from_parts(t0, 3),
            restart: 0,
            fence: 1,
            request: Some(PersistedIntentRequest::RestoreNew {
                capture: CaptureId("cap-exe".into()),
                spec: Spec::default(),
            }),
            snapshot_recorded: true,
            effective_metadata: BTreeMap::new(),
            effective_lease_until: Some(lease_1020),
            effective_reap_action: Some(ReapAction::Delete),
        })
        .expect("rec 3");

    // (4) Contrast: target absent from inventory -> Abandoned.
    store
        .record(&AllocationIntent {
            attempt_key: "truly-absent-key".into(),
            target_name: "gone-box".into(),
            provider_instance: inst_id.clone(),
            created_at: t0,
            operation_id: OperationId::from_parts(t0, 4),
            restart: 0,
            fence: 1,
            request: Some(PersistedIntentRequest::RestoreNew {
                capture: CaptureId("cap-exe".into()),
                spec: Spec::default(),
            }),
            snapshot_recorded: true,
            effective_metadata: BTreeMap::new(),
            effective_lease_until: Some(lease_1020),
            effective_reap_action: Some(ReapAction::Delete),
        })
        .expect("rec 4");

    let providers = BTreeMap::from([(
        inst_id,
        IntentProvider {
            inventory: provider.clone(),
            allocator: Some(provider.clone()),
            captures: Some(provider.clone()),
            lifecycle: Some(provider),
            record_context: None,
        },
    )]);
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(t0, 1));
    let resolutions = reconcile_unsettled_intents(&store, &providers, &daemon)
        .await
        .expect("reconcile");
    assert_eq!(resolutions.len(), 4);

    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::StillPending { intent, .. } if intent.attempt_key == "sdk-absent-restore"
    )));
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::StillPending { intent, .. } if intent.attempt_key == "pre-r12-restore"
    )));
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::Abandoned { intent, .. } if intent.attempt_key == "mismatched-tag-key"
    )));
    assert!(resolutions.iter().any(|r| matches!(
        r,
        IntentResolution::Abandoned { intent, .. } if intent.attempt_key == "truly-absent-key"
    )));

    // Both untagged-target intents remain on disk with their exact 10:20 lease!
    assert_eq!(
        store
            .get("sdk-absent-restore")
            .unwrap()
            .expect("preserved")
            .effective_lease_until,
        Some(lease_1020)
    );
    assert_eq!(
        store
            .get("pre-r12-restore")
            .unwrap()
            .expect("preserved")
            .effective_lease_until,
        Some(lease_1020)
    );
    assert_eq!(store.get("mismatched-tag-key").unwrap(), None);
    assert_eq!(store.get("truly-absent-key").unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boat_and_boat_forge_dev_same_kind_namespace_and_empty_bindings_sibling_view_refusal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    let t0: Timestamp = "2026-11-28T11:00:00Z".parse().expect("t0");

    let prov_boat = Arc::new(R13Provider::default());
    let prov_dev = Arc::new(R13Provider::default());
    prov_dev.insert(R13Provider::make_res(
        "box",
        "res-b",
        "ext-b",
        BTreeMap::new(),
    ));

    // Phase 1: Empty `bindings` map on disk (`{}`), ONLY `boat-forge-dev` has a View row for
    // `boat/box`; inventory-less `Program` delete of `box` on `boat` MUST refuse!
    let prog_deletes = Arc::new(AtomicUsize::new(0));
    let mut c1 = Composer::new();
    c1.instance(make_boat_inst("boat", prov_boat.clone(), false, false));
    c1.instance(make_boat_inst(
        "boat-forge-dev",
        prov_dev.clone(),
        true,
        true,
    ));
    let mut settings: Settings = default_settings("boat-forge-dev");
    settings.programs.insert(
        InstanceId::new("boat").expect("id"),
        Program {
            provisioner: Arc::new(CountingNoInvProgram {
                delete_calls: prog_deletes.clone(),
            }),
            ready: None,
        },
    );
    register_with_durability(
        &mut c1,
        &settings,
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("reg1");
    let s1 = driver::open(
        &c1.compose(1).expect("comp1"),
        Open {
            path: &dir.path().join("boat-1.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(601)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open1");
    let d1 = s1.daemon.clone();
    let me1 = Principal::Daemon(d1.info().id);
    assert_eq!(
        run_op(
            &d1,
            &me1,
            "inv-boat-dev",
            sw_family_machines::INVENTORY,
            json!({"instance": "boat-forge-dev"}),
            ContextId::default()
        )
        .await
        .result
        .expect("inv")
        .state,
        TerminalKind::Succeeded
    );
    // Explicitly ensure `machine-contexts.json` has EMPTY bindings!
    std::fs::write(&contexts_path, r#"{"bindings":{}}"#).expect("write empty bindings");
    let del_refused = run_op(
        &d1,
        &me1,
        "del-boat-empty-bindings",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "boat/box", "instance": "boat", "force": true}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        del_refused.result.expect("refused").state,
        TerminalKind::Failed,
        "empty bindings with only sibling View row must refuse inventory-less Program delete"
    );
    assert_eq!(prog_deletes.load(Ordering::SeqCst), 0);
    d1.stop();
    let _ = s1.thread.join();

    // Phase 2: `boat` (`id == kind == "boat"`, context `acme`) and `boat-forge-dev` (`kind == "boat"`,
    // context `beta`) both exist with distinct per-instance `instance:` bindings. Deleting `box`
    // on `boat` MUST purge `instance:boat/box`, `res-a`, `ext-a`, `boat::boat/box` while keeping
    // `instance:boat-forge-dev/box == "beta"`, `boat/box == "beta"`, `res-b`, and `ext-b`!
    prov_boat.insert(R13Provider::make_res(
        "box",
        "res-a",
        "ext-a",
        BTreeMap::new(),
    ));
    std::fs::write(
        &contexts_path,
        serde_json::to_string(&json!({
            "bindings": {
                "instance:boat/box": "acme",
                "res-a": "acme",
                "ext-a": "acme",
                "instance:boat-forge-dev/box": "beta",
                "res-b": "beta",
                "ext-b": "beta",
                "boat/box": "acme"
            },
            "pending_removals": {
                "boat::boat/box": ["res-a", "ext-a"],
                "boat-forge-dev::boat/box": ["res-b", "ext-b"]
            }
        }))
        .unwrap(),
    )
    .expect("seed phase 2");

    let mut c2 = Composer::new();
    c2.instance(make_boat_inst("boat", prov_boat.clone(), true, true));
    c2.instance(make_boat_inst(
        "boat-forge-dev",
        prov_dev.clone(),
        true,
        true,
    ));
    register_with_durability(
        &mut c2,
        &default_settings("boat-forge-dev"),
        &ContextOptions::default(),
        &DurabilityOptions {
            machine_contexts_path: Some(contexts_path.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("reg2");
    let s2 = driver::open(
        &c2.compose(1).expect("comp2"),
        Open {
            path: &dir.path().join("boat-2.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(602)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open2");
    let d2 = s2.daemon.clone();
    let me2 = Principal::Daemon(d2.info().id);
    let del_boat = run_op(
        &d2,
        &me2,
        "del-boat-ok",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "boat/box", "instance": "boat", "force": true}),
        "acme".parse().expect("acme"),
    )
    .await;
    assert_eq!(
        del_boat.result.expect("del boat").state,
        TerminalKind::Succeeded
    );

    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(&contexts_path).expect("read after"))
            .expect("json");
    let bindings = after.get("bindings").expect("bindings");
    assert!(bindings.get("instance:boat/box").is_none());
    assert!(bindings.get("res-a").is_none());
    assert!(bindings.get("ext-a").is_none());
    assert_eq!(
        bindings
            .get("instance:boat-forge-dev/box")
            .and_then(Value::as_str),
        Some("beta")
    );
    assert_eq!(
        bindings.get("boat/box").and_then(Value::as_str),
        Some("beta"),
        "surviving boat-forge-dev sibling must keep boat/box -> beta even when deleting boat/box on instance `boat`"
    );
    assert_eq!(bindings.get("res-b").and_then(Value::as_str), Some("beta"));
    assert_eq!(bindings.get("ext-b").and_then(Value::as_str), Some("beta"));
    let pending = after.get("pending_removals").expect("pending");
    assert!(pending.get("boat::boat/box").is_none());
    assert!(pending.get("boat-forge-dev::boat/box").is_some());

    d2.stop();
    let _ = s2.thread.join();
}

#[derive(Clone, Default)]
struct StageCrashProvider {
    inner: R13Provider,
    alloc_apply_calls: Arc<AtomicUsize>,
    capture_apply_calls: Arc<AtomicUsize>,
}

impl Inventory for StageCrashProvider {
    fn observe<'a>(
        &'a self,
        query: InventoryQuery,
    ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
        self.inner.observe(query)
    }
}

impl Lifecycle for StageCrashProvider {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        req: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        self.inner.transition(op, req)
    }
    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        req: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Lifecycle::reconcile(&self.inner, at, req)
    }
}

impl Allocator for StageCrashProvider {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Allocator::plan(&self.inner, request)
    }
    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        self.alloc_apply_calls.fetch_add(1, Ordering::SeqCst);
        if let AllocationRequest::Create { name, .. } = plan.request {
            let n = name.unwrap_or_else(|| "box".into());
            // Provider creates the target machine WITHOUT `forge.attempt` metadata, then loses
            // the response (OutcomeUnknown).
            self.inner.insert(R13Provider::make_res(
                &n,
                &format!("res-{n}"),
                &format!("ext-{n}"),
                BTreeMap::new(),
            ));
        }
        let operation = op.attempt.operation;
        Box::pin(async move {
            Err(ProviderError::OutcomeUnknown {
                action: Action::CREATE,
                operation,
                cause: "create response lost after untagged target created".into(),
            })
        })
    }
    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        req: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Allocator::reconcile(&self.inner, at, req)
    }
}

impl Captures for StageCrashProvider {
    fn plan(&self, req: &CaptureRequest) -> Result<(), ProviderError> {
        Captures::plan(&self.inner, req)
    }
    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        req: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        self.capture_apply_calls.fetch_add(1, Ordering::SeqCst);
        if let CaptureRequest::Restore {
            into: sw_compute::RestoreInto::New { name, .. },
            ..
        } = req
        {
            self.inner.insert(R13Provider::make_res(
                &name,
                &format!("res-{name}"),
                &format!("ext-{name}"),
                BTreeMap::new(),
            ));
        }
        let operation = op.attempt.operation;
        Box::pin(async move {
            Err(ProviderError::OutcomeUnknown {
                action: Action::RESTORE,
                operation,
                cause: "restore response lost after untagged target created".into(),
            })
        })
    }
    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        req: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Captures::reconcile(&self.inner, at, req)
    }
    fn sealed(&self, v: &Value) -> Option<CaptureId> {
        self.inner.sealed(v)
    }
    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        v: &'a Value,
        p: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        self.inner.export(op, v, p)
    }
    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        p: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        self.inner.import(op, p)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_interrupted_stage_preserves_untagged_target_as_outcome_unknown_without_replay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intents_dir = dir.path().join("intents");
    let t0: Timestamp = "2026-11-28T11:30:00Z".parse().expect("t0");
    let prov = Arc::new(StageCrashProvider::default());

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
    let mut inst = Instance::new(InstanceId::new("boat").expect("id"), &factory);
    inst.inventory = Some(prov.clone());
    inst.lifecycle = Some(prov.clone());
    inst.allocator = Some(prov.clone());
    inst.captures = Some(prov.clone());

    let store = Arc::new(IntentStore::open(&intents_dir).expect("open store"));
    let mut composer = Composer::new();
    composer.instance(inst);
    register_with_durability(
        &mut composer,
        &default_settings("boat"),
        &ContextOptions::default(),
        &DurabilityOptions {
            intents: Some(store.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let started = driver::open(
        &composer.compose(1).expect("compose"),
        Open {
            path: &dir.path().join("stage-r14.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(614)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1) Create path: Allocator::apply creates untagged `box` and returns OutcomeUnknown;
    //    Allocator::reconcile returns SDK `Disposition::Absent`. Kernel MUST settle OutcomeUnknown
    //    (NOT replay effect / NOT fail SW_MACHINE_EXISTS) and keep `<attempt_key>.json`!
    let create_rec = run_op(
        &daemon,
        &me,
        "stage-create-untagged",
        "machine.stage.machine.v1",
        json!({"operation": "create", "machine": "box", "instance": "boat"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        create_rec.result.expect("create result").state,
        TerminalKind::OutcomeUnknown,
        "untagged target under SDK Absent must settle OutcomeUnknown, never replay to Failed"
    );
    assert_eq!(
        prov.alloc_apply_calls.load(Ordering::SeqCst),
        1,
        "kernel must NOT replay StageHandler::effect when untagged target exists"
    );

    // 2) RestoreNew path: Captures::apply creates untagged `restored-box` and returns
    //    OutcomeUnknown; Captures::reconcile returns SDK `Disposition::Absent`.
    let restore_rec = run_op(
        &daemon,
        &me,
        "stage-restore-untagged",
        "machine.stage.machine.v1",
        json!({"operation": "create", "machine": "restored-box", "instance": "boat", "from": "cap-r14"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        restore_rec.result.expect("restore result").state,
        TerminalKind::OutcomeUnknown,
        "untagged restored target under SDK Absent must settle OutcomeUnknown, never replay"
    );
    assert_eq!(
        prov.capture_apply_calls.load(Ordering::SeqCst),
        1,
        "kernel must NOT replay Captures::apply when untagged restored target exists"
    );

    let unsettled = store.list_unsettled().expect("list unsettled");
    assert_eq!(
        unsettled.len(),
        2,
        "both create and restore attempt intent files must remain intact on disk: {unsettled:?}"
    );
    assert!(
        unsettled
            .iter()
            .any(|i| i.target_name == "box" && i.operation_id == create_rec.id),
        "create attempt intent file must remain intact on disk: {unsettled:?}"
    );
    assert!(
        unsettled
            .iter()
            .any(|i| i.target_name == "restored-box" && i.operation_id == restore_rec.id),
        "restore attempt intent file must remain intact on disk: {unsettled:?}"
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r12_legacy_bindings_migrate_and_preserve_boat_and_boat_forge_dev_contexts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    // Explicit pre-R13 / R12-format file on disk (unprefixed `<instance>/<bare_name>`).
    std::fs::write(
        &contexts_path,
        serde_json::to_string(&json!({
            "boat-forge-dev/box": "beta",
            "boat/box": "acme"
        }))
        .unwrap(),
    )
    .expect("seed r12 fixture");

    let t0: Timestamp = "2026-11-28T11:45:00Z".parse().expect("t0");
    let prov_boat = Arc::new(R13Provider::default());
    let prov_dev = Arc::new(R13Provider::default());
    prov_boat.insert(R13Provider::make_res(
        "box",
        "res-a",
        "ext-a",
        BTreeMap::new(),
    ));
    prov_dev.insert(R13Provider::make_res(
        "box",
        "res-b",
        "ext-b",
        BTreeMap::new(),
    ));

    let mut composer = Composer::new();
    composer.instance(make_boat_inst("boat", prov_boat.clone(), true, true));
    composer.instance(make_boat_inst(
        "boat-forge-dev",
        prov_dev.clone(),
        true,
        true,
    ));
    register_with_durability(
        &mut composer,
        &default_settings("boat-forge-dev"),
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
            path: &dir.path().join("r12-migrate.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(615)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Observe both instances so `enrich_machine_context` resolves each row against the R12 fixture.
    for (key, inst) in [("inv-dev", "boat-forge-dev"), ("inv-boat", "boat")] {
        assert_eq!(
            run_op(
                &daemon,
                &me,
                key,
                sw_family_machines::INVENTORY,
                json!({"instance": inst}),
                ContextId::default(),
            )
            .await
            .result
            .expect("inv")
            .state,
            TerminalKind::Succeeded
        );
    }

    let view_page = daemon
        .view(ViewRequest {
            view: sw_family_machines::VIEW.into(),
            context: ContextId::default(),
            budget: Budget {
                rows: Some(64),
                bytes: None,
            },
            ..ViewRequest::default()
        })
        .await
        .expect("machines view");
    let dev_row = view_page
        .rows
        .iter()
        .map(|r| r.get("current").unwrap_or(r))
        .find(|cur| {
            cur.get("provider_instance").and_then(Value::as_str) == Some("boat-forge-dev")
                && cur.get("machine").and_then(Value::as_str) == Some("boat-forge-dev/box")
        })
        .expect("boat-forge-dev/box row present");
    assert_eq!(
        dev_row.get("context").and_then(Value::as_str),
        Some("beta"),
        "boat-forge-dev/box must resolve to context beta after R12 migration: {dev_row:?}"
    );
    let boat_row = view_page
        .rows
        .iter()
        .map(|r| r.get("current").unwrap_or(r))
        .find(|cur| {
            cur.get("provider_instance").and_then(Value::as_str) == Some("boat")
                && cur.get("machine").and_then(Value::as_str) == Some("boat/box")
        })
        .expect("boat/box row present");
    assert_eq!(
        boat_row.get("context").and_then(Value::as_str),
        Some("acme"),
        "boat/box must resolve to context acme after R12 migration: {boat_row:?}"
    );

    // Deleting `box` on `boat` must leave `instance:boat-forge-dev/box == "beta"` and
    // `boat/box == "beta"` while removing `instance:boat/box` and legacy `boat-forge-dev/box`.
    let del = run_op(
        &daemon,
        &me,
        "del-r12-boat-box",
        sw_names::MACHINE_DELETE_V1,
        json!({"machine": "boat/box", "instance": "boat", "force": true}),
        "acme".parse().expect("acme"),
    )
    .await;
    assert_eq!(del.result.expect("del").state, TerminalKind::Succeeded);

    let after: Value =
        serde_json::from_str(&std::fs::read_to_string(&contexts_path).expect("read after"))
            .expect("json");
    let bindings = after.get("bindings").expect("bindings");
    assert!(bindings.get("instance:boat/box").is_none());
    assert!(bindings.get("boat-forge-dev/box").is_none());
    assert_eq!(
        bindings
            .get("instance:boat-forge-dev/box")
            .and_then(Value::as_str),
        Some("beta")
    );
    assert_eq!(
        bindings.get("boat/box").and_then(Value::as_str),
        Some("beta")
    );

    daemon.stop();
    let _ = started.thread.join();
}
