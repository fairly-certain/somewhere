//! Wave 1 R15 final closure tests for `families/machines`:
//! 1. Partial inventory page (`!page.complete()`) containing an untagged target still preserves
//!    interrupted `Create` and `RestoreNew` `machine.stage.machine.v1` operations as
//!    `TerminalKind::OutcomeUnknown` (zero replay, intent files intact on disk) under SDK
//!    `Disposition::Absent`.
//! 2. `enrich_machine_context` reloads `machine-contexts.json` from disk under lock before
//!    normalizing/persisting, so post-registration out-of-band disk edits survive alongside
//!    R12 key migration.
//! 3. Three-instance same-kind (`boat`, `dev`, `qa`) `normalize_legacy_instance_keys` never
//!    backfills a sibling's context onto `instance:boat/box` on either current-format or
//!    mixed-legacy files when a sibling already accounts for `<kind>/<bare>`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, Allocation, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator,
    AttemptKey, CaptureId, CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope,
    ExportedCapture, Factory, ImportedCapture, Instance, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Isolation, Lifecycle, LifecycleAction, LookupContext, MachineState,
    ManualClock, OperationContext, PageCoverage, Persistence, Platform, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, RestoreInto, TransitionReceipt,
    TransitionRequest,
};
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_family_machines::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, IntentStore, PersistedIntentRequest,
};
use sw_family_machines::{ContextOptions, DurabilityOptions, register_with_durability};
use sw_kernel::{
    Budget, CapabilityName, ContextId, CoverageStatus, DaemonId, DaemonIdentity, Disposition,
    Effect, EffectCall, EffectFuture, IntentKey, KernelConfig, Observation, OperationId, Principal,
    ProviderClass, RestartCount, RngIds, SchemaDoc, TerminalKind, ViewRequest,
};

use crate::w1_r6_closures::{allow_all, default_settings, run_op};

#[derive(Clone, Default)]
struct R15Provider {
    resources: Arc<Mutex<BTreeMap<String, Resource>>>,
    partial_inventory: Arc<AtomicBool>,
    partial_observes: Arc<AtomicUsize>,
    preserve_restore_metadata: Arc<AtomicBool>,
    adopts: Arc<Mutex<Vec<String>>>,
    alloc_apply_calls: Arc<AtomicUsize>,
    capture_apply_calls: Arc<AtomicUsize>,
}

impl R15Provider {
    fn make_res(name: &str, rid: &str, ext: &str) -> Resource {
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
            metadata: BTreeMap::new(),
        }
    }

    fn insert(&self, res: Resource) {
        self.resources
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(res.name.clone(), res);
    }
}

impl Inventory for R15Provider {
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
        let complete = !self.partial_inventory.load(Ordering::SeqCst);
        if !complete {
            self.partial_observes.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async move {
            Ok(InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete,
                    detail: None,
                }],
                etag: None,
                not_modified: false,
            })
        })
    }
}

impl Lifecycle for R15Provider {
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
        name: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        self.adopts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(name.to_owned());
        Box::pin(async { Ok(()) })
    }
}

impl Allocator for R15Provider {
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
        self.alloc_apply_calls.fetch_add(1, Ordering::SeqCst);
        if let AllocationRequest::Create { name, .. } = plan.request {
            let n = name.unwrap_or_else(|| "box".into());
            self.insert(Self::make_res(&n, &format!("res-{n}"), &format!("ext-{n}")));
        }
        // Subsequent reconciliation inventory observe returns a partial (`!complete`) page.
        self.partial_inventory.store(true, Ordering::SeqCst);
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
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let key = at.key.as_str().to_owned();
        Box::pin(async move {
            Ok(Disposition::absent(
                Observation {
                    provider: "boat".into(),
                    native: json!({"lookup": "inventory"}),
                },
                format!("inventory lists no resource carrying sw.attempt={key}"),
            ))
        })
    }
}

impl Captures for R15Provider {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        req: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        self.capture_apply_calls.fetch_add(1, Ordering::SeqCst);
        if let CaptureRequest::Restore {
            into: RestoreInto::New { name, metadata, .. },
            ..
        } = req
        {
            let mut res = Self::make_res(&name, &format!("res-{name}"), &format!("ext-{name}"));
            if self.preserve_restore_metadata.load(Ordering::SeqCst) {
                res.metadata = metadata;
            }
            self.insert(res);
        }
        // Subsequent reconciliation inventory observe returns a partial (`!complete`) page.
        self.partial_inventory.store(true, Ordering::SeqCst);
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
        _: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let key = at.key.as_str().to_owned();
        Box::pin(async move {
            Ok(Disposition::absent(
                Observation {
                    provider: "boat".into(),
                    native: json!({"lookup": "inventory"}),
                },
                format!("inventory lists no restored resource carrying sw.attempt={key}"),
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

fn make_boat_instance(id: &str, prov: Arc<R15Provider>) -> Instance {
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
    inst.inventory = Some(prov.clone());
    inst.lifecycle = Some(prov.clone());
    inst.allocator = Some(prov.clone());
    inst.captures = Some(prov);
    inst
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kernel_interrupted_stage_partial_inventory_preserves_untagged_target_without_replay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intents_dir = dir.path().join("intents");
    let t0: Timestamp = "2026-11-28T12:00:00Z".parse().expect("t0");
    let prov = Arc::new(R15Provider::default());
    let store = Arc::new(IntentStore::open(&intents_dir).expect("open store"));
    let mut composer = Composer::new();
    composer.instance(make_boat_instance("boat", prov.clone()));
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
            path: &dir.path().join("partial-stage.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(715)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    let create_rec = run_op(
        &daemon,
        &me,
        "partial-create-untagged",
        "machine.stage.machine.v1",
        json!({"operation": "create", "machine": "box", "instance": "boat"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        create_rec.result.expect("create result").state,
        TerminalKind::OutcomeUnknown,
        "partial inventory containing untagged box must settle OutcomeUnknown, never replay"
    );
    assert_eq!(prov.alloc_apply_calls.load(Ordering::SeqCst), 1);
    assert!(
        prov.partial_observes.load(Ordering::SeqCst) >= 1,
        "reconcile must have observed a partial (!complete) inventory page for create"
    );

    // Reset completeness so restore's preflight passes, then Captures::apply flips partial=true.
    prov.partial_inventory.store(false, Ordering::SeqCst);
    let restore_rec = run_op(
        &daemon,
        &me,
        "partial-restore-untagged",
        "machine.stage.machine.v1",
        json!({"operation": "create", "machine": "restored-box", "instance": "boat", "from": "cap-r15"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        restore_rec.result.expect("restore result").state,
        TerminalKind::OutcomeUnknown,
        "partial inventory containing untagged restored-box must settle OutcomeUnknown, never replay"
    );
    assert_eq!(prov.capture_apply_calls.load(Ordering::SeqCst), 1);
    assert!(
        prov.partial_observes.load(Ordering::SeqCst) >= 2,
        "reconcile must have observed a partial (!complete) inventory page for restore"
    );

    let unsettled = store.list_unsettled().expect("list unsettled");
    assert_eq!(
        unsettled.len(),
        2,
        "both attempt intents must remain intact on disk under partial inventory: {unsettled:?}"
    );
    assert!(
        unsettled
            .iter()
            .any(|i| i.target_name == "box" && i.operation_id == create_rec.id)
    );
    assert!(
        unsettled
            .iter()
            .any(|i| i.target_name == "restored-box" && i.operation_id == restore_rec.id)
    );

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrich_machine_context_reloads_post_registration_disk_edit_without_clobbering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let contexts_path = dir.path().join("data/machine-contexts.json");
    std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
    // Initial R12 fixture at registration time.
    std::fs::write(
        &contexts_path,
        serde_json::to_string(&json!({
            "boat-forge-dev/box": "beta",
            "boat/box": "acme"
        }))
        .unwrap(),
    )
    .expect("seed r12 fixture");

    let t0: Timestamp = "2026-11-28T12:15:00Z".parse().expect("t0");
    let prov_boat = Arc::new(R15Provider::default());
    let prov_dev = Arc::new(R15Provider::default());
    prov_boat.insert(R15Provider::make_res("box", "res-a", "ext-a"));
    prov_dev.insert(R15Provider::make_res("box", "res-b", "ext-b"));

    let mut composer = Composer::new();
    composer.instance(make_boat_instance("boat", prov_boat.clone()));
    composer.instance(make_boat_instance("boat-forge-dev", prov_dev.clone()));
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
            path: &dir.path().join("reload-edit.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(716)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // Out-of-band edit to `machine-contexts.json` AFTER registration and BEFORE first
    // `inventory.observe.v1` (`enrich_machine_context`)!
    std::fs::write(
        &contexts_path,
        serde_json::to_string(&json!({
            "boat-forge-dev/box": "beta",
            "boat/box": "omega",
            "instance:boat-forge-dev/extra": "delta"
        }))
        .unwrap(),
    )
    .expect("post-registration disk edit");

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

    let page = daemon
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
        .expect("view");
    let find_ctx = |inst: &str| {
        page.rows
            .iter()
            .map(|r| r.get("current").unwrap_or(r))
            .find(|cur| {
                cur.get("provider_instance").and_then(Value::as_str) == Some(inst)
                    && cur.get("machine").and_then(Value::as_str)
                        == Some(format!("{inst}/box").as_str())
            })
            .and_then(|cur| cur.get("context").and_then(Value::as_str))
            .map(str::to_owned)
    };
    assert_eq!(find_ctx("boat-forge-dev").as_deref(), Some("beta"));
    assert_eq!(
        find_ctx("boat").as_deref(),
        Some("omega"),
        "post-registration disk edit updating boat/box -> omega must take effect"
    );

    let on_disk: Value =
        serde_json::from_str(&std::fs::read_to_string(&contexts_path).expect("read disk"))
            .expect("json");
    let bindings = on_disk.get("bindings").expect("bindings");
    assert_eq!(
        bindings
            .get("instance:boat-forge-dev/extra")
            .and_then(Value::as_str),
        Some("delta"),
        "post-registration disk edit must NOT be clobbered by stale startup cache"
    );
    assert_eq!(
        bindings
            .get("instance:boat-forge-dev/box")
            .and_then(Value::as_str),
        Some("beta")
    );
    assert_eq!(
        bindings.get("instance:boat/box").and_then(Value::as_str),
        Some("omega")
    );
    assert!(bindings.get("boat-forge-dev/box").is_none());

    daemon.stop();
    let _ = started.thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_instance_same_kind_never_backfills_sibling_context_onto_untagged_boat() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-11-28T12:30:00Z".parse().expect("t0");

    for (case_name, fixture, seed) in [
        (
            "current-format",
            json!({
                "bindings": {
                    "instance:dev/box": "beta",
                    "instance:qa/box": "gamma",
                    "boat/box": "gamma"
                }
            }),
            717u64,
        ),
        (
            "mixed-legacy",
            json!({
                "dev/box": "beta",
                "qa/box": "gamma",
                "boat/box": "gamma"
            }),
            718u64,
        ),
    ] {
        let contexts_path = dir
            .path()
            .join(format!("{case_name}/machine-contexts.json"));
        std::fs::create_dir_all(contexts_path.parent().unwrap()).expect("mkdir");
        std::fs::write(&contexts_path, serde_json::to_string(&fixture).unwrap())
            .expect("seed fixture");

        let prov_boat = Arc::new(R15Provider::default());
        let prov_dev = Arc::new(R15Provider::default());
        let prov_qa = Arc::new(R15Provider::default());
        prov_boat.insert(R15Provider::make_res("box", "res-boat", "ext-boat"));
        prov_dev.insert(R15Provider::make_res("box", "res-dev", "ext-dev"));
        prov_qa.insert(R15Provider::make_res("box", "res-qa", "ext-qa"));

        let mut composer = Composer::new();
        composer.instance(make_boat_instance("boat", prov_boat));
        composer.instance(make_boat_instance("dev", prov_dev));
        composer.instance(make_boat_instance("qa", prov_qa));
        register_with_durability(
            &mut composer,
            &default_settings("dev"),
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
                path: &dir.path().join(format!("{case_name}.db")),
                policy: allow_all(),
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(seed)),
                clock: Arc::new(ManualClock::new(t0)),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        let daemon = started.daemon.clone();
        let me = Principal::Daemon(daemon.info().id);

        for inst in ["dev", "qa", "boat"] {
            assert_eq!(
                run_op(
                    &daemon,
                    &me,
                    &format!("inv-{case_name}-{inst}"),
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

        let page = daemon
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
            .expect("view");
        let find_row = |inst: &str| {
            page.rows
                .iter()
                .map(|r| r.get("current").unwrap_or(r))
                .find(|cur| {
                    cur.get("provider_instance").and_then(Value::as_str) == Some(inst)
                        && cur.get("machine").and_then(Value::as_str)
                            == Some(format!("{inst}/box").as_str())
                })
        };
        let dev_row = find_row("dev").expect("dev row must exist in view");
        let qa_row = find_row("qa").expect("qa row must exist in view");
        let boat_row = find_row("boat").expect("boat row must exist in view");
        assert_eq!(
            dev_row.get("context").and_then(Value::as_str),
            Some("beta"),
            "{case_name}: dev"
        );
        assert_eq!(
            qa_row.get("context").and_then(Value::as_str),
            Some("gamma"),
            "{case_name}: qa"
        );
        assert_eq!(
            boat_row.get("context"),
            None,
            "{case_name}: untagged boat/box must NOT inherit qa's gamma context"
        );

        let on_disk: Value =
            serde_json::from_str(&std::fs::read_to_string(&contexts_path).expect("read disk"))
                .expect("json");
        let bindings = on_disk.get("bindings").unwrap_or(&on_disk);
        assert!(
            bindings.get("instance:boat/box").is_none(),
            "{case_name}: instance:boat/box must NOT be fabricated: {bindings}"
        );
        assert_eq!(
            bindings.get("instance:dev/box").and_then(Value::as_str),
            Some("beta")
        );
        assert_eq!(
            bindings.get("instance:qa/box").and_then(Value::as_str),
            Some("gamma")
        );
        assert!(bindings.get("dev/box").is_none());
        assert!(bindings.get("qa/box").is_none());

        daemon.stop();
        let _ = started.thread.join();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tagged_restore_new_adopts_on_partial_inventory_reconcile_and_adopt_if_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intents_dir = dir.path().join("intents");
    let t0: Timestamp = "2026-11-28T13:00:00Z".parse().expect("t0");
    let prov = Arc::new(R15Provider::default());
    // Restore preserves `metadata` (including `forge.attempt`) on the restored resource.
    prov.preserve_restore_metadata.store(true, Ordering::SeqCst);

    let store = Arc::new(IntentStore::open(&intents_dir).expect("open store"));
    let mut composer = Composer::new();
    composer.instance(make_boat_instance("boat", prov.clone()));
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
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("tagged-restore-r16.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(719)),
            clock: Arc::new(ManualClock::new(t0)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let me = Principal::Daemon(daemon.info().id);

    // 1) Partial-inventory reconcile on tagged `RestoreNew`: `Captures::apply` creates
    //    `tagged-restore` carrying `forge.attempt == attempt_key`, flips `partial_inventory = true`,
    //    and returns `OutcomeUnknown`. `Captures::reconcile` returns SDK `Disposition::Absent`.
    //    `reconcile_with_metadata_fallback` must adopt it on the partial page (`Succeeded`,
    //    `capture_apply_calls == 1`, intent settled on disk).
    let rec = run_op(
        &daemon,
        &me,
        "partial-tagged-restore",
        "machine.stage.machine.v1",
        json!({"operation": "create", "machine": "tagged-restore", "instance": "boat", "from": "cap-r16"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        rec.result.expect("result").state,
        TerminalKind::Succeeded,
        "tagged RestoreNew on partial inventory page must adopt and succeed"
    );
    assert_eq!(prov.capture_apply_calls.load(Ordering::SeqCst), 1);
    assert!(
        prov.partial_observes.load(Ordering::SeqCst) >= 1,
        "reconcile must have observed a partial (!complete) page"
    );
    assert_eq!(
        prov.adopts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        &["tagged-restore"]
    );
    assert!(
        store.list_unsettled().expect("list").is_empty(),
        "adopted RestoreNew intent must be settled and removed from disk"
    );

    // 2) `adopt_if_own` on `RestoreNew`:
    //    - Matching `forge.attempt` adopts and settles without calling `Captures::apply`.
    //    - Untagged existing target returns `SW_MACHINE_EXISTS` and preserves the intent.
    //    - Mismatched `forge.attempt` returns `SW_MACHINE_EXISTS` and abandons the intent.
    prov.partial_inventory.store(false, Ordering::SeqCst);
    let decl = comp
        .registry
        .get(&CapabilityName::new("machine.stage.machine.v1").expect("cap"))
        .expect("stage decl");
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("expected ReconcilableWrite");
    };
    let daemon_id = DaemonIdentity::alone(DaemonId::from_parts(t0, 9));
    let ctx = ContextId::default();
    let boat_id = InstanceId::new("boat").expect("boat");

    let seed_intent = |key: &str, name: &str, op_seq: u128| {
        store
            .record(&AllocationIntent {
                attempt_key: key.to_owned(),
                target_name: name.to_owned(),
                provider_instance: boat_id.clone(),
                created_at: t0,
                operation_id: OperationId::from_parts(t0, op_seq),
                restart: 0,
                fence: 1,
                request: Some(PersistedIntentRequest::RestoreNew {
                    capture: CaptureId("cap-r16".into()),
                    spec: sw_compute::Spec::default(),
                }),
                snapshot_recorded: true,
                effective_metadata: BTreeMap::from([(
                    ATTEMPT_METADATA_KEY.to_owned(),
                    key.to_owned(),
                )]),
                effective_lease_until: None,
                effective_reap_action: None,
            })
            .expect("seed intent");
    };

    // 2a) Matching tag on already-listed `RestoreNew` target -> adopted & settled!
    let own_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(t0, 201), RestartCount::ZERO, 1);
    let own_attempt_key = AttemptKey::of(&own_attempt);
    let mut own_res = R15Provider::make_res("listed-own", "res-own", "ext-own");
    own_res.metadata.insert(
        ATTEMPT_METADATA_KEY.to_owned(),
        own_attempt_key.as_str().to_owned(),
    );
    prov.insert(own_res);
    seed_intent(own_attempt_key.as_str(), "listed-own", 201);
    let own_args = json!({
        "operation": "create",
        "machine": "listed-own",
        "instance": "boat",
        "from": "cap-r16"
    });
    let own_key = IntentKey::new("adopt-own-restore").expect("key");
    let own_call = EffectCall {
        attempt: &own_attempt,
        daemon: &daemon_id,
        capability: &decl.name,
        arguments: &own_args,
        provider: "boat",
        fences: &[],
        children: &[],
        key: &own_key,
        accepted: t0,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &ctx,
    };
    handler
        .execute(own_call)
        .await
        .expect("matching tagged RestoreNew must be adopted by adopt_if_own");
    assert_eq!(
        prov.capture_apply_calls.load(Ordering::SeqCst),
        1,
        "adopt_if_own must not invoke Captures::apply"
    );
    assert_eq!(store.get(own_attempt_key.as_str()).expect("get"), None);
    assert!(
        prov.adopts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|n| n == "listed-own")
    );

    // 2b) Untagged already-listed target -> refused, intent preserved!
    let untagged_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(t0, 202), RestartCount::ZERO, 1);
    let untagged_attempt_key = AttemptKey::of(&untagged_attempt);
    prov.insert(R15Provider::make_res(
        "listed-untagged",
        "res-untagged",
        "ext-untagged",
    ));
    seed_intent(untagged_attempt_key.as_str(), "listed-untagged", 202);
    let untagged_args = json!({
        "operation": "create",
        "machine": "listed-untagged",
        "instance": "boat",
        "from": "cap-r16"
    });
    let untagged_key = IntentKey::new("adopt-untagged-restore").expect("key");
    let untagged_call = EffectCall {
        attempt: &untagged_attempt,
        daemon: &daemon_id,
        capability: &decl.name,
        arguments: &untagged_args,
        provider: "boat",
        fences: &[],
        children: &[],
        key: &untagged_key,
        accepted: t0,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &ctx,
    };
    assert!(handler.execute(untagged_call).await.is_err());
    assert!(
        store
            .get(untagged_attempt_key.as_str())
            .expect("get")
            .is_some(),
        "untagged listed target must NOT abandon intent"
    );

    // 2c) Mismatched tag on already-listed target -> refused AND intent abandoned!
    let mismatch_attempt =
        sw_kernel::faults::attempt(OperationId::from_parts(t0, 203), RestartCount::ZERO, 1);
    let mismatch_attempt_key = AttemptKey::of(&mismatch_attempt);
    let mut other_res = R15Provider::make_res("listed-other", "res-other", "ext-other");
    other_res
        .metadata
        .insert(ATTEMPT_METADATA_KEY.to_owned(), "different-attempt".into());
    prov.insert(other_res);
    seed_intent(mismatch_attempt_key.as_str(), "listed-other", 203);
    let mismatch_args = json!({
        "operation": "create",
        "machine": "listed-other",
        "instance": "boat",
        "from": "cap-r16"
    });
    let mismatch_key = IntentKey::new("adopt-mismatch-restore").expect("key");
    let mismatch_call = EffectCall {
        attempt: &mismatch_attempt,
        daemon: &daemon_id,
        capability: &decl.name,
        arguments: &mismatch_args,
        provider: "boat",
        fences: &[],
        children: &[],
        key: &mismatch_key,
        accepted: t0,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &ctx,
    };
    assert!(handler.execute(mismatch_call).await.is_err());
    assert_eq!(
        store.get(mismatch_attempt_key.as_str()).expect("get"),
        None,
        "mismatched forge.attempt tag must abandon intent"
    );

    daemon.stop();
    let _ = started.thread.join();
}
