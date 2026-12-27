//! Deterministic integration tests for Astra's Phase 2 review fixes:
//! - H2: Shipped `default.yaml` allows `machine.reap.v1` dispatched by `machine.idle-sweep.v1`
//!   (`local_ttl: true`) with `idle_timeout = 0`, deleting BOTH running and stopped expired TTL VMs
//!   while refusing active, unmanaged, and moving machines.
//! - H5 + M2: `ttl_seconds` / `ttl_mode` validation on `machine.create.v1` and canonical lease
//!   materialisation anchored on the daemon clock.
//! - M1: Per-context `machine.idle-sweep.v1` sees and reaps an expired `ops` machine in `ops`'s
//!   context on a shared provider without leaking into `default`.
//! - M6: `machine.create.v1` refuses retired checkpoints (`SW_CHECKPOINT_UNSEALED`) and holds a
//!   checkpoint pin (`SW_CHECKPOINT_PINNED`) while live.
//! - M7: Crash-recovery lookup reconciles a `RestoreNew` creation from its durable intent even
//!   when the source checkpoint op is no longer available.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope, ExportedCapture, Factory,
    ImportedCapture, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery, Lifecycle,
    LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext, PageCoverage,
    Platform, ProviderError, ProviderKind, ReapAction, Resource, ResourceGeneration, ResourceId,
    RestoreInto, Standing, TransitionReceipt, TransitionRequest, Verb, reason as compute_reason,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, driver};
use sw_family_machines::idle::{META_TTL_MODE, META_TTL_SECONDS, SWEEP, reap_key};
use sw_family_machines::intent::{AllocationIntent, IntentStore, PersistedIntentRequest};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, META_LEASE_UNTIL, META_MANAGED, META_REAP_ACTION,
    ProviderAccessPolicy, REAP, Settings, register_with_durability,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, CapabilityName, ContextId, CoverageStatus, Disposition, EffectFuture, FoldSpec, Intent,
    IntentKey, KernelConfig, Observation, OperationId, OperationState, Principal, ProviderClass,
    Receipt, RngIds, SchemaDoc, Seq, Submitted, Terminal,
};

type ObserveHook = Box<dyn FnMut(&InventoryQuery) + Send>;

#[derive(Default)]
struct CloudState {
    resources: BTreeMap<String, Resource>,
    created_requests: Vec<AllocationRequest>,
    reconciled_restores: Vec<CaptureId>,
    deletes: Vec<String>,
    stops: Vec<String>,
    stop_generations: Vec<(String, Option<ResourceGeneration>)>,
    replace_on_stop: Option<String>,
    refresh_lease_on_stop: Option<(String, Timestamp)>,
    post_stop_listed_override: BTreeMap<String, Resource>,
    observe_hook: Option<ObserveHook>,
    next_capture: usize,
    captures: BTreeMap<String, Resource>,
    restore_calls: usize,
    restore_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    retire_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
}

#[derive(Clone, Default)]
struct TestCloud(Arc<Mutex<CloudState>>);

impl TestCloud {
    fn lock(&self) -> std::sync::MutexGuard<'_, CloudState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed(
        &self,
        name: &str,
        state: MachineState,
        generation: u64,
        metadata: BTreeMap<String, String>,
    ) {
        self.lock().resources.insert(
            name.to_owned(),
            Resource {
                id: ResourceId(format!("res_{name}")),
                name: name.to_owned(),
                external_id: Some(format!("ext-{name}")),
                generation: ResourceGeneration(generation),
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
            },
        );
    }
}

impl Inventory for TestCloud {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let mut st = self.lock();
        if let Some(mut hook) = st.observe_hook.take() {
            hook(&query);
            st.observe_hook = Some(hook);
        }
        let resources: Vec<Resource> = st
            .resources
            .values()
            .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
            .cloned()
            .collect();
        drop(st);
        let page = InventoryPage {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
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

impl Lifecycle for TestCloud {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        req: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut st = self.lock();
        let Some(current) = st.resources.get(&req.resource).cloned() else {
            return Box::pin(async move {
                Err(ProviderError::refused(
                    compute_reason::SW_PROVIDER_TARGET_ABSENT,
                    req.action.action(),
                    "missing",
                ))
            });
        };
        let next = match req.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => {
                st.stops.push(req.resource.clone());
                st.stop_generations
                    .push((req.resource.clone(), req.generation));
                MachineState::Stopped
            }
        };
        let changed = current.state != next;
        let replace = req.action == LifecycleAction::Stop
            && st.replace_on_stop.as_deref() == Some(req.resource.as_str());
        let refresh_lease = (req.action == LifecycleAction::Stop)
            .then(|| st.refresh_lease_on_stop.clone())
            .flatten()
            .filter(|(name, _)| name == &req.resource)
            .map(|(_, until)| until);
        let res = st.resources.get_mut(&req.resource).expect("exists");
        res.state = next;
        if changed {
            res.generation = ResourceGeneration(res.generation.0 + 1);
        }
        if replace {
            res.id = ResourceId(format!("res_{}_replacement", req.resource));
            res.external_id = Some(format!("ext-{}-replacement", req.resource));
        }
        if let Some(until) = refresh_lease {
            res.metadata
                .insert(META_LEASE_UNTIL.into(), until.to_string());
        }
        let resource = res.clone();
        if req.action == LifecycleAction::Stop
            && let Some(override_res) = st.post_stop_listed_override.remove(&req.resource)
        {
            st.resources.insert(req.resource, override_res);
        }
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: req.action,
                resource,
                changed,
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
                    provider: "cloud".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for TestCloud {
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
        match plan.request.clone() {
            AllocationRequest::Create { name, metadata, .. } => {
                let name = name.unwrap_or_else(|| "unnamed".into());
                st.created_requests.push(plan.request);
                let res = Resource {
                    id: ResourceId(format!("res_{name}")),
                    name: name.clone(),
                    external_id: Some(format!("ext-{name}")),
                    generation: ResourceGeneration(1),
                    state: MachineState::Stopped,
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
                };
                st.resources.insert(name, res.clone());
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::CREATE,
                        resource: res,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
            AllocationRequest::Delete { id, .. } => {
                let Some(res) = st.resources.values().find(|r| r.id == id).cloned() else {
                    return Box::pin(async {
                        Err(ProviderError::refused(
                            compute_reason::SW_PROVIDER_TARGET_ABSENT,
                            Action::DELETE,
                            "missing",
                        ))
                    });
                };
                if let Err(refusal) =
                    Verb::Delete.admit(&res.name, &Standing::Listed(res.state.clone()))
                {
                    return Box::pin(async move { Err(ProviderError::from(refusal)) });
                }
                st.resources.remove(&res.name);
                st.deletes.push(res.name.clone());
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::DELETE,
                        resource: res,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
        }
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "cloud".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Captures for TestCloud {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        capture
            .get("capture")
            .and_then(Value::as_str)
            .map(|c| CaptureId(c.to_owned()))
    }

    fn apply<'a>(
        &'a self,
        _: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        match request {
            CaptureRequest::Capture { resource, .. } => {
                let mut st = self.lock();
                let Some(res) = st.resources.get(&resource).cloned() else {
                    return Box::pin(async move {
                        Err(ProviderError::refused(
                            compute_reason::SW_PROVIDER_TARGET_ABSENT,
                            Action::CHECKPOINT,
                            "missing",
                        ))
                    });
                };
                st.next_capture += 1;
                let cap_id = format!("cap-{}", st.next_capture);
                st.captures.insert(cap_id.clone(), res.clone());
                Box::pin(async move {
                    Ok(CaptureReceipt {
                        action: Action::CHECKPOINT,
                        capture: CaptureId(cap_id.clone()),
                        resource: res,
                        repeated: false,
                        native: json!({"capture": cap_id}),
                    })
                })
            }
            CaptureRequest::Retire { capture, resource } => {
                let (gate, res) = {
                    let st = self.lock();
                    let res = st.resources.get(&resource).cloned().unwrap_or(Resource {
                        id: ResourceId(format!("res_{resource}")),
                        name: resource,
                        external_id: None,
                        generation: ResourceGeneration(1),
                        state: MachineState::Stopped,
                        platform: Platform::default(),
                        memory_mib: None,
                        actions: LifecycleAction::both(),
                        idle_since: None,
                        provenance: None,
                        channel: None,
                        address: None,
                        metadata: BTreeMap::new(),
                    });
                    (st.retire_gate.clone(), res)
                };
                let cloud = self.clone();
                Box::pin(async move {
                    if let Some((entered, release)) = gate {
                        entered.notify_waiters();
                        release.notified().await;
                    }
                    cloud.lock().captures.remove(&capture.0);
                    Ok(CaptureReceipt {
                        action: Action::RETIRE,
                        capture,
                        resource: res,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
            CaptureRequest::Restore { capture, into } => {
                let (gate, res_opt) = {
                    let mut st = self.lock();
                    st.restore_calls += 1;
                    let name = match &into {
                        RestoreInto::New { name, .. } => name.clone(),
                        RestoreInto::InPlace { resource, .. } => resource.clone(),
                    };
                    let meta = match &into {
                        RestoreInto::New { metadata, .. } => metadata.clone(),
                        RestoreInto::InPlace { .. } => BTreeMap::new(),
                    };
                    let res = Resource {
                        id: ResourceId(format!("res_{name}")),
                        name: name.clone(),
                        external_id: Some(format!("ext-{name}")),
                        generation: ResourceGeneration(1),
                        state: MachineState::Stopped,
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
                        metadata: meta,
                    };
                    (st.restore_gate.clone(), Some((name, res)))
                };
                let cloud = self.clone();
                Box::pin(async move {
                    if let Some((entered, release)) = gate {
                        entered.notify_waiters();
                        release.notified().await;
                    }
                    let (name, res) = res_opt.expect("resource");
                    cloud.lock().resources.insert(name, res.clone());
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture,
                        resource: res,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
        }
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        req: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        if let CaptureRequest::Restore {
            capture,
            into: RestoreInto::New { name, .. },
        } = req
        {
            self.lock().reconciled_restores.push(capture.clone());
            if let Some(res) = self.lock().resources.get(name).cloned() {
                let mut out = Map::new();
                out.insert(
                    "resource".into(),
                    serde_json::to_value(&res).expect("resource json"),
                );
                return Box::pin(async move {
                    Ok(Disposition::Completed {
                        outcome: Receipt {
                            provider: "cloud".into(),
                            native: json!({}),
                            output: out,
                            summary: "restored".into(),
                            resource_generation: Some(res.generation.0),
                        },
                        observation: Observation {
                            provider: "cloud".into(),
                            native: json!({}),
                        },
                    })
                });
            }
        }
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "cloud".into(),
                    native: json!({}),
                },
            })
        })
    }

    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Value,
        _: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        unreachable!()
    }

    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        unreachable!()
    }
}

#[derive(Debug)]
struct SharedAccessPolicy;

impl ProviderAccessPolicy for SharedAccessPolicy {
    fn allows_instance(&self, _: &ContextId, _: bool, _: &str) -> bool {
        true
    }
    fn provider_owner(&self, _: &str) -> Option<ContextId> {
        None
    }
}

fn cloud_instance(id: &str, cloud: &TestCloud) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("cloud").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Ephemeral,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!()),
    };
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    inst.inventory = Some(Arc::new(cloud.clone()));
    inst.lifecycle = Some(Arc::new(cloud.clone()));
    inst.allocator = Some(Arc::new(cloud.clone()));
    inst.captures = Some(Arc::new(cloud.clone()));
    inst
}

fn shipped_default_policy_with_person_setup() -> Policy {
    // Uses the ACTUAL shipped default.yaml — zero extra allow statements for `dmn_*`!
    let user_yaml = r#"
version: 1
layer: user
statements:
  - id: person-setup-only
    when:
      principal: "*@*"
      action: "*"
    effect: allow
    reason: "test person may run setup ops; daemon relies strictly on shipped default.yaml"
"#;
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped default.yaml"),
            Layer::parse("user", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "*".into(),
                    resources: vec!["*".into()],
                    context: sw_kernel::policy::SavedContext::Exact(
                        "ops".parse().expect("ops ctx"),
                    ),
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

fn open_test_daemon(
    dir: &Path,
    cloud: &TestCloud,
    clock: Arc<ManualClock>,
    idle_timeout: Option<SignedDuration>,
    durability: DurabilityOptions,
    policy: Policy,
) -> (Daemon, std::thread::JoinHandle<sw_core::Exit>) {
    let mut composer = Composer::new();
    composer.instance(cloud_instance("local", cloud));
    register_with_durability(
        &mut composer,
        &Settings {
            host: "test-host".into(),
            idle_timeout,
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
        &durability,
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(777)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    (started.daemon, started.thread)
}

async fn submit_as(
    daemon: &Daemon,
    principal: Principal,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> OperationId {
    match daemon
        .submit(Intent {
            principal,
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
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted for {key}: {other:?}"),
    }
}

async fn submit_in(
    daemon: &Daemon,
    key: &str,
    cap: &str,
    args: Value,
    context: ContextId,
) -> OperationId {
    submit_as(
        daemon,
        Principal::Person("dev@test".into()),
        key,
        cap,
        args,
        context,
    )
    .await
}

async fn wait_settled(
    daemon: &Daemon,
    op: OperationId,
) -> (OperationState, Option<Map<String, Value>>) {
    let mut changes = daemon.feed().changes();
    loop {
        if let Some(read) = daemon.operation(op).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            let out = read.record.result.map(|r| r.output);
            return (read.record.state, out);
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

async fn wait_sweep_result(daemon: &Daemon, op: OperationId) -> (Map<String, Value>, String) {
    let mut seq = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } =
            daemon.feed().after(seq, 256, |c| c.entry.operation == op)
        {
            for committed in entries {
                seq = seq.max(committed.cursor.seq);
                if let Body::Result(res) = &committed.entry.body {
                    return (res.output.clone(), res.summary.clone());
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

fn ttl_meta(
    lease_until: Timestamp,
    ttl_secs: &str,
    mode: &str,
    action: &str,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (META_MANAGED.into(), "true".into()),
        (META_LEASE_UNTIL.into(), lease_until.to_string()),
        (META_TTL_SECONDS.into(), ttl_secs.into()),
        (META_TTL_MODE.into(), mode.into()),
        (META_REAP_ACTION.into(), action.into()),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_default_policy_allows_sweep_local_ttl_reap_for_running_and_stopped_machines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let expired = t0
        .checked_sub(SignedDuration::from_mins(5))
        .expect("expired");
    let active = t0
        .checked_add(SignedDuration::from_hours(1))
        .expect("active");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();

    cloud.seed(
        "exp-running",
        MachineState::Running,
        2,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );
    cloud.seed(
        "exp-stopped",
        MachineState::Stopped,
        3,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );
    cloud.seed(
        "active-vm",
        MachineState::Running,
        1,
        ttl_meta(active, "3600", "fixed", "delete"),
    );
    cloud.seed(
        "unmanaged-vm",
        MachineState::Running,
        1,
        BTreeMap::from([
            (META_LEASE_UNTIL.into(), expired.to_string()),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );
    cloud.seed(
        "moving-vm",
        MachineState::Moving {
            native: "starting".into(),
        },
        1,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock,
        Some(SignedDuration::ZERO),
        DurabilityOptions::default(),
        shipped_default_policy_with_person_setup(),
    );

    let inv = submit_in(
        &daemon,
        "inv-0",
        "inventory.observe.v1",
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, inv).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    // Adopt the expired machines so the kernel owns them (as creates do).
    for (name, generation) in [("cloud/exp-running", 2), ("cloud/exp-stopped", 3)] {
        let adopt = submit_in(
            &daemon,
            &format!("adopt-{name}"),
            "machine.adopt.v1",
            json!({"machine": name, "instance": "local", "resource_generation": generation}),
            ContextId::default(),
        )
        .await;
        assert_eq!(
            wait_settled(&daemon, adopt).await.0,
            OperationState::Settled(Terminal::Succeeded)
        );
    }

    // Submit SWEEP as the real daemon principal — authorized SOLELY by shipped default.yaml.
    let sweep = submit_as(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "sweep-h2",
        SWEEP,
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    let (out, summary) = wait_sweep_result(&daemon, sweep).await;
    assert_eq!(out["delete_requested"], 2, "{out:?}");
    assert!(summary.contains("requesting"), "{summary}");

    // Wait for BOTH background machine.reap.v1 children to run and delete both machines!
    let mut changes = daemon.feed().changes();
    while cloud.lock().deletes.len() < 2 {
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
    let deletes = cloud.lock().deletes.clone();
    assert!(deletes.contains(&"exp-running".to_owned()), "{deletes:?}");
    assert!(deletes.contains(&"exp-stopped".to_owned()), "{deletes:?}");
    let stop_gens = cloud.lock().stop_generations.clone();
    assert!(
        stop_gens.contains(&("exp-running".to_owned(), Some(ResourceGeneration(2)))),
        "stop must be generation-preconditioned: {stop_gens:?}"
    );
    let remaining: Vec<String> = cloud.lock().resources.keys().cloned().collect();
    assert!(remaining.contains(&"active-vm".to_owned()), "{remaining:?}");
    assert!(
        remaining.contains(&"unmanaged-vm".to_owned()),
        "{remaining:?}"
    );
    assert!(remaining.contains(&"moving-vm".to_owned()), "{remaining:?}");

    // Verify sweep dispatched machine.reap.v1 with local_ttl: true (not blanket machine.delete.v1).
    let reap_op = daemon
        .by_key(
            sw_kernel::Scope::Child(sweep),
            IntentKey::new(reap_key("cloud/exp-running", 2, expired.as_second())).expect("key"),
        )
        .await
        .expect("by_key")
        .expect("reap child exists");
    let read = daemon.operation(reap_op).await.expect("op").expect("some");
    assert_eq!(read.record.capability.as_str(), REAP);
    assert_eq!(read.record.principal, Principal::Daemon(daemon.info().id));
    assert_eq!(read.record.arguments["local_ttl"], true);
    assert_eq!(
        read.record.state,
        OperationState::Settled(Terminal::Succeeded)
    );

    // Direct local_ttl reap of active-vm refuses cleanly!
    let bad_reap = submit_in(
        &daemon,
        "reap-active",
        REAP,
        json!({"machine": "cloud/active-vm", "instance": "local", "local_ttl": true}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, bad_reap).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h5_m2_create_validates_ttl_and_materialises_canonical_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock.clone(),
        None,
        DurabilityOptions {
            now: Some(Arc::new(move || Some(t0))),
            ..DurabilityOptions::default()
        },
        shipped_default_policy_with_person_setup(),
    );

    // Invalid TTL combinations all fail cleanly with SW_MACHINE_NAME_INVALID.
    for (label, args) in [
        (
            "too-short",
            json!({"machine": "cloud/bad1", "ttl_seconds": 30}),
        ),
        (
            "too-long",
            json!({"machine": "cloud/bad2", "ttl_seconds": 2_592_001}),
        ),
        (
            "mode-no-secs",
            json!({"machine": "cloud/bad3", "ttl_mode": "sliding"}),
        ),
        (
            "bad-mode",
            json!({"machine": "cloud/bad4", "ttl_seconds": 3600, "ttl_mode": "bogus"}),
        ),
        (
            "both-lease-and-ttl",
            json!({"machine": "cloud/bad5", "ttl_seconds": 3600, "lease_until": "2026-12-27T15:00:00Z"}),
        ),
        (
            "meta-managed",
            json!({"machine": "cloud/bad6", "ttl_seconds": 3600, "metadata": {"sw.managed": "false"}}),
        ),
        (
            "meta-lease",
            json!({"machine": "cloud/bad7", "ttl_seconds": 3600, "metadata": {"sw.lease_until": "2026-12-27T15:00:00Z"}}),
        ),
        (
            "meta-reap",
            json!({"machine": "cloud/bad8", "ttl_seconds": 3600, "metadata": {"sw.reap_action": "stop"}}),
        ),
        (
            "meta-ttl-secs",
            json!({"machine": "cloud/bad9", "ttl_seconds": 3600, "metadata": {"sw.ttl_seconds": "10"}}),
        ),
        (
            "meta-ttl-mode",
            json!({"machine": "cloud/bad10", "ttl_seconds": 3600, "metadata": {"sw.ttl_mode": "fixed"}}),
        ),
    ] {
        let submitted = daemon
            .submit(Intent {
                principal: Principal::Person("dev@test".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new(label).expect("key"),
                capability: CapabilityName::new("machine.create.v1").expect("cap"),
                arguments: args,
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            })
            .await;
        match submitted {
            Err(_) => {}
            Ok(Submitted::Accepted { operation, .. }) => {
                let (st, _) = wait_settled(&daemon, operation).await;
                assert!(
                    matches!(st, OperationState::Settled(Terminal::Failed(_))),
                    "{label}: expected failure, got {st:?}"
                );
            }
            Ok(other) => panic!("{label}: unexpected submit result: {other:?}"),
        }
    }

    // Valid create materialises canonical metadata anchored on t0 with default sliding + delete.
    let ok = submit_in(
        &daemon,
        "create-ttl-ok",
        "machine.create.v1",
        json!({"machine": "cloud/good-ttl", "ttl_seconds": 3600}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, ok).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let expected_lease = t0
        .checked_add(SignedDuration::from_secs(3600))
        .expect("lease");
    let reqs = cloud.lock().created_requests.clone();
    assert_eq!(reqs.len(), 1);
    match &reqs[0] {
        AllocationRequest::Create {
            metadata,
            ttl_seconds,
            reap_action,
            lease_until,
            ..
        } => {
            assert_eq!(*ttl_seconds, Some(3600));
            assert_eq!(*reap_action, Some(ReapAction::Delete));
            assert_eq!(*lease_until, Some(expected_lease));
            assert_eq!(metadata.get(META_MANAGED).map(String::as_str), Some("true"));
            assert_eq!(
                metadata.get(META_REAP_ACTION).map(String::as_str),
                Some("delete")
            );
            assert_eq!(
                metadata.get(META_TTL_SECONDS).map(String::as_str),
                Some("3600")
            );
            assert_eq!(
                metadata.get(META_TTL_MODE).map(String::as_str),
                Some("sliding")
            );
            assert_eq!(
                metadata.get(META_LEASE_UNTIL).map(String::as_str),
                Some(expected_lease.to_string().as_str())
            );
        }
        other => panic!("unexpected request: {other:?}"),
    }

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m1_per_context_sweep_reaps_expired_ops_machine_in_ops_context() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let expired = t0
        .checked_sub(SignedDuration::from_mins(5))
        .expect("expired");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();
    let ops_ctx: ContextId = "ops".parse().expect("ops ctx");

    let mut meta = ttl_meta(expired, "3600", "fixed", "delete");
    meta.insert("sw.context".into(), "ops".into());
    cloud.seed("ops-vm", MachineState::Stopped, 1, meta);

    let ctx_path = dir.path().join("machine-contexts.json");
    sw_store::durable::replace(
        &ctx_path,
        br#"{"bindings":{"instance:local/ops-vm":"ops","cloud/ops-vm":"ops"}}"#,
    )
    .expect("write machine-contexts.json");

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock,
        Some(SignedDuration::ZERO),
        DurabilityOptions {
            machine_contexts_path: Some(ctx_path),
            provider_access: Some(Arc::new(SharedAccessPolicy)),
            sweep_contexts: BTreeMap::from([(
                InstanceId::new("local").expect("id"),
                vec![ContextId::default(), ops_ctx.clone()],
            )]),
            ..DurabilityOptions::default()
        },
        shipped_default_policy_with_person_setup(),
    );

    let inv = submit_in(
        &daemon,
        "inv-m1",
        "inventory.observe.v1",
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, inv).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let adopt_ops = submit_in(
        &daemon,
        "adopt-ops-vm",
        "machine.adopt.v1",
        json!({"machine": "cloud/ops-vm", "instance": "local", "resource_generation": 1}),
        ops_ctx.clone(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, adopt_ops).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    // Default context's sweep sees 0 machines (ops-vm belongs to ops).
    let def_sweep = submit_in(
        &daemon,
        "sweep-default",
        SWEEP,
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    let (def_out, _) = wait_sweep_result(&daemon, def_sweep).await;
    assert_eq!(
        def_out["considered"].as_array().expect("array").len(),
        0,
        "{def_out:?}"
    );
    assert!(cloud.lock().deletes.is_empty());

    // Ops context's sweep sees ops-vm and reaps it in ops's context!
    let ops_sweep = submit_in(
        &daemon,
        "sweep-ops",
        SWEEP,
        json!({"instance": "local"}),
        ops_ctx.clone(),
    )
    .await;
    let (ops_out, _) = wait_sweep_result(&daemon, ops_sweep).await;
    assert_eq!(ops_out["delete_requested"], 1, "{ops_out:?}");

    let mut changes = daemon.feed().changes();
    let reap_op = loop {
        if let Some(op) = daemon
            .by_key(
                sw_kernel::Scope::Child(ops_sweep),
                IntentKey::new(reap_key("cloud/ops-vm", 1, expired.as_second())).expect("key"),
            )
            .await
            .expect("by_key")
        {
            break op;
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    };
    let (reap_state, _) = wait_settled(&daemon, reap_op).await;
    assert_eq!(reap_state, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(cloud.lock().deletes, vec!["ops-vm"]);
    let read = daemon.operation(reap_op).await.expect("op").expect("some");
    assert_eq!(read.record.context, ops_ctx);

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m6_checkpoint_pin_and_retirement_checks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();
    cloud.seed("src", MachineState::Stopped, 1, BTreeMap::new());

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock,
        None,
        DurabilityOptions::default(),
        shipped_default_policy_with_person_setup(),
    );

    let inv = submit_in(
        &daemon,
        "inv-m6",
        "inventory.observe.v1",
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, inv).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let adopt = submit_in(
        &daemon,
        "adopt-src",
        "machine.adopt.v1",
        json!({"machine": "cloud/src", "instance": "local", "resource_generation": 1}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, adopt).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    let cp1 = submit_in(
        &daemon,
        "cp-1",
        "machine.checkpoint.v1",
        json!({"machine": "cloud/src", "instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, cp1).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let cp2 = submit_in(
        &daemon,
        "cp-2",
        "machine.checkpoint.v1",
        json!({"machine": "cloud/src", "instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, cp2).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    // A) Retire cp1 BEFORE create -> create from cp1 must fail SW_CHECKPOINT_UNSEALED!
    let ret1 = submit_in(
        &daemon,
        "retire-cp1",
        "machine.checkpoint.retire.v1",
        json!({"checkpoint": cp1.to_string()}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, ret1).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    let create_retired = submit_in(
        &daemon,
        "create-from-retired",
        "machine.create.v1",
        json!({"machine": "cloud/from-ret", "from": cp1.to_string()}),
        ContextId::default(),
    )
    .await;
    let (st_ret, _) = wait_settled(&daemon, create_retired).await;
    assert!(
        matches!(st_ret, OperationState::Settled(Terminal::Failed(_))),
        "expected SW_CHECKPOINT_UNSEALED failure, got {st_ret:?}"
    );
    let stage_op = daemon
        .by_key(
            sw_kernel::Scope::Child(create_retired),
            IntentKey::new("machine").expect("key"),
        )
        .await
        .expect("by_key")
        .expect("stage op");
    let stage_read = daemon.operation(stage_op).await.expect("op").expect("some");
    assert_eq!(
        stage_read.record.state,
        OperationState::Settled(Terminal::Failed(
            sw_family_machines::reason::SW_CHECKPOINT_UNSEALED
        ))
    );

    // B) Hold cp2 create open mid-restore; retire cp2 -> must fail SW_CHECKPOINT_PINNED!
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    cloud.lock().restore_gate = Some((entered.clone(), release.clone()));
    let create_live = submit_in(
        &daemon,
        "create-from-live",
        "machine.create.v1",
        json!({"machine": "cloud/from-live", "from": cp2.to_string()}),
        ContextId::default(),
    )
    .await;
    entered.notified().await;

    let ret2 = submit_in(
        &daemon,
        "retire-cp2",
        "machine.checkpoint.retire.v1",
        json!({"checkpoint": cp2.to_string()}),
        ContextId::default(),
    )
    .await;
    let (st_pin, _) = wait_settled(&daemon, ret2).await;
    assert!(
        matches!(st_pin, OperationState::Settled(Terminal::Failed(_))),
        "expected pinned failure, got {st_pin:?}"
    );
    let ret_stage = daemon
        .by_key(
            sw_kernel::Scope::Child(ret2),
            IntentKey::new("retire").expect("key"),
        )
        .await
        .expect("by_key")
        .expect("retire op");
    let ret_read = daemon
        .operation(ret_stage)
        .await
        .expect("op")
        .expect("some");
    assert_eq!(
        ret_read.record.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_CHECKPOINT_PINNED))
    );

    release.notify_waiters();
    assert_eq!(
        wait_settled(&daemon, create_live).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    // C) Create cp4 so cp3 is not the resource's last seal, then hold cp3 retirement
    //    mid-execution; concurrent create from cp3 must fail closed with
    //    SW_CHECKPOINT_UNSEALED without invoking provider restore.
    let cp3 = submit_in(
        &daemon,
        "cp-3",
        "machine.checkpoint.v1",
        json!({"machine": "cloud/src", "instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, cp3).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let cp4 = submit_in(
        &daemon,
        "cp-4",
        "machine.checkpoint.v1",
        json!({"machine": "cloud/src", "instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, cp4).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    cloud.lock().restore_gate = None;
    let ret_entered = Arc::new(tokio::sync::Notify::new());
    let ret_release = Arc::new(tokio::sync::Notify::new());
    cloud.lock().retire_gate = Some((ret_entered.clone(), ret_release.clone()));
    let ret_entered_wait = ret_entered.notified();
    let ret3 = submit_in(
        &daemon,
        "retire-cp3",
        "machine.checkpoint.retire.v1",
        json!({"checkpoint": cp3.to_string()}),
        ContextId::default(),
    )
    .await;
    ret_entered_wait.await;

    let restores_before = cloud.lock().restore_calls;
    let create_racing = submit_in(
        &daemon,
        "create-from-retiring",
        "machine.create.v1",
        json!({"machine": "cloud/from-retiring", "from": cp3.to_string()}),
        ContextId::default(),
    )
    .await;
    let (st_race, _) = wait_settled(&daemon, create_racing).await;
    assert!(
        matches!(st_race, OperationState::Settled(Terminal::Failed(_))),
        "expected SW_CHECKPOINT_UNSEALED during in-progress retire, got {st_race:?}"
    );
    let race_stage = daemon
        .by_key(
            sw_kernel::Scope::Child(create_racing),
            IntentKey::new("machine").expect("key"),
        )
        .await
        .expect("by_key")
        .expect("race stage");
    let race_read = daemon
        .operation(race_stage)
        .await
        .expect("op")
        .expect("some");
    assert_eq!(
        race_read.record.state,
        OperationState::Settled(Terminal::Failed(
            sw_family_machines::reason::SW_CHECKPOINT_UNSEALED
        ))
    );
    assert_eq!(
        cloud.lock().restore_calls,
        restores_before,
        "provider restore must not be called while retirement is in progress"
    );

    ret_release.notify_waiters();
    assert_eq!(
        wait_settled(&daemon, ret3).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m7_lookup_reconciles_restore_new_from_durable_intent_without_source_checkpoint() {
    use sw_kernel::Effect;

    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let _clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();
    cloud.seed("restored-vm", MachineState::Stopped, 1, BTreeMap::new());

    let intents = Arc::new(IntentStore::open(dir.path().join("intents")).expect("open intents"));
    let missing_op = OperationId::from_parts(t0, 999);
    let stage_op = OperationId::from_parts(t0, 1);
    let mut composer = Composer::new();
    composer.instance(cloud_instance("local", &cloud));
    register_with_durability(
        &mut composer,
        &Settings {
            host: "test-host".into(),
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
            intents: Some(intents.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let comp = composer.compose(1).expect("compose");
    let stage_cap = CapabilityName::new(sw_names::MACHINE_STAGE_MACHINE_V1).expect("cap");
    let decl = comp.registry.get(&stage_cap).expect("stage decl");
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        panic!("expected ReconcilableWrite");
    };

    let daemon_id = sw_kernel::DaemonId::from_parts(t0, 1);
    let identity = sw_kernel::DaemonIdentity::alone(daemon_id);
    let attempt = sw_kernel::Attempt {
        operation: stage_op,
        restart: sw_kernel::RestartCount::new(0),
        fence: serde_json::from_value(json!(1)).expect("fence"),
    };
    let op_ctx = OperationContext::new(attempt, identity.clone(), stage_cap.clone(), None);
    let intent_key_str = op_ctx.key.as_str().to_owned();
    let intent = AllocationIntent {
        attempt_key: intent_key_str.clone(),
        target_name: "restored-vm".into(),
        provider_instance: InstanceId::new("local").expect("id"),
        created_at: t0,
        operation_id: stage_op,
        restart: 0,
        fence: op_ctx.attempt.fence.get(),
        request: Some(PersistedIntentRequest::RestoreNew {
            capture: CaptureId("snap-already-deleted-source".into()),
            spec: sw_compute::Spec::default(),
        }),
        snapshot_recorded: true,
        effective_metadata: BTreeMap::from([(META_MANAGED.into(), "true".into())]),
        effective_lease_until: None,
        effective_reap_action: Some(ReapAction::Delete),
    };
    intents.record(&intent).expect("record intent");

    // Call reconcile directly with `from: op_missing_checkpoint` (no daemon needed, op doesn't exist!).
    let args = json!({
        "machine": "cloud/restored-vm",
        "instance": "local",
        "operation": "create",
        "from": missing_op.to_string(),
    });
    let key = IntentKey::new("machine").expect("key");
    let ctx = ContextId::default();
    let call = sw_kernel::EffectCall {
        attempt: &attempt,
        daemon: &identity,
        capability: &stage_cap,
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
        context: &ctx,
    };
    let disp = handler
        .reconcile(call)
        .await
        .expect("lookup should succeed via durable intent");
    assert!(
        matches!(disp, Disposition::Completed { .. }),
        "expected Completed from durable intent capture, got {disp:?}"
    );
    assert_eq!(
        cloud.lock().reconciled_restores,
        vec![CaptureId("snap-already-deleted-source".into())]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reap_refuses_replacement_during_stop_refreshed_lease_and_spoofed_reaped_by() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let expired = t0
        .checked_sub(SignedDuration::from_mins(5))
        .expect("expired");
    let future = t0
        .checked_add(SignedDuration::from_hours(2))
        .expect("future");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();

    cloud.seed(
        "replace-vm",
        MachineState::Running,
        4,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );
    cloud.seed(
        "refreshed-vm",
        MachineState::Running,
        5,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );
    let mut owned_meta = ttl_meta(expired, "3600", "fixed", "delete");
    owned_meta.insert(
        sw_family_machines::META_OWNER_DAEMON.into(),
        "dmn_other_owner".into(),
    );
    cloud.seed("owned-vm", MachineState::Stopped, 1, owned_meta);

    cloud.lock().replace_on_stop = Some("replace-vm".into());
    cloud.lock().refresh_lease_on_stop = Some(("refreshed-vm".into(), future));

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock,
        None,
        DurabilityOptions::default(),
        shipped_default_policy_with_person_setup(),
    );

    // 1. Replacement with new resource ID/external ID during stop must fail SW_PROVIDER_TARGET_CHANGED
    //    and MUST NOT delete the replacement.
    let rep = submit_in(
        &daemon,
        "reap-replace",
        REAP,
        json!({
            "machine": "cloud/replace-vm",
            "instance": "local",
            "local_ttl": true,
            "resource_generation": 4
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, rep).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );
    assert!(cloud.lock().resources.contains_key("replace-vm"));
    assert!(cloud.lock().deletes.is_empty());

    // 2. Lease refreshed during stop must fail post-stop guard check and MUST NOT delete.
    let ref_op = submit_in(
        &daemon,
        "reap-refreshed",
        REAP,
        json!({
            "machine": "cloud/refreshed-vm",
            "instance": "local",
            "local_ttl": true,
            "resource_generation": 5
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, ref_op).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );
    assert!(cloud.lock().resources.contains_key("refreshed-vm"));
    assert!(cloud.lock().deletes.is_empty());

    // 3. Caller-supplied reaped_by on local_ttl: true cannot spoof sw.owner_daemon ownership.
    let spoof = submit_in(
        &daemon,
        "reap-spoof",
        REAP,
        json!({
            "machine": "cloud/owned-vm",
            "instance": "local",
            "local_ttl": true,
            "reaped_by": "dmn_other_owner"
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, spoof).await.0,
        OperationState::Settled(Terminal::Failed(
            compute_reason::SW_PROVIDER_ACTION_UNSUPPORTED
        ))
    );
    assert!(cloud.lock().resources.contains_key("owned-vm"));

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_refused_reap_does_not_suppress_future_expiry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t1200: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let t1245 = t1200
        .checked_add(SignedDuration::from_mins(45))
        .expect("t1245");
    let t1 = t1200
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1");
    let t2 = t1245
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t2");
    let t1305 = t1200
        .checked_add(SignedDuration::from_mins(65))
        .expect("t1305");
    let clock = Arc::new(ManualClock::new(t1305));
    let cloud = TestCloud::default();

    cloud.seed(
        "slide-vm",
        MachineState::Stopped,
        1,
        ttl_meta(t1, "3600", "sliding", "delete"),
    );

    let activity = Arc::new(sw_family_machines::freshness::MachineActivityStore::new(
        "local",
    ));
    // Record initial activity at t1200 so daemon start at t1305 does not defer sliding expiry.
    activity.record_activity("local", "cloud/slide-vm", t1200);
    let activity_for_hook = activity.clone();
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fired_for_hook = fired.clone();
    // Simulate exec activity extending the sliding lease right before the first reap verifies live.
    cloud.lock().observe_hook = Some(Box::new(move |query| {
        if query.names.iter().any(|n| n == "slide-vm")
            && !fired_for_hook.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            activity_for_hook.record_activity("local", "cloud/slide-vm", t1245);
        }
    }));

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock.clone(),
        Some(SignedDuration::ZERO),
        DurabilityOptions {
            activity: Some(activity.clone()),
            ..DurabilityOptions::default()
        },
        shipped_default_policy_with_person_setup(),
    );

    let inv1 = submit_in(
        &daemon,
        "inv-slide-1",
        "inventory.observe.v1",
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, inv1).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    let adopt = submit_in(
        &daemon,
        "adopt-slide",
        "machine.adopt.v1",
        json!({"machine": "cloud/slide-vm", "instance": "local", "resource_generation": 1}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, adopt).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    // Sweep #1 sees lease expired at T1 (13:00), dispatches reap key with T1.
    let sweep1 = submit_as(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "sweep-slide-1",
        SWEEP,
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    let (out1, _) = wait_sweep_result(&daemon, sweep1).await;
    assert_eq!(out1["delete_requested"], 1, "{out1:?}");

    let mut changes = daemon.feed().changes();
    let reap1 = loop {
        if let Some(op) = daemon
            .by_key(
                sw_kernel::Scope::Child(sweep1),
                IntentKey::new(reap_key("cloud/slide-vm", 1, t1.as_second())).expect("key"),
            )
            .await
            .expect("by_key")
        {
            break op;
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    };
    assert_eq!(
        wait_settled(&daemon, reap1).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );
    assert!(cloud.lock().resources.contains_key("slide-vm"));

    // Advance past extended expiry T2 (13:45) and re-observe + sweep #2.
    clock.advance(SignedDuration::from_mins(45));
    let inv2 = submit_in(
        &daemon,
        "inv-slide-2",
        "inventory.observe.v1",
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, inv2).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );

    let sweep2 = submit_as(
        &daemon,
        Principal::Daemon(daemon.info().id),
        "sweep-slide-2",
        SWEEP,
        json!({"instance": "local"}),
        ContextId::default(),
    )
    .await;
    let (out2, _) = wait_sweep_result(&daemon, sweep2).await;
    assert_eq!(out2["delete_requested"], 1, "{out2:?}");

    let reap2 = loop {
        if let Some(op) = daemon
            .by_key(
                sw_kernel::Scope::Child(sweep2),
                IntentKey::new(reap_key("cloud/slide-vm", 1, t2.as_second())).expect("key"),
            )
            .await
            .expect("by_key")
        {
            break op;
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    };
    assert_ne!(reap1, reap2);
    assert_eq!(
        wait_settled(&daemon, reap2).await.0,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(cloud.lock().deletes, vec!["slide-vm"]);

    daemon.stop();
    let _ = thread.join();
}

#[cfg(unix)]
#[test]
fn h3_failed_activity_persist_invalidates_stale_snapshot_and_defers_on_restart() {
    use std::os::unix::fs::PermissionsExt;
    use sw_family_machines::freshness::MachineActivityStore;
    use sw_family_machines::idle::{Verdict, evaluate_lease_expiry};

    struct RestoreDirMode(std::path::PathBuf, u32);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let sub = dir.path().join("state");
    std::fs::create_dir_all(&sub).expect("mkdir");
    let path = sub.join("machine-activity.json");
    let t1200: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let t1202 = t1200
        .checked_add(SignedDuration::from_mins(2))
        .expect("t1202");
    let t1245 = t1200
        .checked_add(SignedDuration::from_mins(45))
        .expect("t1245");
    let t1300 = t1200
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1300");
    let t1305 = t1200
        .checked_add(SignedDuration::from_mins(65))
        .expect("t1305");
    let t1405 = t1305
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1405");

    let store = MachineActivityStore::open_durable("boat", path.clone(), Some(t1200));
    store.record_activity("boat", "boat/sbx-r", t1202);
    assert!(std::fs::metadata(&path).expect("meta").len() > 0);

    // Make parent directory read-only so atomic replace and unlink fail, forcing truncation.
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    let guard = RestoreDirMode(sub.clone(), 0o755);
    store.record_activity("boat", "boat/sbx-r", t1245);
    drop(guard);

    if let Ok(meta) = std::fs::metadata(&path) {
        assert_eq!(meta.len(), 0, "stale snapshot must be truncated to 0 bytes");
    }

    let restarted = MachineActivityStore::open_durable("boat", path, Some(t1305));
    assert_eq!(
        restarted.last_activity("boat", "boat/sbx-r"),
        None,
        "stale 12:02 timestamp must not be loaded after persistence failure"
    );

    let row = json!({
        "machine": "boat/sbx-r",
        "provider_instance": "boat",
        "observed": "stopped",
        "resource": {"generation": 1},
        "metadata": {
            META_MANAGED: "true",
            META_LEASE_UNTIL: t1300.to_string(),
            META_TTL_SECONDS: "3600",
            META_TTL_MODE: "sliding",
            META_REAP_ACTION: "delete",
        }
    });
    let verdict = evaluate_lease_expiry(
        &row,
        Some(t1305),
        None,
        "boat",
        t1305,
        SignedDuration::from_secs(300),
        Some(&restarted),
        &sw_family_machines::clock_guard::ClockJumpGuard::new(),
        &[],
        None,
    )
    .expect("lease verdict");
    assert_eq!(verdict.0, Verdict::Skip, "{verdict:?}");
    assert!(
        verdict.1.contains(&t1405.to_string()),
        "expected sliding expiry deferred to {t1405}, got {verdict:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_post_stop_listed_running_mutation_is_guarded_before_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let expired = t0
        .checked_sub(SignedDuration::from_mins(5))
        .expect("expired");
    let future = t0
        .checked_add(SignedDuration::from_hours(2))
        .expect("future");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = TestCloud::default();

    cloud.seed(
        "racy-lease-vm",
        MachineState::Running,
        4,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );
    cloud.seed(
        "racy-owner-vm",
        MachineState::Running,
        6,
        ttl_meta(expired, "3600", "fixed", "delete"),
    );

    // After stop returns Stopped (gen 5, expired lease), listed() returns Running (gen 5)
    // with a refreshed active lease.
    let mut refreshed = cloud.lock().resources["racy-lease-vm"].clone();
    refreshed.state = MachineState::Running;
    refreshed.generation = ResourceGeneration(5);
    refreshed
        .metadata
        .insert(META_LEASE_UNTIL.into(), future.to_string());
    cloud
        .lock()
        .post_stop_listed_override
        .insert("racy-lease-vm".into(), refreshed);

    // After stop returns Stopped (gen 7, original owner), listed() returns Running (gen 7)
    // with a different sw.owner_daemon.
    let mut reowned = cloud.lock().resources["racy-owner-vm"].clone();
    reowned.state = MachineState::Running;
    reowned.generation = ResourceGeneration(7);
    reowned.metadata.insert(
        sw_family_machines::META_OWNER_DAEMON.into(),
        "dmn_other_owner".into(),
    );
    cloud
        .lock()
        .post_stop_listed_override
        .insert("racy-owner-vm".into(), reowned);

    let (daemon, thread) = open_test_daemon(
        dir.path(),
        &cloud,
        clock,
        None,
        DurabilityOptions::default(),
        shipped_default_policy_with_person_setup(),
    );

    let lease_op = submit_in(
        &daemon,
        "reap-racy-lease",
        REAP,
        json!({
            "machine": "cloud/racy-lease-vm",
            "instance": "local",
            "local_ttl": true,
            "resource_generation": 4
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, lease_op).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );
    assert!(cloud.lock().resources.contains_key("racy-lease-vm"));
    assert!(cloud.lock().deletes.is_empty());

    let owner_op = submit_in(
        &daemon,
        "reap-racy-owner",
        REAP,
        json!({
            "machine": "cloud/racy-owner-vm",
            "instance": "local",
            "local_ttl": true,
            "resource_generation": 6
        }),
        ContextId::default(),
    )
    .await;
    assert_eq!(
        wait_settled(&daemon, owner_op).await.0,
        OperationState::Settled(Terminal::Failed(compute_reason::SW_PROVIDER_TARGET_CHANGED))
    );
    assert!(cloud.lock().resources.contains_key("racy-owner-vm"));
    assert!(cloud.lock().deletes.is_empty());

    daemon.stop();
    let _ = thread.join();
}

#[cfg(unix)]
#[test]
fn h3_unclean_snapshot_defers_stale_timestamp_and_clean_restart_preserves_expiry() {
    use std::os::unix::fs::PermissionsExt;
    use sw_family_machines::freshness::MachineActivityStore;
    use sw_family_machines::idle::{ActivitySource as _, Verdict, evaluate_lease_expiry};

    struct RestoreMode(std::path::PathBuf, u32);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let t1200: Timestamp = "2026-12-27T12:00:00Z".parse().expect("ts");
    let t1202 = t1200
        .checked_add(SignedDuration::from_mins(2))
        .expect("t1202");
    let t1245 = t1200
        .checked_add(SignedDuration::from_mins(45))
        .expect("t1245");
    let t1300 = t1200
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1300");
    let t1305 = t1200
        .checked_add(SignedDuration::from_mins(65))
        .expect("t1305");
    let t1346 = t1200
        .checked_add(SignedDuration::from_mins(106))
        .expect("t1346");
    let t1405 = t1305
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1405");
    let guard = sw_family_machines::clock_guard::ClockJumpGuard::new();
    let row = json!({
        "machine": "boat/sbx-r",
        "provider_instance": "boat",
        "observed": "stopped",
        "resource": {"generation": 1},
        "metadata": {
            META_MANAGED: "true",
            META_LEASE_UNTIL: t1300.to_string(),
            META_TTL_SECONDS: "3600",
            META_TTL_MODE: "sliding",
            META_REAP_ACTION: "delete",
        }
    });

    // A) Stale snapshot left intact on disk with clean_shutdown: false (e.g. EROFS / chmod fails):
    //    restarted store at 13:05 MUST defer 12:02 to 14:05 rather than expiring at 13:05.
    let ro_path = dir.path().join("ro-unclean.json");
    let stale_json = json!({
        "last_activity_at": { "boat/sbx-r": t1202.to_string() },
        "clean_shutdown": false,
    });
    std::fs::write(&ro_path, serde_json::to_vec(&stale_json).expect("json")).expect("write");
    let unclean_store = MachineActivityStore::open_durable("boat", ro_path, Some(t1305));
    assert!(unclean_store.requires_restart_deferral());
    assert_eq!(
        unclean_store.last_activity("boat", "boat/sbx-r"),
        Some(t1202)
    );
    let v_unclean = evaluate_lease_expiry(
        &row,
        Some(t1305),
        None,
        "boat",
        t1305,
        SignedDuration::from_secs(300),
        Some(&unclean_store),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_unclean.0, Verdict::Skip, "{v_unclean:?}");
    assert!(
        v_unclean.1.contains(&t1405.to_string()),
        "expected unclean snapshot to defer to {t1405}, got {v_unclean:?}"
    );

    // Fresh post-restart activity (>= started_at) overrides deferral normally.
    let t1310 = t1200
        .checked_add(SignedDuration::from_mins(70))
        .expect("t1310");
    let t1410 = t1310
        .checked_add(SignedDuration::from_secs(3600))
        .expect("t1410");
    unclean_store.record_activity("boat", "boat/sbx-r", t1310);
    let v_fresh = evaluate_lease_expiry(
        &row,
        Some(t1310),
        None,
        "boat",
        t1310,
        SignedDuration::from_secs(300),
        Some(&unclean_store),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_fresh.0, Verdict::Skip, "{v_fresh:?}");
    assert!(
        v_fresh.1.contains(&t1410.to_string()),
        "expected fresh activity expiry {t1410}, got {v_fresh:?}"
    );
    drop(unclean_store);

    // B) 0o444 file inside 0o555 dir: chmod 0o600 fallback truncates stale snapshot; even if
    //    both unlink and truncate fail, Drop with dirty=true never stamps clean_shutdown=true.
    let sub = dir.path().join("ro-state");
    std::fs::create_dir_all(&sub).expect("mkdir");
    let chmod_path = sub.join("machine-activity.json");
    let s = MachineActivityStore::open_durable("boat", chmod_path.clone(), Some(t1200));
    s.record_activity("boat", "boat/sbx-r", t1202);
    std::fs::set_permissions(&chmod_path, std::fs::Permissions::from_mode(0o444))
        .expect("chmod 0444");
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
    let _dir_guard = RestoreMode(sub.clone(), 0o755);
    let _file_guard = RestoreMode(chmod_path.clone(), 0o644);
    s.record_activity("boat", "boat/sbx-r", t1245);
    drop(s);
    if let Ok(raw) = std::fs::read(&chmod_path)
        && !raw.is_empty()
    {
        let parsed: Value = serde_json::from_slice(&raw).expect("json");
        assert_eq!(parsed["clean_shutdown"], json!(false));
    }
    let after_chmod = MachineActivityStore::open_durable("boat", chmod_path, Some(t1305));
    assert!(after_chmod.requires_restart_deferral());
    let v_after_chmod = evaluate_lease_expiry(
        &row,
        Some(t1305),
        None,
        "boat",
        t1305,
        SignedDuration::from_secs(300),
        Some(&after_chmod),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_after_chmod.0, Verdict::Skip, "{v_after_chmod:?}");
    assert!(
        v_after_chmod.1.contains(&t1405.to_string()),
        "{v_after_chmod:?}"
    );

    // C) Clean shutdown (Drop with !dirty) writes clean_shutdown: true; restarted store preserves
    //    exact last_act + window (13:45) and expires promptly at 13:46. Opening an absent file at
    //    12:00 records defer_from = 12:00, which does not affect newer activity at 12:45.
    let clean_path = dir.path().join("clean.json");
    let before = MachineActivityStore::open_durable("boat", clean_path.clone(), Some(t1200));
    before.record_activity("boat", "boat/sbx-r", t1245);
    drop(before);
    let clean = MachineActivityStore::open_durable("boat", clean_path, Some(t1305));
    assert!(!clean.requires_restart_deferral());
    assert_eq!(clean.deferral_floor(), Some(t1200));
    let v_clean_1346 = evaluate_lease_expiry(
        &row,
        Some(t1346),
        None,
        "boat",
        t1346,
        SignedDuration::from_secs(300),
        Some(&clean),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_clean_1346.0, Verdict::Delete, "{v_clean_1346:?}");

    // C2) Clean restart with no prior unclean restart (defer_from omitted) stays None.
    let pure_clean_path = dir.path().join("pure-clean.json");
    std::fs::write(
        &pure_clean_path,
        serde_json::to_vec(&json!({
            "last_activity_at": { "boat/sbx-r": t1245.to_string() },
            "clean_shutdown": true,
        }))
        .expect("json"),
    )
    .expect("write");
    let pure_clean = MachineActivityStore::open_durable("boat", pure_clean_path, Some(t1305));
    assert!(!pure_clean.requires_restart_deferral());
    assert_eq!(pure_clean.deferral_floor(), None);
    let v_pure_clean_1346 = evaluate_lease_expiry(
        &row,
        Some(t1346),
        None,
        "boat",
        t1346,
        SignedDuration::from_secs(300),
        Some(&pure_clean),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(
        v_pure_clean_1346.0,
        Verdict::Delete,
        "{v_pure_clean_1346:?}"
    );

    // D) Clean shutdown after an unclean restart preserves defer_from (13:05), so a second
    //    restart at 13:10 does NOT re-certify stale 12:02 and still defers until 14:05.
    let chain_path = dir.path().join("unclean-then-clean.json");
    let stale_chain_json = json!({
        "last_activity_at": { "boat/sbx-r": t1202.to_string() },
        "clean_shutdown": false,
    });
    std::fs::write(
        &chain_path,
        serde_json::to_vec(&stale_chain_json).expect("json"),
    )
    .expect("write");
    let daemon2 = MachineActivityStore::open_durable("boat", chain_path.clone(), Some(t1305));
    assert!(daemon2.requires_restart_deferral());
    assert_eq!(daemon2.deferral_floor(), Some(t1305));
    drop(daemon2);

    let persisted: Value =
        serde_json::from_slice(&std::fs::read(&chain_path).expect("read")).expect("json");
    assert_eq!(persisted["clean_shutdown"], json!(true));
    assert_eq!(persisted["defer_from"], json!(t1305.to_string()));

    let daemon3 = MachineActivityStore::open_durable("boat", chain_path, Some(t1310));
    assert!(!daemon3.requires_restart_deferral());
    assert_eq!(daemon3.deferral_floor(), Some(t1305));
    let v_chain_1310 = evaluate_lease_expiry(
        &row,
        Some(t1310),
        None,
        "boat",
        t1310,
        SignedDuration::from_secs(300),
        Some(&daemon3),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_chain_1310.0, Verdict::Skip, "{v_chain_1310:?}");
    assert!(
        v_chain_1310.1.contains(&t1405.to_string()),
        "expected clean restart after unclean restart to keep deferral until {t1405}, got {v_chain_1310:?}"
    );

    let t1406 = t1305
        .checked_add(SignedDuration::from_mins(61))
        .expect("t1406");
    let v_chain_1406 = evaluate_lease_expiry(
        &row,
        Some(t1406),
        None,
        "boat",
        t1406,
        SignedDuration::from_secs(300),
        Some(&daemon3),
        &guard,
        &[],
        None,
    )
    .expect("verdict");
    assert_eq!(v_chain_1406.0, Verdict::Delete, "{v_chain_1406:?}");
}

#[test]
fn h5_only_create_schema_advertises_ttl_seconds_and_ttl_mode() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/schemas.json"),
    )
    .expect("read schemas.json");
    let entries: Vec<Value> = serde_json::from_str(&raw).expect("parse schemas.json");
    let input_props = |name: &str| -> Map<String, Value> {
        let entry = entries
            .iter()
            .find(|e| e["name"] == name)
            .unwrap_or_else(|| panic!("missing schema for {name}"));
        let schema: Value =
            serde_json::from_str(entry["input"].as_str().expect("input str")).expect("schema json");
        schema["properties"].as_object().expect("props").clone()
    };
    let create = input_props("machine.create.v1");
    assert!(create.contains_key("ttl_seconds"));
    assert!(create.contains_key("ttl_mode"));
    for name in ["machine.provision.v1", "machine.refresh.v1"] {
        let props = input_props(name);
        assert!(
            !props.contains_key("ttl_seconds"),
            "{name} must omit ttl_seconds"
        );
        assert!(!props.contains_key("ttl_mode"), "{name} must omit ttl_mode");
    }
}
