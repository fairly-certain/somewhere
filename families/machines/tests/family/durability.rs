//! Wave 1c + 1d durability integration tests for `forge-family-machines`:
//! - Pre-flight write-ahead allocation intents and crash recovery without provider `/operations`
//!   ledgers (0 duplicates, 0 orphans), plus `AllocationRequest::Create` metadata/reap_action.
//! - Sleep / wall-clock `+2h` jump staleness guard preventing false-positive kills and
//!   requesting a fresh `inventory.observe.v1`.
//! - Activity-driven idle lifecycle with `idle_action: stop | delete` on cloud providers with
//!   `idle_since: None`, plus activity reset preventing reaping.
//! - Billing, untracked-resource hysteresis, and post-delete resurrection alerts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Clock as _,
    Constraints, CoverageScope, Factory, IdleAction, Instance, InstanceId, Inventory,
    InventoryPage, InventoryQuery, Lifecycle, LifecycleAction, LookupContext, MachineState,
    ManualClock, OperationContext, PageCoverage, Platform, ProviderError, ProviderKind, ReapAction,
    Resource, ResourceGeneration, ResourceId, Standing, TransitionReceipt, TransitionRequest, Verb,
    reason as compute_reason,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, driver};
use sw_family_machines::alerts::{
    AlertLog, AlertSeverity, DEFAULT_DELETE_GRACE_WINDOW, UntrackedResourceTracker,
    evaluate_delete_resurrected,
};
use sw_family_machines::clock_guard::ClockJumpGuard;
use sw_family_machines::idle::{ActivitySource, SWEEP, delete_key, stop_key};
use sw_family_machines::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, IntentProvider, IntentResolution, IntentStore,
    MANAGED_METADATA_KEY, MANAGED_METADATA_VALUE, reconcile_unsettled_intents,
};
use sw_family_machines::{ContextOptions, DurabilityOptions, Settings, register_with_durability};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, Budget, CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, Disposition,
    EffectFuture, FoldSpec, Intent, IntentKey, KernelConfig, Observation, OperationId,
    OperationState, Principal, ProviderClass, RngIds, SchemaDoc, Seq, Submitted, Terminal,
    ViewRequest,
};

#[derive(Debug, Default)]
struct CloudState {
    resources: BTreeMap<String, Resource>,
    creates: usize,
    deletes: usize,
    stops: usize,
    adopts: Vec<String>,
    observed_reads: usize,
    last_create_request: Option<AllocationRequest>,
    /// When true, `Allocator::apply` creates the VM on the provider side, then loses the
    /// response (`OutcomeUnknown`), simulating a `SIGKILL` or network drop mid-allocate.
    crash_after_create: bool,
    /// When true, `Inventory::observe` fails with HTTP 401 / credentials expired.
    fail_observe_auth: bool,
    /// When true, `Allocator::reconcile` always answers `Unknown` (provider has no `/operations`
    /// ledger).
    stateless_reconcile: bool,
}

#[derive(Clone, Default)]
struct CloudProvider(Arc<Mutex<CloudState>>);

impl CloudProvider {
    fn lock(&self) -> std::sync::MutexGuard<'_, CloudState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed_running(&self, name: &str, generation: u64) {
        self.lock().resources.insert(
            name.to_owned(),
            Resource {
                id: ResourceId(format!("res_cloud_{name}")),
                name: name.to_owned(),
                external_id: Some(format!("sbx-{name}")),
                generation: ResourceGeneration(generation),
                state: MachineState::Running,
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
            },
        );
    }

    fn seed_created_with_attempt(&self, name: &str, attempt_key: &str) {
        let mut metadata = BTreeMap::new();
        metadata.insert(ATTEMPT_METADATA_KEY.to_owned(), attempt_key.to_owned());
        metadata.insert(
            MANAGED_METADATA_KEY.to_owned(),
            MANAGED_METADATA_VALUE.to_owned(),
        );
        self.lock().resources.insert(
            name.to_owned(),
            Resource {
                id: ResourceId(format!("res_cloud_{name}")),
                name: name.to_owned(),
                external_id: Some(format!("sbx-{name}")),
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
            },
        );
    }
}

impl Inventory for CloudProvider {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let mut state = self.lock();
        state.observed_reads += 1;
        if state.fail_observe_auth {
            return Box::pin(async {
                Err(ProviderError::refused(
                    compute_reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
                    Action::INVENTORY,
                    "HTTP 401 Unauthorized: API key expired",
                ))
            });
        }
        let page = InventoryPage {
            resources: state.resources.values().cloned().collect(),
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

impl Allocator for CloudProvider {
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
        let mut state = self.lock();
        match plan.request.clone() {
            AllocationRequest::Create { name, metadata, .. } => {
                let name = name.unwrap_or_else(|| "unnamed".into());
                state.last_create_request = Some(plan.request);
                state.creates += 1;
                let resource = Resource {
                    id: ResourceId(format!("res_cloud_{name}")),
                    name: name.clone(),
                    external_id: Some(format!("sbx-{name}")),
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
                };
                state.resources.insert(name, resource.clone());
                if std::mem::take(&mut state.crash_after_create) {
                    return Box::pin(async move {
                        Err(ProviderError::OutcomeUnknown {
                            action: Action::CREATE,
                            operation: op.attempt.operation,
                            cause: "simulated SIGKILL mid-allocate before response".into(),
                        })
                    });
                }
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::CREATE,
                        resource,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
            AllocationRequest::Delete { id, .. } => {
                let found = state.resources.values().find(|r| r.id == id).cloned();
                let Some(resource) = found else {
                    return Box::pin(async {
                        Err(ProviderError::refused(
                            compute_reason::SW_PROVIDER_TARGET_ABSENT,
                            Action::DELETE,
                            "not found",
                        ))
                    });
                };
                if let Err(refusal) =
                    Verb::Delete.admit(&resource.name, &Standing::Listed(resource.state.clone()))
                {
                    return Box::pin(async move { Err(ProviderError::from(refusal)) });
                }
                state.resources.remove(&resource.name);
                state.deletes += 1;
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::DELETE,
                        resource,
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
        let stateless = self.lock().stateless_reconcile;
        Box::pin(async move {
            let obs = Observation {
                provider: "cloud".into(),
                native: json!({"stateless": stateless}),
            };
            Ok(Disposition::Unknown { observation: obs })
        })
    }
}

impl Lifecycle for CloudProvider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut state = self.lock();
        let Some(res) = state.resources.get_mut(&request.resource) else {
            let action = request.action.action();
            return Box::pin(async move {
                Err(ProviderError::refused(
                    compute_reason::SW_PROVIDER_TARGET_ABSENT,
                    action,
                    "not found",
                ))
            });
        };
        let target_state = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        let changed = res.state != target_state;
        res.state = target_state;
        if changed {
            res.generation = ResourceGeneration(res.generation.0 + 1);
        }
        let resource = res.clone();
        if changed && request.action == LifecycleAction::Stop {
            state.stops += 1;
        }
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: request.action,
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

    fn adopt<'a>(
        &'a self,
        _: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        self.lock().adopts.push(resource.to_owned());
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug, Default)]
struct MapActivity(Mutex<BTreeMap<String, Timestamp>>);

impl MapActivity {
    fn record(&self, key: &str, at: Timestamp) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), at);
    }
}

impl ActivitySource for MapActivity {
    fn last_activity_at(&self, instance: &str, machine: &str) -> Option<Timestamp> {
        let bare = machine.split_once('/').map_or(machine, |(_, name)| name);
        let map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        [
            map.get(machine).copied(),
            map.get(&format!("{instance}/{bare}")).copied(),
            map.get(bare).copied(),
        ]
        .into_iter()
        .flatten()
        .max()
    }
}

fn cloud_instance(id: &str, provider: &CloudProvider, idle_action: IdleAction) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("cloud").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built in test")),
    };
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    inst.placement.idle_action = idle_action;
    inst.inventory = Some(Arc::new(provider.clone()));
    inst.allocator = Some(Arc::new(provider.clone()));
    inst.lifecycle = Some(Arc::new(provider.clone()));
    inst
}

fn permissive_policy() -> Policy {
    let yaml = r#"
version: 1
layer: user
statements:
  - id: allow-all-for-durability-test
    when:
      principal: ["*@*", "dmn_*"]
      action: "*"
    effect: allow
    reason: "test policy allows person and daemon idle-sweep stop/delete actions"
"#;
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("user", yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],

                context: Default::default(),
            }],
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

fn base_settings(idle_timeout: Option<SignedDuration>) -> Settings {
    Settings {
        host: "durability-host".into(),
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
    }
}

async fn wait_settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut cursor = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Some(read) = daemon.operation(id).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return read.record.state;
        }
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(cursor, 256, |c| c.entry.operation == id)
        {
            for committed in entries {
                cursor = cursor.max(committed.cursor.seq);
                if matches!(committed.entry.body, Body::Settled(_)) {
                    return daemon
                        .operation(id)
                        .await
                        .expect("op")
                        .expect("present")
                        .record
                        .state;
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

async fn submit_and_wait(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
) -> (OperationId, OperationState) {
    let Submitted::Accepted { operation, .. } = daemon
        .submit(Intent {
            principal: Principal::Person("dev@forge".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(capability).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit")
    else {
        panic!("expected Accepted for {key}");
    };
    let state = wait_settled(daemon, operation).await;
    (operation, state)
}

/// Submits a recurring capability (such as `machine.idle-sweep.v1`) and waits for its first
/// `Body::Result` entry (recurring reads stay open in `Waiting` and never emit `Body::Settled`).
async fn submit_sweep_and_wait_result(
    daemon: &Daemon,
    key: &str,
    instance: &str,
) -> (OperationId, Map<String, Value>) {
    let mut changes = daemon.feed().changes();
    let Submitted::Accepted { operation, .. } = daemon
        .submit(Intent {
            principal: Principal::Person("dev@forge".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(SWEEP).expect("cap"),
            arguments: json!({"instance": instance}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit sweep")
    else {
        panic!("expected Accepted for {key}");
    };
    loop {
        if let Some(read) = daemon.operation(operation).await.expect("op")
            && let Some(result) = read.record.result
        {
            return (operation, result.output);
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

async fn wait_sweep_until<F>(
    daemon: &Daemon,
    op: OperationId,
    mut predicate: F,
) -> Map<String, Value>
where
    F: FnMut(&Map<String, Value>) -> bool,
{
    let mut after_seq = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(after_seq, 256, |c| c.entry.operation == op)
        {
            for committed in entries {
                after_seq = after_seq.max(committed.cursor.seq);
                if let Body::Result(res) = &committed.entry.body
                    && predicate(&res.output)
                {
                    return res.output.clone();
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

async fn wait_until<F>(daemon: &Daemon, mut predicate: F)
where
    F: FnMut() -> bool,
{
    let mut changes = daemon.feed().changes();
    while !predicate() {
        assert!(
            changes.changed().await.is_ok(),
            "feed closed before predicate held"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_mid_allocate_reconciles_existing_vm_without_duplicates_or_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let intent_dir = dir.path().join("intents");
    let intents = Arc::new(IntentStore::open(&intent_dir).expect("open store"));
    let provider = CloudProvider::default();
    provider.lock().crash_after_create = true;
    provider.lock().stateless_reconcile = true;

    let start_ts: Timestamp = "2026-11-26T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(start_ts));
    let mut composer = Composer::new();
    composer.instance(cloud_instance("cloud", &provider, IdleAction::Delete));
    register_with_durability(
        &mut composer,
        &base_settings(None),
        &ContextOptions::default(),
        &DurabilityOptions {
            intents: Some(intents.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: permissive_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(101)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    // 1. Mid-allocate OutcomeUnknown on a stateless provider (no `/operations` ledger):
    //    `AllocationRequest::Create` stamps `forge.attempt`, `forge.managed = "true"`, and
    //    `reap_action = Delete`; the reconcile hook scans `inventory.observe` by
    //    `metadata["sw.attempt"]`, adopts the VM, settles the durable intent, and finishes
    //    `Succeeded` with 0 duplicate creations!
    let (_op_id, state) = submit_and_wait(
        &daemon,
        "create-crash-1",
        "machine.stage.machine.v1",
        json!({"machine": "cloud/sbx-crash", "instance": "cloud", "operation": "create"}),
    )
    .await;
    assert_eq!(state, OperationState::Settled(Terminal::Succeeded));

    let recorded_req = provider
        .lock()
        .last_create_request
        .clone()
        .expect("create request captured");
    let AllocationRequest::Create {
        metadata,
        reap_action,
        ..
    } = recorded_req
    else {
        panic!("expected Create");
    };
    let attempt_key = metadata
        .get(ATTEMPT_METADATA_KEY)
        .expect("forge.attempt stamped")
        .clone();
    assert!(!attempt_key.is_empty());
    assert_eq!(
        metadata.get(MANAGED_METADATA_KEY).map(String::as_str),
        Some(MANAGED_METADATA_VALUE)
    );
    assert_eq!(reap_action, Some(ReapAction::Delete));
    assert_eq!(provider.lock().creates, 1, "0 duplicate VMs created");
    assert_eq!(provider.lock().adopts, vec!["sbx-crash".to_owned()]);
    assert!(
        intents.list_unsettled().expect("list").is_empty(),
        "reconciled intent settled on disk"
    );

    // 2. Hard SIGKILL crash mid-allocate before response (daemon dies with unsettled intents on
    //    disk; provider already created `sbx-sigkill` tagged with `sw.attempt=<key>`, while
    //    `sbx-never-created` never materialized; provider has NO `/operations` ledger).
    let sigkill_attempt = "attempt-sigkill-1";
    provider.seed_created_with_attempt("sbx-sigkill", sigkill_attempt);
    let sigkill_intent = AllocationIntent {
        attempt_key: sigkill_attempt.into(),
        target_name: "sbx-sigkill".into(),
        provider_instance: InstanceId::new("cloud").expect("id"),
        created_at: start_ts,
        operation_id: OperationId::from_parts(start_ts, 88),
        restart: 0,
        fence: 1,
        request: None,
        snapshot_recorded: false,
        effective_metadata: BTreeMap::new(),
        effective_lease_until: None,
        effective_reap_action: None,
    };
    let orphan_intent = AllocationIntent {
        attempt_key: "attempt-orphan-1".into(),
        target_name: "sbx-never-created".into(),
        provider_instance: InstanceId::new("cloud").expect("id"),
        created_at: start_ts,
        operation_id: OperationId::from_parts(start_ts, 99),
        restart: 0,
        fence: 1,
        request: None,
        snapshot_recorded: false,
        effective_metadata: BTreeMap::new(),
        effective_lease_until: None,
        effective_reap_action: None,
    };
    intents.record(&sigkill_intent).expect("record sigkill");
    intents.record(&orphan_intent).expect("record orphan");

    // Reopen store from disk (simulating daemon restart) and run startup reconciliation.
    let reopened = IntentStore::open(&intent_dir).expect("reopen");
    assert_eq!(reopened.list_unsettled().expect("list").len(), 2);

    let mut providers = BTreeMap::new();
    providers.insert(
        InstanceId::new("cloud").expect("id"),
        IntentProvider {
            inventory: Arc::new(provider.clone()),
            allocator: Some(Arc::new(provider.clone())),
            captures: None,
            lifecycle: Some(Arc::new(provider.clone())),
            record_context: None,
        },
    );
    let daemon_id = DaemonIdentity::alone(DaemonId::from_parts(start_ts, 1));
    let resolutions = reconcile_unsettled_intents(&reopened, &providers, &daemon_id)
        .await
        .expect("reconcile");
    assert_eq!(resolutions.len(), 2);

    let adopted = resolutions.iter().find_map(|r| match r {
        IntentResolution::Adopted {
            intent,
            resource,
            adopted_via_lifecycle,
        } => Some((intent, resource, *adopted_via_lifecycle)),
        _ => None,
    });
    let (adopted_intent, adopted_resource, via_lc) = adopted.expect("existing VM adopted");
    assert_eq!(adopted_intent.attempt_key, sigkill_attempt);
    assert_eq!(adopted_resource.name, "sbx-sigkill");
    assert!(via_lc);

    assert!(
        resolutions.iter().any(|r| matches!(
            r,
            IntentResolution::Abandoned { intent, .. } if intent.target_name == "sbx-never-created"
        )),
        "absent intent must be cleanly abandoned: {resolutions:?}"
    );
    assert!(
        reopened.list_unsettled().expect("list").is_empty(),
        "0 unsettled orphans remain after startup reconciliation"
    );
    assert_eq!(provider.lock().creates, 1, "0 duplicate VMs created");
    assert_eq!(
        provider.lock().adopts,
        vec!["sbx-crash".to_owned(), "sbx-sigkill".to_owned()]
    );

    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_hour_wall_clock_jump_prevents_false_kills_and_requests_fresh_inventory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let start_ts: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(start_ts));
    let provider = CloudProvider::default();
    provider.seed_running("sbx-active", 5);
    let activity = Arc::new(MapActivity::default());
    activity.record("cloud/sbx-active", start_ts);
    let clock_guard = Arc::new(ClockJumpGuard::with_clock(clock.clone()));
    assert_eq!(clock_guard.tick(), None);

    let mut composer = Composer::new();
    composer.instance(cloud_instance("cloud", &provider, IdleAction::Delete));
    register_with_durability(
        &mut composer,
        &base_settings(Some(SignedDuration::from_mins(30))),
        &ContextOptions::default(),
        &DurabilityOptions {
            activity: Some(activity.clone()),
            clock_guard: Some(clock_guard.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: permissive_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(202)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    // Initial inventory read + adopt at t0 so daemon owns the sandbox.
    let (_, inv_state) = submit_and_wait(
        &daemon,
        "inv-initial",
        "inventory.observe.v1",
        json!({"instance": "cloud"}),
    )
    .await;
    assert_eq!(inv_state, OperationState::Settled(Terminal::Succeeded));
    let (_, adopt_state) = submit_and_wait(
        &daemon,
        "adopt-active",
        "machine.adopt.v1",
        json!({"machine": "cloud/sbx-active", "instance": "cloud", "resource_generation": 5}),
    )
    .await;
    assert_eq!(adopt_state, OperationState::Settled(Terminal::Succeeded));
    let reads_before = provider.lock().observed_reads;

    // Simulate +2h laptop sleep: wall clock jumps +2h while monotonic clock stays still!
    clock.doze(SignedDuration::from_hours(2));
    let (_sweep_op, output) =
        submit_sweep_and_wait_result(&daemon, "sweep-after-sleep", "cloud").await;

    assert_eq!(output["stopped"], 0);
    assert!(output.get("deleted").is_none());
    let considered = output["considered"].as_array().expect("considered");
    assert_eq!(considered.len(), 1);
    assert_eq!(considered[0]["action"], "skip");
    assert!(
        considered[0].get("stale_since").is_some(),
        "row must be marked stale after +2h clock jump: {considered:?}"
    );
    assert_eq!(provider.lock().stops, 0, "0 false-positive stops");
    assert_eq!(provider.lock().deletes, 0, "0 false-positive deletes");
    assert!(
        provider.lock().resources.contains_key("sbx-active"),
        "active sandbox must remain alive"
    );

    // Confirm the sweep's follow-up automatically requested a fresh `inventory.observe.v1`.
    wait_until(&daemon, || provider.lock().observed_reads > reads_before).await;
    assert!(
        provider.lock().observed_reads > reads_before,
        "sweep must automatically request fresh inventory.observe.v1 after clock jump"
    );

    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_driven_idle_supports_stop_and_delete_and_activity_reset_prevents_reaping() {
    // Exercise each policy with its own recurring read and source budget.
    for action in [IdleAction::Stop, IdleAction::Delete] {
        check_activity_reset_and_expiry(action).await;
    }
}

async fn check_activity_reset_and_expiry(action: IdleAction) {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));

    let stop = CloudProvider::default();
    let delete = CloudProvider::default();
    let (instance, provider) = match action {
        IdleAction::Stop => ("cloud-stop", &stop),
        IdleAction::Delete => ("cloud-del", &delete),
    };
    provider.seed_running("sbx-test", 3);
    let activity = Arc::new(MapActivity::default());
    activity.record(&format!("{instance}/sbx-test"), t0);

    let mut composer = Composer::new();
    composer
        .instance(cloud_instance("cloud-stop", &stop, IdleAction::Stop))
        .instance(cloud_instance("cloud-del", &delete, IdleAction::Delete));
    register_with_durability(
        &mut composer,
        &base_settings(Some(SignedDuration::from_mins(30))),
        &ContextOptions::default(),
        &DurabilityOptions {
            activity: Some(activity.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: permissive_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(303)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    let observe = |key| {
        submit_and_wait(
            &daemon,
            key,
            "inventory.observe.v1",
            json!({"instance": instance}),
        )
    };
    let succeeded = OperationState::Settled(Terminal::Succeeded);
    assert_eq!(observe("initial-inventory").await.1, succeeded);
    let (_, adopted) = submit_and_wait(
        &daemon,
        "adopt",
        "machine.adopt.v1",
        json!({"machine": "cloud/sbx-test", "instance": instance, "resource_generation": 3}),
    )
    .await;
    assert_eq!(adopted, succeeded);

    let last_activity = clock.advance(SignedDuration::from_mins(20));
    activity.record(&format!("{instance}/sbx-test"), last_activity);
    clock.advance(SignedDuration::from_mins(28));
    assert_eq!(observe("active-inventory").await.1, succeeded);
    let (sweep, active) = submit_sweep_and_wait_result(&daemon, "sweep", instance).await;
    assert_eq!(active["considered"][0]["action"], "skip", "{active:?}");
    assert_eq!(
        active["considered"][0]["idle_since"],
        last_activity.to_string()
    );
    assert_eq!(provider.lock().stops, 0);
    assert_eq!(provider.lock().deletes, 0);

    // Refresh after the 30-minute idle threshold and before the first scheduled sweep
    // (5 minutes plus jitter). The inventory stays fresh through that sweep.
    clock.advance(SignedDuration::from_mins(4));
    assert_eq!(observe("idle-inventory").await.1, succeeded);
    clock.advance(SignedDuration::from_mins(2));
    let field = match action {
        IdleAction::Stop => "stopped",
        IdleAction::Delete => "deleted",
    };
    let idle = wait_sweep_until(&daemon, sweep, |out| {
        out.get(field).and_then(Value::as_u64) == Some(1)
    })
    .await;
    assert_eq!(idle["considered"][0]["action"], action.as_str());
    wait_until(&daemon, || {
        let state = provider.lock();
        match action {
            IdleAction::Stop => state.stops > 0,
            IdleAction::Delete => state.deletes > 0,
        }
    })
    .await;
    {
        let state = provider.lock();
        assert_eq!(state.stops, 1, "a running machine stops before deletion");
        assert_eq!(state.deletes, usize::from(action == IdleAction::Delete));
        assert_eq!(
            state.resources.contains_key("sbx-test"),
            action == IdleAction::Stop
        );
    }
    assert_eq!(stop_key("cloud/sbx-test", 3), "idle-sweep:cloud/sbx-test:3");
    assert_eq!(
        delete_key("cloud/sbx-test", 3),
        "idle-sweep-delete:cloud/sbx-test:3"
    );

    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_failure_on_running_fleet_emits_billing_unmanageable_and_preserves_cached_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-11-26T14:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));
    let provider = CloudProvider::default();
    provider.seed_running("sbx-1", 1);
    provider.seed_running("sbx-2", 1);
    let alert_log = Arc::new(AlertLog::new());

    let mut composer = Composer::new();
    composer.instance(cloud_instance("cloud", &provider, IdleAction::Stop));
    register_with_durability(
        &mut composer,
        &base_settings(None),
        &ContextOptions::default(),
        &DurabilityOptions {
            alerts: Some(alert_log.clone()),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: permissive_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(404)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    // First read succeeds and populates 2 running machines in the machines View.
    let (_, st1) = submit_and_wait(
        &daemon,
        "inv-ok",
        "inventory.observe.v1",
        json!({"instance": "cloud"}),
    )
    .await;
    assert_eq!(st1, OperationState::Settled(Terminal::Succeeded));
    assert!(alert_log.snapshot().is_empty());

    // Now expire credentials (HTTP 401): next observe fails immediately with alert!
    provider.lock().fail_observe_auth = true;
    clock.advance(SignedDuration::from_secs(30));
    let (_, st2) = submit_and_wait(
        &daemon,
        "inv-auth-fail",
        "inventory.observe.v1",
        json!({"instance": "cloud"}),
    )
    .await;
    assert!(
        matches!(st2, OperationState::Settled(Terminal::Failed(_))),
        "expected failed terminal state, got {st2:?}"
    );

    let alerts = alert_log.snapshot();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].reason, sw_kernel::reason::SW_BILLING_UNMANAGEABLE);
    assert_eq!(alerts[0].severity, AlertSeverity::Critical);
    assert!(alerts[0].preserve_cached_running);
    assert_eq!(alerts[0].detail["known_running"], 2);

    // Cached running rows in the machines View are preserved intact!
    let view = daemon
        .view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("machines view");
    assert_eq!(
        view.rows.len(),
        2,
        "auth failure must preserve previously cached running rows"
    );

    // Also exercise UntrackedResourceTracker and delete resurrection helpers.
    let inst = InstanceId::new("cloud").expect("id");
    let mut untracked = UntrackedResourceTracker::new();
    assert!(untracked.observe(&inst, 3, 2, t0).is_none());
    let drift = untracked
        .observe(&inst, 3, 2, clock.now())
        .expect("2nd consecutive cycle fires");
    assert_eq!(
        drift.reason,
        sw_kernel::reason::SW_UNTRACKED_CLOUD_RESOURCES
    );
    let post_grace = t0
        .checked_add(DEFAULT_DELETE_GRACE_WINDOW)
        .unwrap()
        .checked_add(SignedDuration::from_secs(5))
        .unwrap();
    let resurrected = evaluate_delete_resurrected(
        &inst,
        "cloud/sbx-1",
        t0,
        post_grace,
        DEFAULT_DELETE_GRACE_WINDOW,
    )
    .expect("post-grace resurrection fires");
    assert_eq!(resurrected.reason, sw_kernel::reason::SW_DELETE_RESURRECTED);

    daemon.stop();
}
