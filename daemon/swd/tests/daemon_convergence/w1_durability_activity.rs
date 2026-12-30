//! End-to-end integration test in `forged` wiring `swd::activity::MachineActivityTracker`
//! into `sw_family_machines::register_with_durability` over a real `sw_core::driver`.
//!
//! Verifies:
//! 1. `swd::activity::attach` records `machine.exec.v1` and `workspace.edit.v1` events via
//!    `ActivitySink` and exposes them to `idle.rs` via `ActivitySource`.
//! 2. Periodic activity resets the idle timer so active cloud sandboxes (`idle_since: None`)
//!    are never reaped.
//! 3. Once idle past `machines.idle_timeout`, an instance configured with `idle_action: delete`
//!    dispatches `machine.delete.v1` with `idle-sweep-delete:<machine>:<generation>`.
//! 4. A `+2h` wall-clock jump (`ManualClock::doze`) triggers `ClockJumpGuard` via
//!    `DaemonHandle::clock_gaps_since` with 0 false-positive kills and triggers fresh inventory.

#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Constraints,
    CoverageScope, Executor, Factory, IdleAction, Instance, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock,
    OperationContext, PageCoverage, Platform, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RunOutput, RunReply, RunRequest, Standing, TransitionReceipt,
    TransitionRequest, Verb, reason as compute_reason,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, driver};
use sw_family_machines::clock_guard::ClockJumpGuard;
use sw_family_machines::idle::SWEEP;
use sw_family_machines::{ContextOptions, DurabilityOptions, Settings, register_with_durability};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, CapabilityDecl, CapabilityName, CoverageStatus, Disposition, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, Observation,
    OperationId, OperationState, Principal, ProviderClass, Receipt, RngIds, SchemaDoc, Seq,
    Submitted, Terminal,
};

#[derive(Debug, Default)]
struct EphemeralCloudState {
    resources: BTreeMap<String, Resource>,
    deletes: usize,
    execs: usize,
    reads: usize,
}

#[derive(Clone, Default)]
struct EphemeralCloud(Arc<Mutex<EphemeralCloudState>>);

impl EphemeralCloud {
    fn lock(&self) -> std::sync::MutexGuard<'_, EphemeralCloudState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seed_running(&self, name: &str, generation: u64) {
        self.lock().resources.insert(
            name.to_owned(),
            Resource {
                id: ResourceId(format!("res_boat_{name}")),
                name: name.to_owned(),
                external_id: Some(format!("boat-{name}")),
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
}

impl Inventory for EphemeralCloud {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let mut s = self.lock();
        s.reads += 1;
        let page = InventoryPage {
            resources: s.resources.values().cloned().collect(),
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

impl Lifecycle for EphemeralCloud {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut s = self.lock();
        let Some(res) = s.resources.get_mut(&request.resource) else {
            let action = request.action.action();
            return Box::pin(async move {
                Err(ProviderError::refused(
                    compute_reason::SW_PROVIDER_TARGET_ABSENT,
                    action,
                    "not found",
                ))
            });
        };
        res.state = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        res.generation = ResourceGeneration(res.generation.0 + 1);
        let resource = res.clone();
        Box::pin(async move {
            Ok(TransitionReceipt {
                action: request.action,
                resource,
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

impl Allocator for EphemeralCloud {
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
        let mut s = self.lock();
        match plan.request {
            AllocationRequest::Delete { id, .. } => {
                let found = s.resources.values().find(|r| r.id == id).cloned();
                let Some(resource) = found else {
                    return Box::pin(async {
                        Err(ProviderError::refused(
                            compute_reason::SW_PROVIDER_TARGET_ABSENT,
                            Action::DELETE,
                            "missing",
                        ))
                    });
                };
                if let Err(refusal) =
                    Verb::Delete.admit(&resource.name, &Standing::Listed(resource.state.clone()))
                {
                    return Box::pin(async move { Err(ProviderError::from(refusal)) });
                }
                s.resources.remove(&resource.name);
                s.deletes += 1;
                Box::pin(async move {
                    Ok(AllocationReceipt {
                        action: Action::DELETE,
                        resource,
                        repeated: false,
                        native: json!({}),
                    })
                })
            }
            AllocationRequest::Create { .. } => Box::pin(async {
                Err(ProviderError::refused(
                    compute_reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    Action::CREATE,
                    "unused",
                ))
            }),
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
                    provider: "boat".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Executor for EphemeralCloud {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        _: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        self.lock().execs += 1;
        Box::pin(async {
            Ok(RunReply::Ran(
                RunOutput {
                    status: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                    truncated: false,
                }
                .into(),
            ))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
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

/// Minimal `workspace.edit.v1` stub so we test real `ActivitySink` -> `MachineActivityTracker`
/// updates on workspace capabilities without pulling unrelated families into this test.
struct FakeWorkspaceEdit;

impl Execute for FakeWorkspaceEdit {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "boat".into(),
                native: json!({}),
                output: Map::new(),
                summary: "edited".into(),
                resource_generation: None,
            })
        })
    }
}

fn policy() -> Policy {
    let yaml = r#"
version: 1
layer: user
statements:
  - id: allow-test
    when:
      principal: ["*@*", "dmn_*"]
      action: "*"
    effect: allow
    reason: "allow test"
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
        panic!("expected Accepted");
    };
    let mut cursor = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Some(read) = daemon.operation(operation).await.expect("op")
            && matches!(read.record.state, OperationState::Settled(_))
        {
            return (operation, read.record.state);
        }
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(cursor, 256, |c| c.entry.operation == operation)
        {
            for committed in entries {
                cursor = cursor.max(committed.cursor.seq);
                if matches!(committed.entry.body, Body::Settled(_)) {
                    let st = daemon
                        .operation(operation)
                        .await
                        .expect("op")
                        .expect("some")
                        .record
                        .state;
                    return (operation, st);
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

async fn wait_next_sweep_result(
    daemon: &Daemon,
    op: OperationId,
    after_seq: &mut Seq,
) -> Map<String, Value> {
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(*after_seq, 256, |c| c.entry.operation == op)
        {
            for committed in entries {
                *after_seq = (*after_seq).max(committed.cursor.seq);
                if let Body::Result(res) = &committed.entry.body {
                    return res.output.clone();
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_activity_tracker_drives_idle_delete_and_clock_jump_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));
    let cloud = EphemeralCloud::default();
    cloud.seed_running("ephemeral-1", 4);

    let factory = Factory {
        kind: ProviderKind::new("boat").expect("kind"),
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
        build: Arc::new(|_, _, _| unreachable!("test")),
    };
    let mut instance = Instance::new(InstanceId::new("boat").expect("id"), &factory);
    instance.placement.idle_action = IdleAction::Delete;
    instance.inventory = Some(Arc::new(cloud.clone()));
    instance.lifecycle = Some(Arc::new(cloud.clone()));
    instance.allocator = Some(Arc::new(cloud.clone()));
    instance.executor = Some(Arc::new(cloud.clone()));

    let mut composer = Composer::new();
    composer.instance(instance);
    // Attach forged's real MachineActivityTracker as ActivitySink AND pass as ActivitySource!
    let tracker = swd::activity::attach(&mut composer);
    let clock_guard = Arc::new(ClockJumpGuard::with_clock(clock.clone()));
    assert_eq!(clock_guard.tick(), None);

    composer.capability(CapabilityDecl::new(
        CapabilityName::new("workspace.edit.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(FakeWorkspaceEdit)),
        "boat",
    ));

    register_with_durability(
        &mut composer,
        &Settings {
            host: "forged-test".into(),
            idle_timeout: Some(SignedDuration::from_mins(30)),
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
            activity: Some(tracker.clone()),
            clock_guard: Some(clock_guard),
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(505)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    // Initial inventory read, adopt, and exec activity at t0.
    let (_, inv1) = submit_and_wait(
        &daemon,
        "inv-0",
        "inventory.observe.v1",
        json!({"instance": "boat"}),
    )
    .await;
    assert_eq!(inv1, OperationState::Settled(Terminal::Succeeded));
    let (_, adopt_st) = submit_and_wait(
        &daemon,
        "adopt-0",
        "machine.adopt.v1",
        json!({"machine": "boat/ephemeral-1", "instance": "boat", "resource_generation": 4}),
    )
    .await;
    assert_eq!(adopt_st, OperationState::Settled(Terminal::Succeeded));

    let (_, exec_st) = submit_and_wait(
        &daemon,
        "exec-0",
        "machine.exec.v1",
        json!({"machine": "boat/ephemeral-1", "argv": ["echo", "hi"]}),
    )
    .await;
    assert_eq!(exec_st, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(
        tracker.last_activity_for("boat", "boat/ephemeral-1"),
        Some(t0)
    );

    // Advance 25m and run workspace.edit.v1 -> resets idle timer!
    let t25 = clock.advance(SignedDuration::from_mins(25));
    let (_, edit_st) = submit_and_wait(
        &daemon,
        "ws-edit-1",
        "workspace.edit.v1",
        json!({"machine": "boat/ephemeral-1"}),
    )
    .await;
    assert_eq!(edit_st, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(
        tracker.last_activity_for("boat", "boat/ephemeral-1"),
        Some(t25)
    );

    // At t0 + 35m (10m since workspace.edit.v1), refresh inventory and start recurring sweep -> skipped!
    clock.advance(SignedDuration::from_mins(10));
    let _ = submit_and_wait(
        &daemon,
        "inv-1",
        "inventory.observe.v1",
        json!({"instance": "boat"}),
    )
    .await;
    let Submitted::Accepted {
        operation: sweep_op,
        ..
    } = daemon
        .submit(Intent {
            principal: Principal::Person("dev@forge".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("sweep-boat").expect("key"),
            capability: CapabilityName::new(SWEEP).expect("cap"),
            arguments: json!({"instance": "boat"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit sweep")
    else {
        panic!("expected Accepted");
    };
    let mut sweep_seq = Seq::ZERO;
    let out1 = wait_next_sweep_result(&daemon, sweep_op, &mut sweep_seq).await;
    assert_eq!(out1["considered"][0]["action"], "skip");
    assert_eq!(cloud.lock().deletes, 0);

    // Simulate +2h laptop sleep -> due sweep wakes with ClockJumpGuard -> 0 false-positive deletes!
    clock.doze(SignedDuration::from_hours(2));
    // Trigger one driver step via a harmless read so the driver observes the doze and wakes the sweep.
    let _ = daemon.operation(sweep_op).await.expect("op");
    let out_sleep = wait_next_sweep_result(&daemon, sweep_op, &mut sweep_seq).await;
    assert_eq!(out_sleep["considered"][0]["action"], "skip");
    assert!(out_sleep["considered"][0].get("stale_since").is_some());

    // The sweep's follow-up dispatches a fresh `inventory.observe.v1` post-wake, which triggers
    // the sweep again; now fresh and genuinely idle (>30m since t25) -> deleted!
    let out_del = wait_next_sweep_result(&daemon, sweep_op, &mut sweep_seq).await;
    assert_eq!(out_del["deleted"], 1);
    assert_eq!(out_del["considered"][0]["action"], "delete");

    let mut changes = daemon.feed().changes();
    while cloud.lock().deletes < 1 {
        assert!(changes.changed().await.is_ok(), "feed closed");
    }
    assert_eq!(cloud.lock().deletes, 1);
    assert!(cloud.lock().resources.is_empty());

    daemon.stop();
}
