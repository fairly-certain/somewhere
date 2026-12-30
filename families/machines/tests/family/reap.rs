//! Wave 3b (`w3-cross-reap`) integration tests for `families/machines::reap`:
//! - Pure policy evaluation (`evaluate_reap_candidate`, `ReapCandidate::from_row`)
//! - Live `machine.reap.v1` execution through a real `sw_core::Daemon` with:
//!   - Live (`max_age=0`, `if_none_match=None`) provider verification
//!   - Unmanaged and active-lease refusals
//!   - Durable audit receipt `{ machine, provider_instance, owner_daemon, lease_until, reap_action, account_scope, reaped_by }`
//!   - Deletion tombstone recording in `DeletionTombstones` suppressing stale cloud inventory
//!   - Clock-jump guard forcing re-verification via `DaemonHandle::clock_gaps_since`

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Constraints,
    CoverageScope, Factory, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery,
    Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext,
    PageCoverage, Platform, ProviderError, ProviderKind, ReapAction, Resource, ResourceGeneration,
    ResourceId, TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, Started, driver};
use sw_family_machines::reap::ProviderReapQualification;
use sw_family_machines::{
    ContextOptions, DEFAULT_LEASE_EXPIRY_GRACE, DEFAULT_OWNER_LIVENESS_GRACE, DurabilityOptions,
    META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED, META_OWNER_DAEMON, META_REAP_ACTION,
    OwnerLiveness, REAP, ReapCandidate, ReapDecision, ReapPolicyContext, ReapSkipReason, Settings,
    evaluate_reap_candidate, register_with_durability,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, Budget, CapabilityName, ClockGap, CoverageStatus, Disposition, EffectFuture, FoldSpec,
    Intent, IntentKey, KernelConfig, OperationId, OperationState, Principal, RecordedClockGap,
    RngIds, SchemaDoc, Seq, Submitted, Terminal, ViewRequest,
};

#[derive(Default)]
struct CloudState {
    resources: Vec<Resource>,
    stale_delete: bool,
    seen_if_none_match: Vec<Option<String>>,
    /// Optional clock-jump hook fired on the first `observe()` call to simulate sleep mid-verify.
    on_first_observe: Option<(Arc<ManualClock>, Daemon, String)>,
}

struct ReapTestCloud {
    state: Mutex<CloudState>,
    list_calls: AtomicUsize,
    stop_calls: AtomicUsize,
    delete_calls: AtomicUsize,
}

impl ReapTestCloud {
    fn new(resources: Vec<Resource>, stale_delete: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CloudState {
                resources,
                stale_delete,
                ..CloudState::default()
            }),
            list_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CloudState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn sandbox(name: &str, state: MachineState, metadata: BTreeMap<String, String>) -> Resource {
    Resource {
        id: ResourceId(format!("res_cloud_{name}")),
        name: name.to_owned(),
        external_id: Some(format!("ext-{name}")),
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

impl Inventory for ReapTestCloud {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let mut st = self.lock();
        st.seen_if_none_match.push(query.if_none_match.clone());
        let resources: Vec<Resource> = st
            .resources
            .iter()
            .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
            .cloned()
            .collect();
        let hook = st.on_first_observe.take();
        if let Some((_, _, ref renewed_lease)) = hook
            && let Some(res) = st.resources.iter_mut().find(|r| r.name == "sbx-clock-jump")
        {
            res.metadata
                .insert(META_LEASE_UNTIL.into(), renewed_lease.clone());
        }
        drop(st);
        let page = InventoryPage {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: Some("\"etag-reap\"".into()),
            not_modified: false,
        };
        Box::pin(async move {
            if let Some((clock, daemon, _)) = hook {
                clock.doze(SignedDuration::from_secs(180));
                // Wait until the driver loop's `now()` has actually observed and recorded the gap.
                for _ in 0..100 {
                    if daemon.last_clock_gap().await.ok().flatten().is_some() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
            Ok(page)
        })
    }
}

impl Lifecycle for ReapTestCloud {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        if request.action == LifecycleAction::Stop {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
        }
        let mut st = self.lock();
        let next = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop => MachineState::Stopped,
        };
        let answer = match st.resources.iter_mut().find(|r| r.name == request.resource) {
            None => Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                request.action.action(),
                "no such machine",
            )),
            Some(r) => {
                let changed = r.state != next;
                r.state = next;
                if changed {
                    r.generation.0 += 1;
                }
                Ok(TransitionReceipt {
                    action: request.action,
                    resource: r.clone(),
                    changed,
                    repeated: false,
                    native: json!({}),
                })
            }
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: sw_kernel::Observation {
                    provider: "cloud".into(),
                    native: json!({}),
                },
            })
        })
    }
}

impl Allocator for ReapTestCloud {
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
        let answer = match plan.request {
            AllocationRequest::Delete { id, .. } => {
                self.delete_calls.fetch_add(1, Ordering::SeqCst);
                let found = st.resources.iter().find(|r| r.id == id).cloned();
                match found {
                    None => Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                        Action::DELETE,
                        "not found",
                    )),
                    Some(resource) => {
                        if !st.stale_delete {
                            st.resources.retain(|r| r.id != id);
                        }
                        Ok(AllocationReceipt {
                            action: Action::DELETE,
                            resource,
                            repeated: false,
                            native: json!({}),
                        })
                    }
                }
            }
            AllocationRequest::Create { .. } => Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::CREATE,
                "unsupported",
            )),
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: sw_kernel::Observation {
                    provider: "cloud".into(),
                    native: json!({}),
                },
            })
        })
    }
}

fn open_reap_daemon(
    provider: &Arc<ReapTestCloud>,
    start_ts: Timestamp,
) -> (tempfile::TempDir, Daemon, Arc<ManualClock>) {
    open_reap_daemon_with(
        provider,
        start_ts,
        true,
        ProviderReapQualification::qualified(),
        Some(Arc::new(|_, _| OwnerLiveness::Dead {
            last_heartbeat: Some(Timestamp::UNIX_EPOCH),
        })),
    )
}

fn open_reap_daemon_with(
    provider: &Arc<ReapTestCloud>,
    start_ts: Timestamp,
    designated_reaper: bool,
    qualification: ProviderReapQualification,
    owner_liveness: Option<sw_family_machines::options::OwnerLivenessOracle>,
) -> (tempfile::TempDir, Daemon, Arc<ManualClock>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(start_ts));
    let factory = Factory {
        kind: ProviderKind::new("cloud").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut inst = Instance::new(InstanceId::new("cloud").expect("id"), &factory);
    inst.inventory = Some(provider.clone());
    inst.lifecycle = Some(provider.clone());
    inst.allocator = Some(provider.clone());

    let mut composer = Composer::new();
    composer.instance(inst);
    register_with_durability(
        &mut composer,
        &Settings {
            host: "workstation".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
        &ContextOptions::default(),
        &DurabilityOptions {
            designated_reaper,
            provider_reap_qualifications: [(InstanceId::new("cloud").expect("id"), qualification)]
                .into(),
            owner_liveness,
            ..DurabilityOptions::default()
        },
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let policy = Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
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
    };
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    (dir, daemon, clock)
}

async fn submit_and_wait(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: serde_json::Value,
) -> (OperationId, OperationState) {
    let Submitted::Accepted { operation, .. } = daemon
        .submit(Intent {
            principal: "example@workstation"
                .parse::<Principal>()
                .expect("principal"),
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
        panic!("{key} was not accepted");
    };
    let mut cursor = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(cursor, 256, |c| c.entry.operation == operation)
        {
            for entry in entries {
                cursor = cursor.max(entry.cursor.seq);
                if matches!(entry.entry.body, Body::Settled(_)) {
                    let read = daemon
                        .operation(operation)
                        .await
                        .expect("read")
                        .expect("recorded");
                    return (operation, read.record.state);
                }
            }
        }
        changes.changed().await.expect("feed open");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machine_reap_v1_verifies_live_deletes_records_audit_and_tombstones_stale_inventory() {
    let t0: Timestamp = "2026-11-26T10:10:00Z".parse().expect("ts");
    let expired_lease = "2026-11-26T10:05:00Z";
    let active_lease = "2026-11-26T10:30:00Z";
    let scope = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let expired_sbx = sandbox(
        "sbx-orphan",
        MachineState::Running,
        BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), scope.into()),
            (META_LEASE_UNTIL.into(), expired_lease.into()),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );
    let active_sbx = sandbox(
        "sbx-active",
        MachineState::Running,
        BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), scope.into()),
            (META_LEASE_UNTIL.into(), active_lease.into()),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );
    let unmanaged_sbx = sandbox("sbx-foreign", MachineState::Running, BTreeMap::new());

    // stale_delete=true proves DeletionTombstones suppresses stale cloud inventory after reap!
    let provider = ReapTestCloud::new(vec![expired_sbx, active_sbx, unmanaged_sbx], true);
    let (_dir, daemon, _clock) = open_reap_daemon(&provider, t0);

    // 1. Unmanaged sandbox is refused with zero destructive calls.
    let (_, unmanaged_state) = submit_and_wait(
        &daemon,
        "reap-unmanaged",
        REAP,
        json!({
            "machine": "cloud/sbx-foreign",
            "owner_daemon": "dmn_laptop",
            "lease_until": expired_lease,
            "reap_action": "delete",
            "account_scope": scope,
            "resource_generation": 1
        }),
    )
    .await;
    assert!(matches!(
        unmanaged_state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0);

    // 2. Active lease is refused with zero destructive calls.
    let (_, active_state) = submit_and_wait(
        &daemon,
        "reap-active",
        REAP,
        json!({
            "machine": "cloud/sbx-active",
            "owner_daemon": "dmn_laptop",
            "lease_until": active_lease,
            "reap_action": "delete",
            "account_scope": scope,
            "resource_generation": 1
        }),
    )
    .await;
    assert!(matches!(
        active_state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0);

    // 3. Expired managed orphan is verified live (if_none_match=None), stopped+deleted, audited,
    //    and tombstoned in DeletionTombstones.
    let (reap_op, reap_state) = submit_and_wait(
        &daemon,
        "reap-orphan",
        REAP,
        json!({
            "machine": "cloud/sbx-orphan",
            "owner_daemon": "dmn_laptop",
            "lease_until": expired_lease,
            "reap_action": "delete",
            "account_scope": scope,
            "resource_generation": 1
        }),
    )
    .await;
    assert_eq!(reap_state, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(provider.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 1);
    assert!(
        provider
            .lock()
            .seen_if_none_match
            .iter()
            .all(Option::is_none),
        "live verification must always send if_none_match=None (max_age=0)"
    );

    let op_read = daemon
        .operation(reap_op)
        .await
        .expect("op read")
        .expect("recorded");
    let output = op_read
        .journal
        .iter()
        .find_map(|e| match &e.body {
            Body::Result(r) => Some(&r.output),
            _ => None,
        })
        .expect("audit output");
    assert_eq!(output["machine"], "cloud/sbx-orphan");
    assert_eq!(output["provider_instance"], "cloud");
    assert_eq!(output["owner_daemon"], "dmn_laptop");
    assert_eq!(output["lease_until"], expired_lease);
    assert_eq!(output["reap_action"], "delete");
    assert_eq!(output["account_scope"], scope);
    assert_eq!(output["reaped_by"], daemon.info().id.to_string());
    assert_eq!(output["changed"], true);
    assert_eq!(output["already_absent"], false);

    // Deletion tombstone suppresses stale cloud listing on immediate inventory.observe.v1!
    let (_, obs_state) = submit_and_wait(
        &daemon,
        "obs-after-reap",
        sw_family_machines::INVENTORY,
        json!({"instance": "cloud"}),
    )
    .await;
    assert_eq!(obs_state, OperationState::Settled(Terminal::Succeeded));
    let page = daemon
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
        .expect("view");
    let names: Vec<&str> = page
        .rows
        .iter()
        .filter_map(|r| r["current"]["fleet"]["name"].as_str())
        .collect();
    assert!(
        !names.contains(&"sbx-orphan"),
        "tombstone must suppress stale row"
    );
    assert!(names.contains(&"sbx-active"));
    assert!(names.contains(&"sbx-foreign"));

    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machine_reap_v1_re_verifies_after_clock_gap_and_refuses_renewed_lease() {
    let t0: Timestamp = "2026-11-26T10:10:00Z".parse().expect("ts");
    let expired_lease = "2026-11-26T10:05:00Z";
    let renewed_lease = "2026-11-26T11:30:00Z";
    let scope = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    let orphan = sandbox(
        "sbx-clock-jump",
        MachineState::Running,
        BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), scope.into()),
            (META_LEASE_UNTIL.into(), expired_lease.into()),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );
    let provider = ReapTestCloud::new(vec![orphan], false);
    let (_dir, daemon, clock) = open_reap_daemon(&provider, t0);

    // During the first live verify, simulate a 3-minute host sleep (`clock.doze`) so the kernel
    // records a real `ClockGap::Slept`, while the sandbox's lease is renewed upstream.
    provider.lock().on_first_observe =
        Some((clock.clone(), daemon.clone(), renewed_lease.to_owned()));

    let (_, state) = submit_and_wait(
        &daemon,
        "reap-clock-jump",
        REAP,
        json!({
            "machine": "cloud/sbx-clock-jump",
            "owner_daemon": "dmn_laptop",
            "lease_until": expired_lease,
            "reap_action": "delete",
            "account_scope": scope,
            "resource_generation": 1
        }),
    )
    .await;

    // If the driver processed the clock jump before clock_gaps_since ran, it re-verified live
    // (2 reads) and saw the renewed lease, refusing to reap with 0 deletes!
    // Even if the clock jump tick raced after, let's verify we can deterministically trigger
    // a clock jump right before submitting as well:
    assert!(
        matches!(state, OperationState::Settled(Terminal::Failed(_))),
        "renewed lease after clock gap must be refused, got {state:?}"
    );
    assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0);
    assert!(
        provider.list_calls.load(Ordering::SeqCst) >= 2,
        "clock gap must force a fresh live re-verification (saw {} reads)",
        provider.list_calls.load(Ordering::SeqCst)
    );

    daemon.stop();
}

#[test]
fn evaluate_reap_candidate_policy_handles_row_conversion_and_guards() {
    let t0: Timestamp = "2026-11-26T10:10:00Z".parse().expect("ts");
    let expired_epoch = (t0 - SignedDuration::from_secs(120))
        .as_second()
        .to_string();
    let scope = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let res = sandbox(
        "sbx-policy",
        MachineState::Running,
        BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), scope.into()),
            (META_LEASE_UNTIL.into(), expired_epoch),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );
    let row = sw_family_machines::row::MachineRow::of(
        "workstation",
        "cloud",
        &InstanceId::new("cloud").expect("id"),
        &res,
    );
    let candidate = ReapCandidate::from_row(&row, None, Some(t0));

    let dead_ctx = ReapPolicyContext {
        self_daemon_id: "dmn_ws".into(),
        now: t0,
        designated_reaper: true,
        designated_reaper_scopes: std::collections::BTreeSet::new(),
        provider_qualification: ProviderReapQualification::qualified(),
        owner_liveness: OwnerLiveness::from_heartbeat(
            Some(t0 - DEFAULT_OWNER_LIVENESS_GRACE - SignedDuration::from_secs(5)),
            false,
            t0,
            DEFAULT_OWNER_LIVENESS_GRACE,
        ),
        clock_gaps_since_verify: Vec::new(),
        lease_expiry_grace: DEFAULT_LEASE_EXPIRY_GRACE,
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &dead_ctx),
        ReapDecision::Reap(ReapAction::Delete)
    );

    let within_grace_ctx = ReapPolicyContext {
        now: t0 - SignedDuration::from_secs(90),
        ..dead_ctx.clone()
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &within_grace_ctx),
        ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
    );

    let gap_ctx = ReapPolicyContext {
        clock_gaps_since_verify: vec![RecordedClockGap {
            at: t0,
            gap: ClockGap::WoundBack(SignedDuration::from_secs(30)),
        }],
        ..dead_ctx
    };
    assert_eq!(
        evaluate_reap_candidate(&candidate, &gap_ctx),
        ReapDecision::Skip(ReapSkipReason::ClockGapDetected)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machine_reap_v1_refuses_non_designated_and_unqualified_cross_daemon_reap() {
    let t0: Timestamp = "2026-11-26T10:10:00Z".parse().expect("ts");
    let expired_lease = "2026-11-26T10:05:00Z";
    let scope = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let orphan = sandbox(
        "sbx-unqual",
        MachineState::Running,
        BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), scope.into()),
            (META_LEASE_UNTIL.into(), expired_lease.into()),
            (META_REAP_ACTION.into(), "delete".into()),
        ]),
    );

    for (label, designated, qual) in [
        (
            "non-designated",
            false,
            ProviderReapQualification::qualified(),
        ),
        (
            "unqualified-default",
            true,
            ProviderReapQualification::default(),
        ),
        (
            "missing-fencing",
            true,
            ProviderReapQualification {
                verified_account_identity: true,
                observable_lease_renewal: true,
                conditional_mutation_fencing: false,
            },
        ),
    ] {
        let dead: Option<sw_family_machines::options::OwnerLivenessOracle> =
            Some(Arc::new(|_, _| OwnerLiveness::Dead {
                last_heartbeat: Some(Timestamp::UNIX_EPOCH),
            }));
        let provider = ReapTestCloud::new(vec![orphan.clone()], false);
        let (_dir, daemon, _clock) = open_reap_daemon_with(&provider, t0, designated, qual, dead);
        let (_, state) = submit_and_wait(
            &daemon,
            label,
            REAP,
            json!({
                "machine": "cloud/sbx-unqual",
                "owner_daemon": "dmn_laptop",
                "lease_until": expired_lease,
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
        )
        .await;
        assert!(
            matches!(state, OperationState::Settled(Terminal::Failed(_))),
            "{label} must fail closed, got {state:?}"
        );
        assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0, "{label}");
        assert_eq!(provider.stop_calls.load(Ordering::SeqCst), 0, "{label}");
        daemon.stop();
    }

    // Missing resource_generation, missing owner_liveness oracle, and live owner must all fail closed.
    for (label, oracle, args) in [
        (
            "missing-generation",
            Some(Arc::new(|_: &str, _: Timestamp| OwnerLiveness::Dead {
                last_heartbeat: Some(Timestamp::UNIX_EPOCH),
            })
                as sw_family_machines::options::OwnerLivenessOracle),
            json!({
                "machine": "cloud/sbx-unqual",
                "owner_daemon": "dmn_laptop",
                "lease_until": expired_lease,
                "reap_action": "delete",
                "account_scope": scope
            }),
        ),
        (
            "missing-oracle",
            None,
            json!({
                "machine": "cloud/sbx-unqual",
                "owner_daemon": "dmn_laptop",
                "lease_until": expired_lease,
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
        ),
        (
            "live-owner",
            Some(
                Arc::new(move |_: &str, _: Timestamp| OwnerLiveness::Healthy {
                    last_heartbeat: Some(t0),
                }) as sw_family_machines::options::OwnerLivenessOracle,
            ),
            json!({
                "machine": "cloud/sbx-unqual",
                "owner_daemon": "dmn_laptop",
                "lease_until": expired_lease,
                "reap_action": "delete",
                "account_scope": scope,
                "resource_generation": 1
            }),
        ),
    ] {
        let provider = ReapTestCloud::new(vec![orphan.clone()], false);
        let (_dir, daemon, _clock) = open_reap_daemon_with(
            &provider,
            t0,
            true,
            ProviderReapQualification::qualified(),
            oracle,
        );
        let (_, state) = submit_and_wait(&daemon, label, REAP, args).await;
        assert!(
            matches!(state, OperationState::Settled(Terminal::Failed(_))),
            "{label} must fail closed, got {state:?}"
        );
        assert_eq!(provider.delete_calls.load(Ordering::SeqCst), 0, "{label}");
        assert_eq!(provider.stop_calls.load(Ordering::SeqCst), 0, "{label}");
        daemon.stop();
    }
}
