//! Wave 1b freshness tests for `families/machines`:
//! - Tier 0 write-through & shared `MachineActivityStore` (`ActivitySink` + `last_activity`)
//! - Tier 1 adaptive schedule transitions (`moving` 2→4→8→16→30s, `active` 90s±15s, `quiescent` 15–30m)
//! - Tier 1 zero-churn canonical hash skip + `If-None-Match` / `304 Not Modified`
//! - Tier 3 per-`(instance, query)` singleflight coalescing (10x & 25x simultaneous calls)
//! - Deletion tombstone grace window (suppressed within 60s, `SW_DELETE_RESURRECTED` past 60s)

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compose::{ActivityPhase, ActivitySink, OperationActivity};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Clock, Constraints,
    CoverageScope, Factory, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery,
    Lifecycle, LifecycleAction, LookupContext, MachineState, ManualClock, OperationContext,
    PageCoverage, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    TransitionReceipt, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, Started, driver};
use sw_family_machines::{
    ACTIVE_INTERVAL_SECS, ACTIVE_JITTER_SECS, ContextOptions, FreshnessHandles,
    MOVING_BACKOFF_STEPS_SECS, MachineActivityStore, QUIESCENT_INTERVAL_SECS,
    QUIESCENT_JITTER_SECS, Settings, TransitionKind, register_with_freshness,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::reason::SW_DELETE_RESURRECTED;
use sw_kernel::{
    Admitted, Body, Budget, CapabilityName, CoverageStatus, Disposition, Effect, EffectFuture,
    FoldSpec, Freshness, Intent, IntentKey, KernelConfig, OperationId, OperationState, Principal,
    ReadCause, RngIds, SchemaDoc, Seq, Submitted, Terminal, TerminalKind, ViewRequest,
};
use sw_verb::snapshot::DirectCall;

#[derive(Debug, Default)]
struct FakeState {
    resources: Vec<Resource>,
    etag: Option<String>,
    support_304: bool,
    stale_delete: bool,
    /// A stop answers while the machine still saves its disk, as boat's does after 30 s.
    stop_leaves_moving: bool,
    seen_if_none_match: Vec<Option<String>>,
    delay: Option<(Arc<ManualClock>, SignedDuration)>,
}

#[derive(Debug, Default)]
struct FakeCloud {
    state: Mutex<FakeState>,
    list_calls: AtomicUsize,
}

impl FakeCloud {
    fn new(resources: Vec<Resource>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                resources,
                ..FakeState::default()
            }),
            list_calls: AtomicUsize::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn calls(&self) -> usize {
        self.list_calls.load(Ordering::SeqCst)
    }
}

fn make_resource(name: &str, state: MachineState, generation: u64) -> Resource {
    Resource {
        id: ResourceId(format!("res_cloud_{name}")),
        name: name.to_owned(),
        external_id: Some(format!("ext-{name}")),
        generation: ResourceGeneration(generation),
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
        metadata: BTreeMap::new(),
    }
}

impl Inventory for FakeCloud {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let (delay, page) = {
            let mut st = self.lock();
            st.seen_if_none_match.push(query.if_none_match.clone());
            let matched = st.support_304
                && st.etag.is_some()
                && query.if_none_match.as_deref() == st.etag.as_deref();
            let page = if matched {
                InventoryPage {
                    resources: Vec::new(),
                    coverage: Vec::new(),
                    etag: st.etag.clone(),
                    not_modified: true,
                }
            } else {
                InventoryPage {
                    resources: st.resources.clone(),
                    coverage: vec![PageCoverage {
                        scope: CoverageScope::Inventory,
                        status: CoverageStatus::Checked,
                        complete: true,
                        detail: None,
                    }],
                    etag: st.etag.clone(),
                    not_modified: false,
                }
            };
            (st.delay.clone(), page)
        };
        Box::pin(async move {
            if let Some((clock, d)) = delay {
                clock.sleep(d).await;
            }
            Ok(page)
        })
    }
}

impl Lifecycle for FakeCloud {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut st = self.lock();
        let next = match request.action {
            LifecycleAction::Start => MachineState::Running,
            LifecycleAction::Stop if st.stop_leaves_moving => MachineState::Moving {
                native: "archiving".into(),
            },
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

impl Allocator for FakeCloud {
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
            AllocationRequest::Create { name, .. } => {
                let name = name.unwrap_or_else(|| "created".into());
                let res = make_resource(&name, MachineState::Stopped, 1);
                st.resources.push(res.clone());
                Ok(AllocationReceipt {
                    action: Action::CREATE,
                    resource: res,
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

fn cloud_instance(id: &str, provider: &Arc<FakeCloud>) -> Instance {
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
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory);
    inst.inventory = Some(provider.clone());
    inst.lifecycle = Some(provider.clone());
    inst.allocator = Some(provider.clone());
    inst
}

fn test_policy() -> Policy {
    Policy {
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
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    schedules: Vec<sw_core::StartRead>,
    handles: FreshnessHandles,
}

fn open_rig(provider: &Arc<FakeCloud>, start_ts: Timestamp) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(start_ts));
    let handles = FreshnessHandles::new();
    let mut composer = Composer::new();
    composer.instance(cloud_instance("cloud", provider));
    register_with_freshness(
        &mut composer,
        &Settings {
            host: "gate".into(),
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
        handles.clone(),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: test_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(99)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    Rig {
        _dir: dir,
        daemon,
        clock,
        schedules: composition.schedules,
        handles,
    }
}

async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    changes
        .changed()
        .await
        .unwrap_or_else(|err| panic!("{what}: feed closed: {err}"));
}

async fn start_inventory_schedule(rig: &Rig) -> OperationId {
    let inv: Vec<_> = rig
        .schedules
        .iter()
        .filter(|s| s.capability.as_str() == sw_family_machines::INVENTORY_POLL)
        .cloned()
        .collect();
    assert_eq!(inv.len(), 1);
    let (_, answer) = rig
        .daemon
        .submit_schedules(&inv)
        .await
        .into_iter()
        .next()
        .expect("one schedule");
    match answer.expect("accepted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected: {other:?}"),
    }
}

async fn wait_next_read_count(
    daemon: &Daemon,
    op: OperationId,
    min_next_reads: usize,
) -> Timestamp {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon.operation(op).await.expect("read").expect("recorded");
        let next_reads = read
            .journal
            .iter()
            .filter(|e| {
                matches!(
                    e.body,
                    Body::Admitted(Admitted::NextRead {
                        cause: ReadCause::Scheduled,
                        ..
                    })
                )
            })
            .count();
        if next_reads >= min_next_reads
            && let Some(next_at) = read.record.schedule.as_ref().and_then(|s| s.next_at)
        {
            return next_at;
        }
        committed(&mut changes, "waiting for next scheduled read").await;
    }
    panic!("never reached {min_next_reads} scheduled reads");
}

async fn wait_settled(daemon: &Daemon, id: OperationId) -> OperationState {
    // Wait until Body::Settled is published on the feed, which runs right after
    // activity::emit in the driver loop so ActivitySink observers are guaranteed up to date.
    let mut cursor = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(cursor, 256, |c| c.entry.operation == id)
        {
            for entry in entries {
                cursor = cursor.max(entry.cursor.seq);
                if matches!(entry.entry.body, Body::Settled(_)) {
                    return daemon
                        .operation(id)
                        .await
                        .expect("read")
                        .expect("recorded")
                        .record
                        .state;
                }
            }
        }
        committed(&mut changes, "operation never settled").await;
    }
}

async fn view_page(daemon: &Daemon, view: &str) -> sw_kernel::ViewPage {
    daemon
        .view(ViewRequest {
            view: view.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::new(),
            context: Default::default(),
        })
        .await
        .expect("view")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adaptive_schedule_transitions_moving_active_and_quiescent() {
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let provider = FakeCloud::new(vec![make_resource(
        "dev-1",
        MachineState::Moving {
            native: "starting".into(),
        },
        1,
    )]);
    let rig = open_rig(&provider, t0);
    let op = start_inventory_schedule(&rig).await;

    // 5 consecutive moving polls: backoff 2s -> 4s -> 8s -> 16s -> 30s, then clamped at 30s.
    let expected_steps = [2_i64, 4, 8, 16, 30, 30];
    assert_eq!(MOVING_BACKOFF_STEPS_SECS, &[2, 4, 8, 16, 30]);
    let mut now = t0;
    for (idx, want_secs) in expected_steps.iter().enumerate() {
        let next_at = wait_next_read_count(&rig.daemon, op, idx + 1).await;
        let delta = next_at.duration_since(now).as_secs();
        assert_eq!(
            delta, *want_secs,
            "moving step {idx} expected {want_secs}s, got {delta}s"
        );
        rig.clock.advance(SignedDuration::from_secs(delta));
        rig.daemon.tick();
        now = next_at;
    }

    // Settle to running -> active interval 90s + jitter in [0, 15s].
    provider.lock().resources = vec![make_resource("dev-1", MachineState::Running, 2)];
    let active_next = wait_next_read_count(&rig.daemon, op, expected_steps.len() + 1).await;
    let active_delta = active_next.duration_since(now).as_secs();
    assert!(
        (i64::from(ACTIVE_INTERVAL_SECS)..=i64::from(ACTIVE_INTERVAL_SECS + ACTIVE_JITTER_SECS))
            .contains(&active_delta),
        "expected active delta in 90..=105s, got {active_delta}s"
    );

    // Stop all machines -> quiescent interval 1200s + jitter in [0, 180s] (within 15m-30m).
    provider.lock().resources = vec![make_resource("dev-1", MachineState::Stopped, 3)];
    rig.clock.advance(SignedDuration::from_secs(active_delta));
    rig.daemon.tick();
    now = active_next;
    let quiescent_next = wait_next_read_count(&rig.daemon, op, expected_steps.len() + 2).await;
    let quiescent_delta = quiescent_next.duration_since(now).as_secs();
    assert!(
        (i64::from(QUIESCENT_INTERVAL_SECS)
            ..=i64::from(QUIESCENT_INTERVAL_SECS + QUIESCENT_JITTER_SECS))
            .contains(&quiescent_delta),
        "expected quiescent delta in 1200..=1380s, got {quiescent_delta}s"
    );
    assert!((900..=1800).contains(&quiescent_delta));

    // New moving transition resets adaptive backoff back to 2s.
    provider.lock().resources = vec![make_resource(
        "dev-1",
        MachineState::Moving {
            native: "starting".into(),
        },
        4,
    )];
    rig.clock
        .advance(SignedDuration::from_secs(quiescent_delta));
    rig.daemon.tick();
    now = quiescent_next;
    let reset_next = wait_next_read_count(&rig.daemon, op, expected_steps.len() + 3).await;
    assert_eq!(reset_next.duration_since(now).as_secs(), 2);

    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_churn_inventory_hash_skip_and_etag_304_avoid_duplicate_journal_rows() {
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let mut res = make_resource("dev-1", MachineState::Running, 1);
    res.metadata.insert("sw.managed".into(), "true".into());
    res.metadata.insert("forge.owner".into(), "dmn_test".into());
    let provider = FakeCloud::new(vec![res]);
    {
        let mut st = provider.lock();
        st.etag = Some("\"etag-v1\"".into());
        st.support_304 = true;
    }

    let rig = open_rig(&provider, t0);
    let op = start_inventory_schedule(&rig).await;

    let mut next_at = wait_next_read_count(&rig.daemon, op, 1).await;
    let mut now = t0;

    // Poll 1 populated the machines View including Resource::metadata.
    let page = view_page(&rig.daemon, "machines").await;
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["current"]["metadata"]["sw.managed"], "true");
    assert_eq!(
        page.rows[0]["current"]["metadata"]["forge.owner"],
        "dmn_test"
    );

    // Advance through 8 unchanged ticks (304 Not Modified via If-None-Match).
    for cycle in 2..=9 {
        let delta = next_at.duration_since(now).as_secs();
        rig.clock.advance(SignedDuration::from_secs(delta));
        rig.daemon.tick();
        now = next_at;
        next_at = wait_next_read_count(&rig.daemon, op, cycle).await;
    }

    // Verify provider received If-None-Match on polls 2..=9.
    {
        let st = provider.lock();
        assert_eq!(st.seen_if_none_match[0], None);
        assert!(
            st.seen_if_none_match[1..]
                .iter()
                .all(|hdr| hdr.as_deref() == Some("\"etag-v1\"")),
            "{:?}",
            st.seen_if_none_match
        );
    }

    // Zero churn: still only 1 Result, 1 Receipt, 1 Published entry in SQLite journal!
    let op_read = rig.daemon.operation(op).await.expect("op").expect("rec");
    let results = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    let receipts = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Receipt(_)))
        .count();
    let published = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Published(_)))
        .count();
    assert_eq!((results, receipts, published), (1, 1, 1));

    // In-memory last_verified_at advanced so coverage stays Current at `now`.
    let page = view_page(&rig.daemon, "machines").await;
    assert_eq!(page.coverage[0].freshness, Freshness::Current);
    assert_eq!(page.coverage[0].observed_at, Some(now));

    // Also test identical non-304 payload (support_304 = false): canonical hash skip still holds!
    provider.lock().support_304 = false;
    let delta = next_at.duration_since(now).as_secs();
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon.tick();
    now = next_at;
    next_at = wait_next_read_count(&rig.daemon, op, 10).await;
    let op_read = rig.daemon.operation(op).await.expect("op").expect("rec");
    let results = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!(results, 1, "identical non-304 payload must also skip write");

    // Material change (new etag + stopped state) publishes immediately (results == 2).
    {
        let mut st = provider.lock();
        st.etag = Some("\"etag-v2\"".into());
        st.resources = vec![make_resource("dev-1", MachineState::Stopped, 2)];
    }
    let delta = next_at.duration_since(now).as_secs();
    rig.clock.advance(SignedDuration::from_secs(delta));
    rig.daemon.tick();
    let _ = wait_next_read_count(&rig.daemon, op, 11).await;
    let op_read = rig.daemon.operation(op).await.expect("op").expect("rec");
    let results = op_read
        .journal
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!(results, 2);
    let page = view_page(&rig.daemon, "machines").await;
    assert_eq!(page.rows[0]["current"]["observed"], "stopped");

    rig.daemon.stop();
}

#[tokio::test(flavor = "current_thread")]
async fn singleflight_coalesces_10x_and_25x_concurrent_inventory_calls() {
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(t0));
    let provider = FakeCloud::new(vec![make_resource("dev-1", MachineState::Running, 1)]);
    provider.lock().delay = Some((clock.clone(), SignedDuration::from_millis(50)));

    let mut composer = Composer::new();
    composer.instance(cloud_instance("cloud", &provider));
    register_with_freshness(
        &mut composer,
        &Settings {
            host: "gate".into(),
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
        FreshnessHandles::new(),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let decl = composition
        .registry
        .get(&CapabilityName::new(sw_family_machines::INVENTORY).expect("cap"))
        .expect("registered")
        .clone();
    let Effect::RepeatableRead(handler) = &decl.effect else {
        panic!("expected repeatable read");
    };

    // Wave 1: 10x simultaneous callers against 50ms upstream list -> exactly 1 upstream call.
    let barrier10 = Arc::new(tokio::sync::Barrier::new(11));
    let mut set10 = tokio::task::JoinSet::new();
    for i in 0..10_u16 {
        let decl = decl.clone();
        let handler = handler.clone();
        let barrier = barrier10.clone();
        set10.spawn(async move {
            let direct = DirectCall::new(
                &decl,
                OperationId::from_parts(Timestamp::UNIX_EPOCH, u128::from(i) + 1),
                json!({"instance": "cloud"}),
            )
            .expect("call");
            let fut = handler.interact(direct.call(), None);
            barrier.wait().await;
            fut.await
        });
    }
    barrier10.wait().await;
    // Wait until the leader has entered the upstream call and all followers are queued.
    for _ in 0..10_000 {
        if provider.calls() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        provider.calls() >= 1,
        "wave 1 leader never entered upstream call"
    );
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    clock.advance(SignedDuration::from_millis(50));
    let mut ok_count = 0;
    while let Some(res) = set10.join_next().await {
        let interacted = res.expect("join").expect("ok");
        assert!(matches!(interacted, sw_kernel::Interacted::Done(_)));
        ok_count += 1;
    }
    assert_eq!(ok_count, 10);
    assert_eq!(
        provider.calls(),
        1,
        "10x concurrent calls must share 1 list()"
    );

    // Wave 2: 25x simultaneous callers against 150ms upstream list -> exactly 1 more upstream call.
    provider.lock().delay = Some((clock.clone(), SignedDuration::from_millis(150)));
    let barrier25 = Arc::new(tokio::sync::Barrier::new(26));
    let mut set25 = tokio::task::JoinSet::new();
    for i in 0..25_u16 {
        let decl = decl.clone();
        let handler = handler.clone();
        let barrier = barrier25.clone();
        set25.spawn(async move {
            let direct = DirectCall::new(
                &decl,
                OperationId::from_parts(Timestamp::UNIX_EPOCH, u128::from(i) + 100),
                json!({"instance": "cloud"}),
            )
            .expect("call");
            let fut = handler.interact(direct.call(), None);
            barrier.wait().await;
            fut.await
        });
    }
    barrier25.wait().await;
    for _ in 0..10_000 {
        if provider.calls() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        provider.calls() >= 2,
        "wave 2 leader never entered upstream call"
    );
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    clock.advance(SignedDuration::from_millis(150));
    let mut ok25 = 0;
    while let Some(res) = set25.join_next().await {
        let interacted = res.expect("join").expect("ok");
        assert!(matches!(interacted, sw_kernel::Interacted::Done(_)));
        ok25 += 1;
    }
    assert_eq!(ok25, 25);
    assert_eq!(
        provider.calls(),
        2,
        "25x concurrent calls must share 1 list()"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_tombstone_suppresses_within_60s_and_emits_resurrected_past_60s() {
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");
    let provider = FakeCloud::new(vec![
        make_resource("ghost-1", MachineState::Stopped, 1),
        make_resource("keeper-1", MachineState::Running, 1),
    ]);
    // Simulate eventual-consistency stale provider that keeps returning ghost-1 after delete!
    provider.lock().stale_delete = true;

    let rig = open_rig(&provider, t0);
    let inv_op = start_inventory_schedule(&rig).await;
    let _ = wait_next_read_count(&rig.daemon, inv_op, 1).await;
    let mut now = t0;

    // Both machines appear initially.
    assert_eq!(view_page(&rig.daemon, "machines").await.rows.len(), 2);

    // Delete ghost-1 via machine.delete.v1.
    let del_submit = rig
        .daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("del-ghost-1").expect("key"),
            capability: CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            arguments: json!({"machine": "cloud/ghost-1", "instance": "cloud"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit delete");
    let del_op = del_submit.operation();
    assert_eq!(
        wait_settled(&rig.daemon, del_op).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    // ActivitySink recorded the tombstone when machine.delete.v1 settled Succeeded.
    assert!(rig.handles.tombstones.is_suppressed(
        "cloud",
        "ghost-1",
        now + SignedDuration::from_secs(30)
    ));

    // Poll at t0 + 30s (within 60s grace window): ghost-1 MUST stay suppressed!
    rig.clock.advance(SignedDuration::from_secs(30));
    now += SignedDuration::from_secs(30);
    rig.daemon
        .deliver(
            inv_op,
            sw_kernel::OperationIntent::Trigger {
                key: IntentKey::new("poll-within-grace").expect("key"),
            },
            "example@gate".parse::<Principal>().expect("principal"),
        )
        .await
        .expect("trigger");
    let _ = wait_next_read_count(&rig.daemon, inv_op, 2).await;
    let within_page = view_page(&rig.daemon, "machines").await;
    assert_eq!(
        within_page.rows.len(),
        1,
        "ghost-1 must be suppressed within 60s: {:?}",
        within_page.rows
    );
    assert_eq!(within_page.rows[0]["current"]["machine"], "cloud/keeper-1");
    assert!(rig.handles.tombstones.alerts().is_empty());

    // Advance past 60s grace window (t0 + 65s): ghost-1 STILL listed -> show truth + alert!
    rig.clock.advance(SignedDuration::from_secs(35));
    let _ = now + SignedDuration::from_secs(35);
    rig.daemon
        .deliver(
            inv_op,
            sw_kernel::OperationIntent::Trigger {
                key: IntentKey::new("poll-past-grace").expect("key"),
            },
            "example@gate".parse::<Principal>().expect("principal"),
        )
        .await
        .expect("trigger");
    let _ = wait_next_read_count(&rig.daemon, inv_op, 3).await;

    let past_page = view_page(&rig.daemon, "machines").await;
    assert_eq!(
        past_page.rows.len(),
        2,
        "truth must be shown past 60s grace"
    );
    let alerts = rig.handles.tombstones.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].reason, SW_DELETE_RESURRECTED);
    assert_eq!(alerts[0].machine, "cloud/ghost-1");

    // Kernel notifications View must also carry the alerting row.
    let notif_page = view_page(&rig.daemon, sw_kernel::notify::VIEW).await;
    let resurrected_notif = notif_page
        .rows
        .iter()
        .find(|r| {
            r["rule"] == sw_family_machines::DELETE_RESURRECTED_RULE_ID
                || r["rule"] == sw_family_machines::DELETE_RESURRECTED_POLL_RULE_ID
        })
        .unwrap_or_else(|| panic!("expected resurrection notification: {:?}", notif_page.rows));
    assert_eq!(resurrected_notif["alert"], true, "{resurrected_notif}");
    assert_eq!(
        resurrected_notif["current"]["reason"],
        SW_DELETE_RESURRECTED.as_str()
    );

    rig.daemon.stop();
}

#[test]
fn tier0_activity_store_tracks_all_capabilities_and_projects_in_flight_states() {
    let mut qualifiers = BTreeMap::new();
    qualifiers.insert("boat".into(), "boat-dev".into());
    qualifiers.insert("boat-dev".into(), "boat-dev".into());
    let store = MachineActivityStore::with_wiring("local", qualifiers, None);
    let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");

    let ops = [
        (
            sw_names::MACHINE_CREATE_V1,
            Some(TransitionKind::Creating),
            1,
        ),
        (
            sw_names::MACHINE_START_V1,
            Some(TransitionKind::Starting),
            2,
        ),
        (sw_names::MACHINE_STOP_V1, Some(TransitionKind::Stopping), 3),
        (
            sw_names::MACHINE_DELETE_V1,
            Some(TransitionKind::Deleting),
            4,
        ),
        (sw_names::MACHINE_EXEC_V1, None, 5),
        ("machine.cp.v1", None, 6),
        (sw_names::MACHINE_FORWARD_V1, None, 7),
        (sw_names::WORKSPACE_EDIT_V1, None, 8),
        (sw_names::WORKSPACE_RUN_V1, None, 9),
    ];

    for (cap, expected_tr, step) in ops {
        let at_begin = t0 + SignedDuration::from_secs(step * 10);
        let at_end = at_begin + SignedDuration::from_secs(5);
        let op = OperationId::from_parts(at_begin, step as u128);
        store.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new(cap).expect("cap"),
            target_machine: Some("boat/dev-1".into()),
            phase: ActivityPhase::Begun,
            at: at_begin,
        });
        assert_eq!(store.last_activity("boat-dev", "dev-1"), Some(at_begin));
        if let Some(kind) = expected_tr {
            assert_eq!(
                store.in_flight_for("boat-dev", "dev-1").map(|t| t.kind),
                Some(kind),
                "expected in-flight {kind:?} for {cap}"
            );
            let mut rows = Vec::new();
            store.project_rows("boat-dev", "gate", "boat", &mut rows);
            if kind == TransitionKind::Creating {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].observed, "creating");
                assert_eq!(rows[0].fleet.state, "creating");
            }
        }
        store.on_operation_activity(&OperationActivity {
            operation: op,
            capability: CapabilityName::new(cap).expect("cap"),
            target_machine: Some("boat/dev-1".into()),
            phase: ActivityPhase::Settled(TerminalKind::Succeeded),
            at: at_end,
        });
        assert_eq!(store.last_activity("boat-dev", "dev-1"), Some(at_end));
        assert_eq!(store.in_flight_for("boat-dev", "dev-1"), None);
    }

    // Non-activity capabilities like inventory.observe.v1 must not bump last_activity.
    let later = t0 + SignedDuration::from_secs(999);
    store.on_operation_activity(&OperationActivity {
        operation: OperationId::from_parts(later, 99),
        capability: CapabilityName::new(sw_family_machines::INVENTORY).expect("cap"),
        target_machine: Some("boat/dev-1".into()),
        phase: ActivityPhase::Settled(TerminalKind::Succeeded),
        at: later,
    });
    assert_ne!(store.last_activity("boat-dev", "dev-1"), Some(later));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_then_immediate_recreate_same_name_appears_immediately_without_tombstone_suppression()
 {
    let t0: Timestamp = "2026-12-04T01:00:00Z".parse().expect("ts");
    let mut initial = make_resource("recreate-1", MachineState::Stopped, 1);
    initial.external_id = Some("ext-old-container".into());
    let provider = FakeCloud::new(vec![initial]);

    let rig = open_rig(&provider, t0);
    let inv_op = start_inventory_schedule(&rig).await;
    let _ = wait_next_read_count(&rig.daemon, inv_op, 1).await;
    assert_eq!(view_page(&rig.daemon, "machines").await.rows.len(), 1);

    // 1. Delete recreate-1 via machine.delete.v1.
    let del_submit = rig
        .daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("del-recreate-1").expect("key"),
            capability: CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            arguments: json!({"machine": "cloud/recreate-1", "instance": "cloud"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit delete");
    assert_eq!(
        wait_settled(&rig.daemon, del_submit.operation()).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    // 2. Immediately recreate the exact same name within the 60s grace window.
    rig.clock.advance(SignedDuration::from_secs(2));
    let create_submit = rig
        .daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("create-recreate-1").expect("key"),
            capability: CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            arguments: json!({"machine": "recreate-1", "instance": "cloud"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit create");
    assert_eq!(
        wait_settled(&rig.daemon, create_submit.operation()).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    // 3. Poll immediately (still well inside the 60s grace window): recreated row MUST be visible.
    rig.clock.advance(SignedDuration::from_secs(3));
    rig.daemon
        .deliver(
            inv_op,
            sw_kernel::OperationIntent::Trigger {
                key: IntentKey::new("poll-after-recreate").expect("key"),
            },
            "example@gate".parse::<Principal>().expect("principal"),
        )
        .await
        .expect("trigger");
    let _ = wait_next_read_count(&rig.daemon, inv_op, 2).await;

    let page = view_page(&rig.daemon, "machines").await;
    assert_eq!(
        page.rows.len(),
        1,
        "recreated machine must appear immediately in machines View: {:?}",
        page.rows
    );
    assert_eq!(page.rows[0]["current"]["machine"], "cloud/recreate-1");
    assert!(rig.handles.tombstones.alerts().is_empty());

    // 4. Advance past 60s grace window: must NEVER fire a false SW_DELETE_RESURRECTED alert.
    rig.clock.advance(SignedDuration::from_secs(65));
    rig.daemon
        .deliver(
            inv_op,
            sw_kernel::OperationIntent::Trigger {
                key: IntentKey::new("poll-recreate-past-grace").expect("key"),
            },
            "example@gate".parse::<Principal>().expect("principal"),
        )
        .await
        .expect("trigger");
    let _ = wait_next_read_count(&rig.daemon, inv_op, 3).await;
    assert!(rig.handles.tombstones.alerts().is_empty());

    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_running_machine_with_stop_first_succeeds_without_force() {
    deletes_a_running_machine(false).await;
}

/// The kind's own delete waits for a machine its stop left moving, so the family hands it on
/// and does not refuse: nobody asks a second time, and the machine would stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_goes_on_from_a_stop_that_left_the_machine_moving() {
    deletes_a_running_machine(true).await;
}

async fn deletes_a_running_machine(stop_leaves_moving: bool) {
    let t0: Timestamp = "2026-12-04T01:00:00Z".parse().expect("ts");
    let provider = FakeCloud::new(vec![make_resource("run-1", MachineState::Running, 1)]);
    provider.lock().stop_leaves_moving = stop_leaves_moving;
    let rig = open_rig(&provider, t0);

    let del_submit = rig
        .daemon
        .submit(Intent {
            principal: "example@gate".parse::<Principal>().expect("principal"),
            delegation: None,
            parent: None,
            key: IntentKey::new("del-stop-first").expect("key"),
            capability: CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            arguments: json!({
                "machine": "cloud/run-1",
                "instance": "cloud",
                "stop_first": true
            }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit delete with stop_first");
    assert_eq!(
        wait_settled(&rig.daemon, del_submit.operation()).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert!(
        provider.lock().resources.is_empty(),
        "running machine should have been stopped and deleted cleanly without force"
    );

    rig.daemon.stop();
}
