//! End-to-end Wave 3b (`w3-cross-reap`) tests: "when my laptop sleeps with a billed sandbox".
//!
//! Simulates two federated daemons (Workstation + Laptop) sharing a mock cloud `account_scope`
//! over real local HTTP (`/v1/peers/heartbeat` and `/v1/peers/crdt/sync`):
//! - While Laptop is heartbeating, Workstation NEVER reaps the sandbox even past `lease_until`.
//! - Unmanaged sandboxes (missing `sw.managed=true`) and sandboxes missing `forge.lease_until`
//!   are NEVER reaped even when Laptop goes dark.
//! - When Laptop sleeps and time advances past `lease_until` + liveness grace, Workstation
//!   (elected HRW primary) verifies live (`max_age=0`), executes `delete`, records a durable
//!   audit receipt and merges a CRDT tombstone.
//! - When Laptop wakes up and syncs CRDT over HTTP (even with clock skew and stale local Running
//!   state), tombstone dominance converges cleanly with 0 leaks, 0 resurrection, and 0 duplicate
//!   provider calls.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use sw_core::DaemonSlot;
use sw_federation::crdt::{exchange_crdt_over_http, fetch_heartbeat_over_http, local_sync_router};
use sw_federation::links::Answer;
use sw_federation::reaper::{
    CrossDaemonReaper, LiveResourceObservation, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED,
    META_OWNER_DAEMON, META_REAP_ACTION, ReapAuditRecord, ReapConfig, ReapExecutor, ReapFuture,
    ReapKind, ReapSkipReason, ReapTarget,
};
use sw_federation::{
    DEFAULT_LIVENESS_THRESHOLD, Federation, Listener, NodeRole, Peer, RemoteResourceDelta,
    RemoteResourceKey, RemoteResourceState, Role,
};
use sw_kernel::{ClockGap, DaemonId, RecordedClockGap};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SCOPE_CLOUD: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::from_second(1_794_100_000 + offset_secs).expect("valid timestamp")
}

fn daemon_id(seed: u128) -> DaemonId {
    DaemonId::from_parts(ts(0), seed)
}

fn peer_record(id: DaemonId, role: NodeRole, scopes: Vec<String>, at: Timestamp) -> Peer {
    Peer {
        daemon: id.to_string(),
        epoch: 1,
        node: format!("node-{id}"),
        login: None,
        tags: Vec::new(),
        roles: vec![Role::Authority, Role::Catalogue],
        display_name: None,
        address: Some(format!("{id}.example.ts.net")),
        endpoints: Vec::new(),
        build: Some("test".into()),
        this: false,
        enrolled_at: at,
        revoked_at: None,
        quarantined: None,
        node_role: role,
        account_scopes: scopes,
        release: None,
        protocols: None,
        contexts: Vec::new(),
        bundles: Vec::new(),
        update_status: None,
    }
}

struct LocalNode {
    id: DaemonId,
    fed: Arc<Federation>,
    addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    server: tokio::task::JoinSet<()>,
}

impl LocalNode {
    async fn start(id: DaemonId, role: NodeRole, scopes: Vec<String>, now: Timestamp) -> Self {
        let fed = Arc::new(Federation::new(
            DaemonSlot::default(),
            None,
            Listener::off(),
            None,
            Vec::new(),
        ));
        fed.set_standalone_identity(id, now);
        fed.set_node_role(role);
        fed.set_account_scopes(scopes);
        let mut node = Self {
            id,
            fed,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            shutdown: None,
            server: tokio::task::JoinSet::new(),
        };
        node.boot().await;
        node
    }

    async fn boot(&mut self) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let app = local_sync_router(self.fed.clone());
        let (tx, rx) = oneshot::channel::<()>();
        self.server.spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        self.addr = addr;
        self.shutdown = Some(tx);
    }

    async fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        while self.server.join_next().await.is_some() {}
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn enroll_peer(&self, peer_id: DaemonId, role: NodeRole, scopes: Vec<String>, now: Timestamp) {
        self.fed
            .links
            .know(&peer_record(peer_id, role, scopes, now), now);
    }
}

async fn poll_heartbeat(
    client: &reqwest::Client,
    observer: &LocalNode,
    target_id: DaemonId,
    target_url: &str,
    now: Timestamp,
) {
    observer.fed.set_standalone_now(now);
    let outcome = match fetch_heartbeat_over_http(client, target_url).await {
        Ok(hb) => {
            if let Some(remote_hlc) = &hb.hlc {
                let _ = observer.fed.receive_hlc(remote_hlc);
            }
            Ok(Answer {
                at: now,
                epoch: hb.epoch,
                build: hb.build,
                api: None,
                heartbeat_at: hb.heartbeat_at,
                meta: sw_federation::wire::PeerHelloMeta {
                    node_role: hb.node_role,
                    account_scopes: hb.account_scopes,
                    hlc: hb.hlc,
                    draining: hb.draining,
                },
            })
        }
        Err(err) => Err(err),
    };
    observer
        .fed
        .links
        .record(&target_id.to_string(), now, outcome);
}

#[derive(Debug, Clone)]
struct MockCloudSandbox {
    state: String,
    generation: u64,
    metadata: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct MockCloudState {
    sandboxes: BTreeMap<String, MockCloudSandbox>,
    now: Timestamp,
    audit_log: Vec<ReapAuditRecord>,
    /// Optional scripted clock gap injected once on the first live verification.
    pending_clock_gap: Option<(RecordedClockGap, Option<Timestamp>)>,
}

struct MockCloudExecutor {
    state: Mutex<MockCloudState>,
    verify_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    stop_calls: AtomicUsize,
}

impl MockCloudExecutor {
    fn new(now: Timestamp) -> Self {
        Self {
            state: Mutex::new(MockCloudState {
                now,
                ..MockCloudState::default()
            }),
            verify_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockCloudState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn insert(&self, id: &str, sandbox: MockCloudSandbox) {
        self.lock().sandboxes.insert(id.to_owned(), sandbox);
    }

    fn set_now(&self, now: Timestamp) {
        self.lock().now = now;
    }
}

impl ReapExecutor for MockCloudExecutor {
    fn verify_live<'a>(
        &'a self,
        target: &'a ReapTarget,
    ) -> ReapFuture<'a, Result<LiveResourceObservation, String>> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        let st = self.lock();
        let obs = match st.sandboxes.get(&target.key.external_id) {
            Some(sbx) => LiveResourceObservation {
                exists: true,
                state: sbx.state.clone(),
                provider_generation: sbx.generation,
                metadata: sbx.metadata.clone(),
                verified_at: st.now,
            },
            None => LiveResourceObservation {
                exists: false,
                state: "deleted".into(),
                provider_generation: target.provider_generation,
                metadata: BTreeMap::new(),
                verified_at: st.now,
            },
        };
        Box::pin(async move { Ok(obs) })
    }

    fn clock_gaps_since<'a>(
        &'a self,
        since: Timestamp,
    ) -> ReapFuture<'a, Result<Vec<RecordedClockGap>, String>> {
        let mut st = self.lock();
        let gaps = if let Some((gap, renew_lease)) = st.pending_clock_gap.take() {
            if let Some(new_lease) = renew_lease {
                for sbx in st.sandboxes.values_mut() {
                    if sbx.metadata.contains_key(META_LEASE_UNTIL) {
                        sbx.metadata
                            .insert(META_LEASE_UNTIL.into(), new_lease.to_string());
                    }
                }
            }
            if gap.at >= since {
                vec![gap]
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Box::pin(async move { Ok(gaps) })
    }

    fn execute_reap<'a>(
        &'a self,
        target: &'a ReapTarget,
        reaped_by: &'a str,
    ) -> ReapFuture<'a, Result<ReapAuditRecord, String>> {
        let mut st = self.lock();
        let (changed, already_absent) = match target.reap_action {
            ReapKind::Delete => {
                self.delete_calls.fetch_add(1, Ordering::SeqCst);
                let removed = st.sandboxes.remove(&target.key.external_id).is_some();
                (removed, !removed)
            }
            ReapKind::Stop => {
                self.stop_calls.fetch_add(1, Ordering::SeqCst);
                match st.sandboxes.get_mut(&target.key.external_id) {
                    Some(sbx) => {
                        let changed = sbx.state != "stopped";
                        sbx.state = "stopped".into();
                        (changed, false)
                    }
                    None => (false, true),
                }
            }
        };
        let record = ReapAuditRecord {
            machine: format!("{}/{}", target.key.provider_kind, target.key.external_id),
            provider_instance: target.key.provider_kind.clone(),
            owner_daemon: target.owner_daemon.clone(),
            lease_until: target.lease_until,
            reap_action: target.reap_action,
            account_scope: target.account_scope.clone(),
            reaped_by: reaped_by.to_owned(),
            changed,
            already_absent,
        };
        st.audit_log.push(record.clone());
        Box::pin(async move { Ok(record) })
    }
}

#[tokio::test]
async fn laptop_sleeps_with_billed_sandbox_reaped_by_workstation_and_converges_on_wake() {
    let client = reqwest::Client::new();
    let t0 = ts(100);
    let lease_until = ts(160);
    let scopes = vec![SCOPE_CLOUD.to_owned()];

    let workstation =
        LocalNode::start(daemon_id(101), NodeRole::Workstation, scopes.clone(), t0).await;
    let mut laptop = LocalNode::start(daemon_id(202), NodeRole::Laptop, scopes.clone(), t0).await;

    workstation.enroll_peer(laptop.id, NodeRole::Laptop, scopes.clone(), t0);
    laptop.enroll_peer(workstation.id, NodeRole::Workstation, scopes.clone(), t0);
    poll_heartbeat(&client, &workstation, laptop.id, &laptop.base_url(), t0).await;
    poll_heartbeat(
        &client,
        &laptop,
        workstation.id,
        &workstation.base_url(),
        t0,
    )
    .await;

    let cloud = MockCloudExecutor::new(t0);

    // 1. Billed managed sandbox owned by Laptop with short lease & reap_action=delete.
    let billed_key = RemoteResourceKey::new(SCOPE_CLOUD, "cloud-a", "sbx-billed");
    let billed_meta = BTreeMap::from([
        (META_MANAGED.into(), "true".into()),
        (META_OWNER_DAEMON.into(), laptop.id.to_string()),
        (META_ACCOUNT_SCOPE.into(), SCOPE_CLOUD.into()),
        (META_LEASE_UNTIL.into(), lease_until.to_string()),
        (META_REAP_ACTION.into(), "delete".into()),
    ]);
    cloud.insert(
        "sbx-billed",
        MockCloudSandbox {
            state: "running".into(),
            generation: 1,
            metadata: billed_meta.clone(),
        },
    );

    // 2. Unmanaged foreign sandbox (missing sw.managed=true) — MUST NEVER be reaped!
    let unmanaged_key = RemoteResourceKey::new(SCOPE_CLOUD, "cloud-a", "sbx-unmanaged");
    let unmanaged_meta = BTreeMap::from([
        (META_OWNER_DAEMON.into(), laptop.id.to_string()),
        (META_ACCOUNT_SCOPE.into(), SCOPE_CLOUD.into()),
        (META_LEASE_UNTIL.into(), lease_until.to_string()),
        (META_REAP_ACTION.into(), "delete".into()),
    ]);
    cloud.insert(
        "sbx-unmanaged",
        MockCloudSandbox {
            state: "running".into(),
            generation: 1,
            metadata: unmanaged_meta.clone(),
        },
    );

    // 3. Managed sandbox missing forge.lease_until — MUST NEVER be reaped!
    let no_lease_key = RemoteResourceKey::new(SCOPE_CLOUD, "cloud-a", "sbx-nolease");
    let no_lease_meta = BTreeMap::from([
        (META_MANAGED.into(), "true".into()),
        (META_OWNER_DAEMON.into(), laptop.id.to_string()),
        (META_ACCOUNT_SCOPE.into(), SCOPE_CLOUD.into()),
        (META_REAP_ACTION.into(), "delete".into()),
    ]);
    cloud.insert(
        "sbx-nolease",
        MockCloudSandbox {
            state: "running".into(),
            generation: 1,
            metadata: no_lease_meta.clone(),
        },
    );

    // Laptop publishes all three into its CRDT and syncs over real HTTP to Workstation.
    for (key, meta, lease) in [
        (&billed_key, &billed_meta, Some(lease_until)),
        (&unmanaged_key, &unmanaged_meta, Some(lease_until)),
        (&no_lease_key, &no_lease_meta, None),
    ] {
        let delta = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: 1,
                hlc: laptop.fed.tick_hlc().expect("tick laptop"),
                owner_daemon: Some(laptop.id.to_string()),
                lease_until: lease,
                reap_action: Some("delete".into()),
                metadata: meta.clone(),
            },
        };
        laptop.fed.crdt_merge(&delta);
    }
    let initial_sync = exchange_crdt_over_http(&workstation.fed, &client, &laptop.base_url())
        .await
        .expect("initial crdt sync");
    assert!(initial_sync.converged);
    assert_eq!(initial_sync.deltas_received, 3);

    let ws_reaper = CrossDaemonReaper::new(workstation.fed.clone());

    // Phase 1a: Before lease_until -> Workstation does NOT reap anything.
    let before_expiry = ws_reaper.sweep(&cloud, ts(150)).await;
    assert!(before_expiry.reaped.is_empty());
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 0);
    assert!(
        before_expiry
            .skipped
            .iter()
            .any(|s| s.key == billed_key && s.reason == ReapSkipReason::LeaseNotExpired)
    );

    // Phase 1b: Past lease_until (t = 175) while Laptop is STILL heartbeating -> NEVER reap!
    let t_alive_past_lease = ts(175);
    laptop.fed.set_standalone_now(t_alive_past_lease);
    workstation.fed.set_standalone_now(t_alive_past_lease);
    cloud.set_now(t_alive_past_lease);
    poll_heartbeat(
        &client,
        &workstation,
        laptop.id,
        &laptop.base_url(),
        t_alive_past_lease,
    )
    .await;

    let while_alive = ws_reaper.sweep(&cloud, t_alive_past_lease).await;
    assert!(while_alive.reaped.is_empty());
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 0);
    assert!(
        while_alive
            .skipped
            .iter()
            .any(|s| s.key == billed_key && s.reason == ReapSkipReason::OwnerDaemonHealthy)
    );

    // Phase 2: Laptop goes to sleep! Stop HTTP listener and advance past lease_until + liveness grace.
    let sleeping_laptop_url = laptop.base_url();
    laptop.stop().await;
    let t_dark = t_alive_past_lease + DEFAULT_LIVENESS_THRESHOLD + SignedDuration::from_secs(10);
    workstation.fed.set_standalone_now(t_dark);
    cloud.set_now(t_dark);
    poll_heartbeat(
        &client,
        &workstation,
        laptop.id,
        &sleeping_laptop_url,
        t_dark,
    )
    .await;

    // Workstation (elected HRW primary) sweeps:
    // - Verifies sbx-billed live (max_age=0)
    // - Deletes sbx-billed, emits audit receipt + CRDT tombstone
    // - Leaves sbx-unmanaged and sbx-nolease untouched!
    let reaped_report = ws_reaper.sweep(&cloud, t_dark).await;
    assert_eq!(reaped_report.reaped.len(), 1);
    assert!(reaped_report.failed.is_empty());
    assert_eq!(reaped_report.reaped[0].key, billed_key);
    assert!(reaped_report.reaped[0].delta.state.tombstoned);
    assert_eq!(reaped_report.reaped[0].delta.state.state, "deleted");
    assert_eq!(
        reaped_report.reaped[0].audit.owner_daemon,
        laptop.id.to_string()
    );
    assert_eq!(
        reaped_report.reaped[0].audit.reaped_by,
        workstation.id.to_string()
    );
    assert_eq!(reaped_report.reaped[0].audit.reap_action, ReapKind::Delete);
    assert_eq!(reaped_report.reaped[0].audit.account_scope, SCOPE_CLOUD);
    assert_eq!(reaped_report.reaped[0].audit.lease_until, lease_until);
    assert!(reaped_report.reaped[0].audit.changed);
    assert!(!reaped_report.reaped[0].audit.already_absent);

    assert!(
        reaped_report
            .skipped
            .iter()
            .any(|s| s.key == unmanaged_key && s.reason == ReapSkipReason::Unmanaged)
    );
    assert!(
        reaped_report
            .skipped
            .iter()
            .any(|s| s.key == no_lease_key && s.reason == ReapSkipReason::MissingLeaseUntil)
    );

    // Exact provider call counts & remaining sandboxes.
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 1);
    {
        let st = cloud.lock();
        assert!(!st.sandboxes.contains_key("sbx-billed"));
        assert!(st.sandboxes.contains_key("sbx-unmanaged"));
        assert!(st.sandboxes.contains_key("sbx-nolease"));
        assert_eq!(st.audit_log.len(), 1);
    }

    // Second sweep on Workstation is a strict no-op (already tombstoned -> 0 duplicate calls).
    let second_sweep = ws_reaper
        .sweep(&cloud, t_dark + SignedDuration::from_secs(5))
        .await;
    assert!(second_sweep.reaped.is_empty());
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 1);

    // Phase 3: Laptop wakes up! Even if Laptop has +30s clock skew and tries to refresh a stale
    // "running" observation before syncing, tombstone dominance guarantees clean convergence!
    let t_wake = t_dark + SignedDuration::from_secs(30);
    laptop.fed.set_standalone_now(t_wake);
    laptop.boot().await;
    let stale_running = RemoteResourceDelta {
        key: billed_key.clone(),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 1,
            hlc: laptop.fed.tick_hlc().expect("skewed laptop tick"),
            owner_daemon: Some(laptop.id.to_string()),
            lease_until: Some(t_wake + SignedDuration::from_secs(300)),
            reap_action: Some("delete".into()),
            metadata: billed_meta,
        },
    };
    laptop.fed.crdt_merge(&stale_running);

    // Sync Laptop with Workstation over real HTTP `/v1/peers/crdt/sync`.
    let wake_sync = exchange_crdt_over_http(&laptop.fed, &client, &workstation.base_url())
        .await
        .expect("wake crdt sync");
    assert!(wake_sync.converged);

    let ws_state = workstation.fed.crdt_state(&billed_key).expect("ws state");
    let laptop_state = laptop.fed.crdt_state(&billed_key).expect("laptop state");
    assert_eq!(ws_state, laptop_state);
    assert!(laptop_state.tombstoned);
    assert_eq!(laptop_state.state, "deleted");

    // Subsequent sync ships 0 deltas and 0 payload bytes (0 resurrection, 0 fighting).
    let idle_sync = exchange_crdt_over_http(&laptop.fed, &client, &workstation.base_url())
        .await
        .expect("idle sync");
    assert!(idle_sync.converged);
    assert_eq!(idle_sync.deltas_sent, 0);
    assert_eq!(idle_sync.deltas_received, 0);
    assert_eq!(idle_sync.payload_wire_bytes, 0);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn clock_gap_forces_reverification_and_aborts_if_lease_was_renewed() {
    let t0 = ts(100);
    let expired_lease = ts(150);
    let scopes = vec![SCOPE_CLOUD.to_owned()];
    let ws = LocalNode::start(daemon_id(301), NodeRole::Workstation, scopes.clone(), t0).await;
    let dead_laptop = daemon_id(302);
    ws.enroll_peer(dead_laptop, NodeRole::Laptop, scopes, t0);

    let t_reap = t0 + DEFAULT_LIVENESS_THRESHOLD + SignedDuration::from_secs(60);
    ws.fed.set_standalone_now(t_reap);

    let key = RemoteResourceKey::new(SCOPE_CLOUD, "cloud-a", "sbx-gap");
    let meta = BTreeMap::from([
        (META_MANAGED.into(), "true".into()),
        (META_OWNER_DAEMON.into(), dead_laptop.to_string()),
        (META_ACCOUNT_SCOPE.into(), SCOPE_CLOUD.into()),
        (META_LEASE_UNTIL.into(), expired_lease.to_string()),
        (META_REAP_ACTION.into(), "delete".into()),
    ]);
    ws.fed.crdt_merge(&RemoteResourceDelta {
        key: key.clone(),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 2,
            hlc: ws.fed.tick_hlc().expect("tick"),
            owner_daemon: Some(dead_laptop.to_string()),
            lease_until: Some(expired_lease),
            reap_action: Some("delete".into()),
            metadata: meta.clone(),
        },
    });

    // Subcase A: Clock gap occurs during verify #1 and lease is renewed before verify #2 -> abort!
    let cloud = MockCloudExecutor::new(t_reap);
    cloud.insert(
        "sbx-gap",
        MockCloudSandbox {
            state: "running".into(),
            generation: 2,
            metadata: meta.clone(),
        },
    );
    cloud.lock().pending_clock_gap = Some((
        RecordedClockGap {
            at: t_reap,
            gap: ClockGap::Slept(SignedDuration::from_secs(90)),
        },
        Some(t_reap + SignedDuration::from_secs(600)),
    ));

    let reaper = CrossDaemonReaper::new(ws.fed.clone());
    let aborted = reaper.sweep(&cloud, t_reap).await;
    assert!(aborted.reaped.is_empty());
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 2);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 0);
    assert!(
        aborted
            .skipped
            .iter()
            .any(|s| s.key == key && s.reason == ReapSkipReason::LeaseNotExpired)
    );

    // Subcase B: Clock gap occurs during verify #1, lease stays expired on verify #2 -> reaps!
    cloud.insert(
        "sbx-gap",
        MockCloudSandbox {
            state: "running".into(),
            generation: 2,
            metadata: meta,
        },
    );
    cloud.lock().pending_clock_gap = Some((
        RecordedClockGap {
            at: t_reap,
            gap: ClockGap::Slept(SignedDuration::from_secs(90)),
        },
        None,
    ));
    let completed = reaper.sweep(&cloud, t_reap).await;
    assert_eq!(completed.reaped.len(), 1);
    assert!(completed.reaped[0].reverified_after_clock_gap);
    assert_eq!(cloud.verify_calls.load(Ordering::SeqCst), 4);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn transient_failure_within_grace_does_not_reap_and_default_action_is_stop() {
    let t0 = ts(100);
    let expired_lease = ts(110);
    let scopes = vec![SCOPE_CLOUD.to_owned()];
    let ws = LocalNode::start(daemon_id(401), NodeRole::Workstation, scopes.clone(), t0).await;
    let laptop_id = daemon_id(402);
    ws.enroll_peer(laptop_id, NodeRole::Laptop, scopes.clone(), t0);

    // Laptop answered at t0.
    ws.fed.links.record(
        &laptop_id.to_string(),
        t0,
        Ok(Answer {
            at: t0,
            epoch: 1,
            build: "test".into(),
            api: None,
            heartbeat_at: Some(t0),
            meta: sw_federation::wire::PeerHelloMeta {
                node_role: NodeRole::Laptop,
                account_scopes: scopes,
                hlc: None,
                draining: false,
            },
        }),
    );

    // Single transient failure 15s later (well within 45s liveness grace).
    let t_blip = t0 + SignedDuration::from_secs(15);
    ws.fed.links.record(
        &laptop_id.to_string(),
        t_blip,
        Err("transient reset".into()),
    );

    let key = RemoteResourceKey::new(SCOPE_CLOUD, "cloud-a", "sbx-default-stop");
    let meta = BTreeMap::from([
        (META_MANAGED.into(), "true".into()),
        (META_OWNER_DAEMON.into(), laptop_id.to_string()),
        (META_ACCOUNT_SCOPE.into(), SCOPE_CLOUD.into()),
        (META_LEASE_UNTIL.into(), expired_lease.to_string()),
    ]);
    ws.fed.crdt_merge(&RemoteResourceDelta {
        key: key.clone(),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 1,
            hlc: ws.fed.tick_hlc().expect("tick"),
            owner_daemon: Some(laptop_id.to_string()),
            lease_until: Some(expired_lease),
            reap_action: None,
            metadata: meta.clone(),
        },
    });

    let cloud = MockCloudExecutor::new(t_blip);
    cloud.insert(
        "sbx-default-stop",
        MockCloudSandbox {
            state: "running".into(),
            generation: 1,
            metadata: meta,
        },
    );

    let reaper = CrossDaemonReaper::with_config(
        ws.fed.clone(),
        ReapConfig {
            liveness_grace: DEFAULT_LIVENESS_THRESHOLD,
        },
    );

    // Within grace window: must NOT reap despite transient failure.
    let blip_report = reaper.sweep(&cloud, t_blip).await;
    assert!(blip_report.reaped.is_empty());
    assert!(
        blip_report
            .skipped
            .iter()
            .any(|s| s.key == key && s.reason == ReapSkipReason::OwnerDaemonHealthy)
    );
    assert_eq!(cloud.stop_calls.load(Ordering::SeqCst), 0);

    // Once past grace window: default action is Stop (not Delete), CRDT updates to stopped/!tombstoned.
    let t_past_grace = t0 + DEFAULT_LIVENESS_THRESHOLD + SignedDuration::from_secs(10);
    ws.fed.set_standalone_now(t_past_grace);
    cloud.set_now(t_past_grace);
    let stop_report = reaper.sweep(&cloud, t_past_grace).await;
    assert_eq!(stop_report.reaped.len(), 1);
    assert_eq!(stop_report.reaped[0].audit.reap_action, ReapKind::Stop);
    assert!(!stop_report.reaped[0].delta.state.tombstoned);
    assert_eq!(stop_report.reaped[0].delta.state.state, "stopped");
    assert_eq!(cloud.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cloud.delete_calls.load(Ordering::SeqCst), 0);
}
