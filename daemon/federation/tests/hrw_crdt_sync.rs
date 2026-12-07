//! Multi-node integration tests for Wave 3a (`w3-hrw-sync`):
//! - 3-node weighted HRW single-poller election over real local HTTP heartbeats (1 workstation
//!   and 2 laptops): only workstation polls, workstation stops, exact failover to 1 laptop,
//!   and workstation restarts with clean deterministic handback.
//! - 2-node network partition with concurrent mutation and `±45 s` clock skew converging via
//!   Delta-CRDT HLC over real HTTP `/v1/peers/crdt/sync` where tombstone dominates stale Running.
//! - Compact `< 1 KB` reconnect digest size assertion and delta-only wire byte measurement.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use sw_core::DaemonSlot;
use sw_federation::crdt::{exchange_crdt_over_http, fetch_heartbeat_over_http, local_sync_router};
use sw_federation::links::Answer;
use sw_federation::{
    DEFAULT_LIVENESS_THRESHOLD, Federation, Hlc, Listener, MAX_TYPICAL_DIGEST_BYTES, NodeRole,
    Peer, RemoteResourceDelta, RemoteResourceKey, RemoteResourceState, Role, elect_primary,
    hrw_hash, should_poll_periodically,
};
use sw_kernel::DaemonId;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SCOPE_ALPHA: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SCOPE_BETA: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::from_second(1_794_000_000 + offset_secs).expect("valid timestamp")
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
        let peer = peer_record(peer_id, role, scopes, now);
        self.fed.links.know(&peer, now);
    }
}

/// Polls one peer's `/v1/peers/heartbeat` over real HTTP and records the outcome into
/// `observer.fed.links` (mirroring the daemon greeting loop).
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

#[tokio::test]
async fn three_node_hrw_election_failover_and_handback_over_real_http() {
    let client = reqwest::Client::new();
    let t0 = ts(100);
    let scopes = vec![SCOPE_ALPHA.to_owned()];

    let mut workstation =
        LocalNode::start(daemon_id(1), NodeRole::Workstation, scopes.clone(), t0).await;
    let laptop_a = LocalNode::start(daemon_id(2), NodeRole::Laptop, scopes.clone(), t0).await;
    let laptop_b = LocalNode::start(daemon_id(3), NodeRole::Laptop, scopes.clone(), t0).await;

    // Enroll all three peers with each other.
    workstation.enroll_peer(laptop_a.id, NodeRole::Laptop, scopes.clone(), t0);
    workstation.enroll_peer(laptop_b.id, NodeRole::Laptop, scopes.clone(), t0);
    laptop_a.enroll_peer(workstation.id, NodeRole::Workstation, scopes.clone(), t0);
    laptop_a.enroll_peer(laptop_b.id, NodeRole::Laptop, scopes.clone(), t0);
    laptop_b.enroll_peer(workstation.id, NodeRole::Workstation, scopes.clone(), t0);
    laptop_b.enroll_peer(laptop_a.id, NodeRole::Laptop, scopes.clone(), t0);

    // Phase 1: All three nodes exchange real HTTP heartbeats -> ONLY workstation polls.
    for (obs, target_id, target_url) in [
        (&workstation, laptop_a.id, laptop_a.base_url()),
        (&workstation, laptop_b.id, laptop_b.base_url()),
        (&laptop_a, workstation.id, workstation.base_url()),
        (&laptop_a, laptop_b.id, laptop_b.base_url()),
        (&laptop_b, workstation.id, workstation.base_url()),
        (&laptop_b, laptop_a.id, laptop_a.base_url()),
    ] {
        poll_heartbeat(&client, obs, target_id, &target_url, t0).await;
    }

    assert_eq!(
        workstation.fed.elect_scope_primary(SCOPE_ALPHA, t0),
        Some(workstation.id)
    );
    assert_eq!(
        laptop_a.fed.elect_scope_primary(SCOPE_ALPHA, t0),
        Some(workstation.id)
    );
    assert_eq!(
        laptop_b.fed.elect_scope_primary(SCOPE_ALPHA, t0),
        Some(workstation.id)
    );
    assert!(workstation.fed.should_poll_scope(SCOPE_ALPHA, t0, false));
    assert!(!laptop_a.fed.should_poll_scope(SCOPE_ALPHA, t0, false));
    assert!(!laptop_b.fed.should_poll_scope(SCOPE_ALPHA, t0, false));
    // Explicit fresh read still allows any node to poll on demand.
    assert!(laptop_a.fed.should_poll_scope(SCOPE_ALPHA, t0, true));

    // Phase 2: Kill workstation and advance past peer liveness threshold (45s + 1s).
    let dead_ws_url = workstation.base_url();
    workstation.stop().await;
    let t_failover = t0 + DEFAULT_LIVENESS_THRESHOLD + SignedDuration::from_secs(5);
    laptop_a.fed.set_standalone_now(t_failover);
    laptop_b.fed.set_standalone_now(t_failover);

    // Laptops probe workstation (connection refused) and refresh each other.
    poll_heartbeat(&client, &laptop_a, workstation.id, &dead_ws_url, t_failover).await;
    poll_heartbeat(&client, &laptop_b, workstation.id, &dead_ws_url, t_failover).await;
    poll_heartbeat(
        &client,
        &laptop_a,
        laptop_b.id,
        &laptop_b.base_url(),
        t_failover,
    )
    .await;
    poll_heartbeat(
        &client,
        &laptop_b,
        laptop_a.id,
        &laptop_a.base_url(),
        t_failover,
    )
    .await;

    let expected_laptop =
        if hrw_hash(SCOPE_ALPHA, &laptop_a.id) > hrw_hash(SCOPE_ALPHA, &laptop_b.id) {
            laptop_a.id
        } else {
            laptop_b.id
        };
    assert_eq!(
        laptop_a.fed.elect_scope_primary(SCOPE_ALPHA, t_failover),
        Some(expected_laptop)
    );
    assert_eq!(
        laptop_b.fed.elect_scope_primary(SCOPE_ALPHA, t_failover),
        Some(expected_laptop)
    );
    let laptop_a_polls = laptop_a
        .fed
        .should_poll_scope(SCOPE_ALPHA, t_failover, false);
    let laptop_b_polls = laptop_b
        .fed
        .should_poll_scope(SCOPE_ALPHA, t_failover, false);
    assert_ne!(
        laptop_a_polls, laptop_b_polls,
        "exactly one laptop must take over polling with zero split-brain"
    );
    assert_eq!(laptop_a_polls, expected_laptop == laptop_a.id);

    // Phase 3: Restart workstation -> heartbeats recover -> clean deterministic handback.
    let t_recover = t_failover + SignedDuration::from_secs(10);
    workstation.fed.set_standalone_now(t_recover);
    workstation.boot().await;
    for (obs, target_id, target_url) in [
        (&workstation, laptop_a.id, laptop_a.base_url()),
        (&workstation, laptop_b.id, laptop_b.base_url()),
        (&laptop_a, workstation.id, workstation.base_url()),
        (&laptop_b, workstation.id, workstation.base_url()),
    ] {
        poll_heartbeat(&client, obs, target_id, &target_url, t_recover).await;
    }

    assert_eq!(
        workstation.fed.elect_scope_primary(SCOPE_ALPHA, t_recover),
        Some(workstation.id)
    );
    assert_eq!(
        laptop_a.fed.elect_scope_primary(SCOPE_ALPHA, t_recover),
        Some(workstation.id)
    );
    assert_eq!(
        laptop_b.fed.elect_scope_primary(SCOPE_ALPHA, t_recover),
        Some(workstation.id)
    );
    assert!(
        workstation
            .fed
            .should_poll_scope(SCOPE_ALPHA, t_recover, false)
    );
    assert!(
        !laptop_a
            .fed
            .should_poll_scope(SCOPE_ALPHA, t_recover, false)
    );
    assert!(
        !laptop_b
            .fed
            .should_poll_scope(SCOPE_ALPHA, t_recover, false)
    );

    // Also verify standalone elect_primary + should_poll_periodically APIs match.
    let candidates = workstation
        .fed
        .live_candidates(t_recover, DEFAULT_LIVENESS_THRESHOLD);
    assert_eq!(
        elect_primary(SCOPE_ALPHA, &candidates),
        Some(workstation.id)
    );
    assert!(should_poll_periodically(
        &workstation.id,
        SCOPE_ALPHA,
        &candidates,
        false
    ));
}

#[tokio::test]
async fn two_node_partition_with_45s_skew_converges_via_delta_crdt_over_http() {
    let client = reqwest::Client::new();
    let t_base = ts(500);
    // Node A's clock is +45 s ahead; Node B's clock is -45 s behind (90 s total skew!).
    let t_a = t_base + SignedDuration::from_secs(45);
    let t_b = t_base - SignedDuration::from_secs(45);

    let node_a = LocalNode::start(
        daemon_id(10),
        NodeRole::Workstation,
        vec![SCOPE_ALPHA.into()],
        t_a,
    )
    .await;
    let node_b = LocalNode::start(
        daemon_id(20),
        NodeRole::Laptop,
        vec![SCOPE_ALPHA.into()],
        t_b,
    )
    .await;

    // Seed both nodes with identical initial Running state before partition.
    let key = RemoteResourceKey::new(SCOPE_ALPHA, "cloud-a", "inst-partition-1");
    let initial = RemoteResourceDelta {
        key: key.clone(),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 3,
            hlc: Hlc::new(1_794_000_400_000, 0, node_a.id.to_string()),
            owner_daemon: Some(node_a.id.to_string()),
            lease_until: Some(ts(900)),
            reap_action: Some("destroy".into()),
            metadata: BTreeMap::from([("env".into(), "dev".into())]),
        },
    };
    node_a.fed.crdt_merge(&initial);
    node_b.fed.crdt_merge(&initial);

    // Partition! Concurrent mutations on both sides:
    // - Node A (+45s ahead) refreshes Running with a much higher HLC wall time.
    let hlc_a = node_a.fed.tick_hlc().expect("tick a");
    let stale_running = RemoteResourceDelta {
        key: key.clone(),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 3,
            hlc: hlc_a.clone(),
            owner_daemon: Some(node_a.id.to_string()),
            lease_until: Some(ts(1200)),
            reap_action: Some("destroy".into()),
            metadata: BTreeMap::from([("env".into(), "dev".into())]),
        },
    };
    assert!(node_a.fed.crdt_merge(&stale_running));

    // - Node B (-45s behind) deletes/tombstones the same resource in generation 3.
    let hlc_b = node_b.fed.tick_hlc().expect("tick b");
    assert!(
        hlc_a.wall_ms >= hlc_b.wall_ms + 89_000,
        "confirm ~90s wall skew between +45s and -45s clocks"
    );
    let tombstone = RemoteResourceDelta {
        key: key.clone(),
        state: RemoteResourceState {
            state: "deleted".into(),
            tombstoned: true,
            provider_generation: 3,
            hlc: hlc_b,
            owner_daemon: Some(node_b.id.to_string()),
            lease_until: None,
            reap_action: Some("destroy".into()),
            metadata: BTreeMap::new(),
        },
    };
    assert!(node_b.fed.crdt_merge(&tombstone));

    // Reconnect over real HTTP `/v1/peers/crdt/sync`!
    let stats = exchange_crdt_over_http(&node_a.fed, &client, &node_b.base_url())
        .await
        .expect("crdt sync over http");
    assert!(stats.converged, "nodes must converge after reconnect");
    assert!(
        stats.digest_wire_bytes < MAX_TYPICAL_DIGEST_BYTES,
        "digest {} bytes must be < 1 KB",
        stats.digest_wire_bytes
    );

    // Both nodes converged to the tombstone despite Node A's +45s skewed Running update!
    let state_a = node_a.fed.crdt_state(&key).expect("state on a");
    let state_b = node_b.fed.crdt_state(&key).expect("state on b");
    assert_eq!(state_a, state_b);
    assert!(state_a.tombstoned);
    assert_eq!(state_a.state, "deleted");

    // Subsequent reconnect ships 0 deltas and 0 payload bytes!
    let idle = exchange_crdt_over_http(&node_a.fed, &client, &node_b.base_url())
        .await
        .expect("idle sync");
    assert!(idle.converged);
    assert_eq!(idle.deltas_sent, 0);
    assert_eq!(idle.deltas_received, 0);
    assert_eq!(idle.payload_wire_bytes, 0);
    assert!(idle.digest_wire_bytes < MAX_TYPICAL_DIGEST_BYTES);
}

#[tokio::test]
async fn reconnect_digest_is_under_1kb_and_ships_only_changed_deltas_over_http() {
    let client = reqwest::Client::new();
    let now = ts(1_000);
    let scopes = vec![SCOPE_ALPHA.into(), SCOPE_BETA.into()];

    let node_a = LocalNode::start(daemon_id(31), NodeRole::Server, scopes.clone(), now).await;
    let node_b = LocalNode::start(daemon_id(32), NodeRole::Workstation, scopes, now).await;

    // Populate 120 resources across two full SHA-256 scopes on both nodes.
    let mut all_deltas = Vec::new();
    for i in 0..120u64 {
        let scope = if i % 2 == 0 { SCOPE_ALPHA } else { SCOPE_BETA };
        let hlc = if i % 2 == 0 {
            node_a.fed.tick_hlc().expect("tick a")
        } else {
            node_b.fed.tick_hlc().expect("tick b")
        };
        let delta = RemoteResourceDelta {
            key: RemoteResourceKey::new(scope, "cloud-a", format!("res-{i:04}")),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: 1,
                hlc,
                owner_daemon: Some(node_a.id.to_string()),
                lease_until: Some(ts(5_000)),
                reap_action: Some("stop".into()),
                metadata: BTreeMap::from([("project".into(), format!("p-{}", i % 5))]),
            },
        };
        node_a.fed.crdt_merge(&delta);
        node_b.fed.crdt_merge(&delta);
        all_deltas.push(delta);
    }

    let full_payload_bytes = serde_json::to_vec(&all_deltas)
        .expect("serialize all")
        .len();

    // 1. Converged reconnect: digest strictly < 1 KB, 0 deltas shipped, 0 payload bytes.
    let digest_json = serde_json::to_vec(&node_a.fed.crdt_digest()).expect("digest json");
    assert!(
        digest_json.len() < MAX_TYPICAL_DIGEST_BYTES,
        "serialized SyncDigest is {} bytes (limit < 1024)",
        digest_json.len()
    );
    let matched_stats = exchange_crdt_over_http(&node_a.fed, &client, &node_b.base_url())
        .await
        .expect("matched sync");
    assert!(matched_stats.converged);
    assert_eq!(matched_stats.deltas_sent, 0);
    assert_eq!(matched_stats.deltas_received, 0);
    assert_eq!(matched_stats.payload_wire_bytes, 0);
    assert!(matched_stats.digest_wire_bytes < MAX_TYPICAL_DIGEST_BYTES);

    // 2. Mutate ONLY 1 resource out of 120 on node_b; reconnect from node_a ships ONLY that 1 delta.
    let later = ts(1_050);
    node_b.fed.set_standalone_now(later);
    let hlc_update = node_b.fed.tick_hlc().expect("tick b update");
    let mutated_key = RemoteResourceKey::new(SCOPE_ALPHA, "cloud-a", "res-0042");
    let single_delta = RemoteResourceDelta {
        key: mutated_key.clone(),
        state: RemoteResourceState {
            state: "stopped".into(),
            tombstoned: false,
            provider_generation: 1,
            hlc: hlc_update,
            owner_daemon: Some(node_b.id.to_string()),
            lease_until: None,
            reap_action: Some("destroy".into()),
            metadata: BTreeMap::from([("project".into(), "p-2".into())]),
        },
    };
    assert!(node_b.fed.crdt_merge(&single_delta));

    let delta_stats = exchange_crdt_over_http(&node_a.fed, &client, &node_b.base_url())
        .await
        .expect("delta sync");
    assert!(delta_stats.converged);
    assert_eq!(delta_stats.deltas_received, 1);
    assert_eq!(delta_stats.deltas_sent, 0);
    assert!(
        delta_stats.payload_wire_bytes * 20 < full_payload_bytes,
        "delta-only payload ({} B) must be a tiny fraction of full 120-resource payload ({} B)",
        delta_stats.payload_wire_bytes,
        full_payload_bytes
    );
    assert_eq!(
        node_a.fed.crdt_state(&mutated_key).expect("updated").state,
        "stopped"
    );
}
