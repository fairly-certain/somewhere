//! Property-based (`proptest!`) verification suite for multi-daemon federation:
//! - Delta-State CRDT algebraic laws, tombstone dominance under clock skew, digest invariants,
//!   and 3-to-5 node anti-entropy convergence under drops, duplicates, reordering, and asymmetric
//!   network partitions.
//! - Hybrid Logical Clock (HLC) local monotonicity, causal receive monotonicity, bounded drift
//!   rejection, and backward physical-clock jump resilience.
//! - Weighted Rendezvous / HRW primary election determinism, permutation invariance, role tier
//!   precedence, and minimal disruption (consistent hashing) on peer join/leave.
//! - `CrossDaemonReaper` safety invariants: lease-expiry bounds, unmanaged/healthy-owner skips,
//!   single-primary exclusivity, no double-reap across repeated sweeps or skewed `stop` reaps,
//!   and live-verification / clock-gap guards under stale or partitioned views.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;
use sw_core::DaemonSlot;
use sw_federation::crdt::{exchange_crdt_in_memory, exchange_crdt_over_http, local_sync_router};
use sw_federation::links::Answer;
use sw_federation::reaper::{
    CrossDaemonReaper, LiveResourceObservation, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED,
    META_OWNER_DAEMON, META_REAP_ACTION, ReapAuditRecord, ReapConfig, ReapExecutor, ReapFuture,
    ReapKind, ReapSkipReason, ReapTarget,
};
use sw_federation::wire::PeerHelloMeta;
use sw_federation::{
    DEFAULT_LIVENESS_THRESHOLD, DEFAULT_MAX_DRIFT_MS, DeltaCrdt, Federation, Hlc, HlcClock,
    HlcError, Listener, NodeRole, Peer, PeerCandidate, RemoteResourceDelta, RemoteResourceKey,
    RemoteResourceState, Role, elect_primary, rank_candidates,
};
use sw_kernel::{ClockGap, DaemonId, RecordedClockGap};

const BASE_EPOCH_SECS: i64 = 1_794_100_000;
const BASE_EPOCH_MS: u64 = 1_794_100_000_000;

fn ts(offset_secs: i64) -> Timestamp {
    Timestamp::from_second(BASE_EPOCH_SECS + offset_secs).expect("valid test timestamp")
}

fn daemon_id(seed: u128) -> DaemonId {
    DaemonId::from_parts(ts(0), seed)
}

fn peer_record(id: DaemonId, role: NodeRole, scopes: Vec<String>, enrolled_at: Timestamp) -> Peer {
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
        build: Some("proptest".into()),
        this: false,
        enrolled_at,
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

fn standalone_federation(
    id: DaemonId,
    role: NodeRole,
    scopes: Vec<String>,
    now: Timestamp,
) -> Arc<Federation> {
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
    fed
}

fn record_peer_heartbeat(
    observer: &Federation,
    peer_id: DaemonId,
    role: NodeRole,
    scopes: Vec<String>,
    heartbeat_at: Timestamp,
    recorded_at: Timestamp,
) {
    observer.links.record(
        &peer_id.to_string(),
        recorded_at,
        Ok(Answer {
            at: recorded_at,
            epoch: 1,
            build: "proptest".into(),
            api: None,
            heartbeat_at: Some(heartbeat_at),
            meta: PeerHelloMeta {
                node_role: role,
                account_scopes: scopes,
                hlc: None,
                draining: false,
            },
        }),
    );
}

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn arb_scope() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("sha256:1111111111111111".to_owned()),
        Just("sha256:2222222222222222".to_owned()),
        Just("sha256:3333333333333333".to_owned()),
    ]
}

fn arb_provider_kind() -> impl Strategy<Value = String> {
    prop_oneof![Just("cloud-a".to_owned()), Just("cloud-b".to_owned())]
}

fn arb_external_id() -> impl Strategy<Value = String> {
    (0u8..8u8).prop_map(|i| format!("res-{i}"))
}

fn arb_daemon_name() -> impl Strategy<Value = String> {
    (0u8..5u8).prop_map(|i| format!("dmn_peer_{i}"))
}

fn arb_resource_key() -> impl Strategy<Value = RemoteResourceKey> {
    (arb_scope(), arb_provider_kind(), arb_external_id())
        .prop_map(|(scope, provider, id)| RemoteResourceKey::new(scope, provider, id))
}

fn arb_hlc() -> impl Strategy<Value = Hlc> {
    (
        (BASE_EPOCH_MS - 60_000)..=(BASE_EPOCH_MS + 60_000),
        0u32..8u32,
        arb_daemon_name(),
    )
        .prop_map(|(wall_ms, logical, daemon_id)| Hlc::new(wall_ms, logical, daemon_id))
}

fn arb_resource_state() -> impl Strategy<Value = RemoteResourceState> {
    (
        prop_oneof![
            Just("running".to_owned()),
            Just("stopped".to_owned()),
            Just("deleted".to_owned()),
        ],
        any::<bool>(),
        0u64..4u64,
        arb_hlc(),
        prop::option::of(arb_daemon_name()),
        prop::option::of((-300i64..=300i64).prop_map(ts)),
        prop::option::of(prop_oneof![
            Just("stop".to_owned()),
            Just("delete".to_owned())
        ]),
        prop::collection::btree_map(
            prop_oneof![Just("env".to_owned()), Just("team".to_owned())],
            prop_oneof![Just("dev".to_owned()), Just("ci".to_owned())],
            0..=2,
        ),
    )
        .prop_map(
            |(
                state,
                tombstoned,
                provider_generation,
                hlc,
                owner_daemon,
                lease_until,
                reap_action,
                metadata,
            )| RemoteResourceState {
                state,
                tombstoned,
                provider_generation,
                hlc,
                owner_daemon,
                lease_until,
                reap_action,
                metadata,
            },
        )
}

fn arb_delta() -> impl Strategy<Value = RemoteResourceDelta> {
    (arb_resource_key(), arb_resource_state())
        .prop_map(|(key, state)| RemoteResourceDelta { key, state })
}

fn arb_crdt() -> impl Strategy<Value = DeltaCrdt> {
    prop::collection::vec(arb_delta(), 0..=14).prop_map(|deltas| {
        let mut crdt = DeltaCrdt::new();
        crdt.merge_all(&deltas);
        crdt
    })
}

fn arb_node_role() -> impl Strategy<Value = NodeRole> {
    prop_oneof![
        Just(NodeRole::Server),
        Just(NodeRole::Workstation),
        Just(NodeRole::Laptop),
        Just(NodeRole::EphemeralCi),
    ]
}

fn arb_reap_kind() -> impl Strategy<Value = ReapKind> {
    prop_oneof![Just(ReapKind::Stop), Just(ReapKind::Delete)]
}

/// Chaos action executed during 3-to-5 node CRDT simulation.
#[derive(Debug, Clone)]
enum ChaosStep {
    Mutate {
        node: usize,
        key: RemoteResourceKey,
        status: String,
        tombstoned: bool,
        bump_generation: bool,
        clock_jitter_ms: i64,
    },
    /// Deliver a random subset of in-flight packets (possibly duplicated/reordered) from `from`
    /// to `to` if the directional link is unpartitioned.
    GossipBurst {
        from: usize,
        to: usize,
        drop_mask: u8,
        duplicate: bool,
        reverse_order: bool,
    },
    /// Toggle a directed partition edge `from -> to` (supports asymmetric partitions).
    TogglePartition {
        from: usize,
        to: usize,
        blocked: bool,
    },
}

fn arb_chaos_steps() -> impl Strategy<Value = Vec<ChaosStep>> {
    let step = prop_oneof![
        5 => (
            0usize..5usize,
            arb_resource_key(),
            prop_oneof![
                Just("running".to_owned()),
                Just("stopped".to_owned()),
                Just("deleted".to_owned()),
            ],
            any::<bool>(),
            prop::bool::weighted(0.15),
            -45_000i64..=45_000i64,
        )
            .prop_map(|(node, key, status, tombstoned, bump_generation, clock_jitter_ms)| {
                ChaosStep::Mutate {
                    node,
                    key,
                    status,
                    tombstoned,
                    bump_generation,
                    clock_jitter_ms,
                }
            }),
        4 => (0usize..5usize, 0usize..5usize, any::<u8>(), any::<bool>(), any::<bool>())
            .prop_map(|(from, to, drop_mask, duplicate, reverse_order)| {
                ChaosStep::GossipBurst {
                    from,
                    to,
                    drop_mask,
                    duplicate,
                    reverse_order,
                }
            }),
        2 => (0usize..5usize, 0usize..5usize, any::<bool>())
            .prop_map(|(from, to, blocked)| ChaosStep::TogglePartition { from, to, blocked }),
    ];
    prop::collection::vec(step, 8..=36)
}

/// Executes the production two-way CRDT sync protocol between `local` and `remote` in-memory.
fn sync_pair_protocol(local: &Federation, remote: &Federation) -> bool {
    exchange_crdt_in_memory(local, remote).converged
}

// ---------------------------------------------------------------------------
// Part 1: Delta-State CRDT Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn crdt_merge_is_commutative_associative_and_idempotent(
        a in arb_crdt(),
        b in arb_crdt(),
        c in arb_crdt(),
    ) {
        // Idempotence: a ⊔ a == a
        let mut aa = a.clone();
        prop_assert_eq!(aa.merge_crdt(&a), 0);
        prop_assert_eq!(aa.entries(), a.entries());
        prop_assert_eq!(aa.digest(), a.digest());

        // Commutativity: a ⊔ b == b ⊔ a
        let mut ab = a.clone();
        ab.merge_crdt(&b);
        let mut rev = b.clone();
        rev.merge_crdt(&a);
        prop_assert_eq!(ab.entries(), rev.entries());
        prop_assert_eq!(ab.digest(), rev.digest());

        // Associativity: (a ⊔ b) ⊔ c == a ⊔ (b ⊔ c)
        let mut left = a.clone();
        left.merge_crdt(&b);
        left.merge_crdt(&c);

        let mut bc = b.clone();
        bc.merge_crdt(&c);
        let mut right = a.clone();
        right.merge_crdt(&bc);

        prop_assert_eq!(left.entries(), right.entries());
        prop_assert_eq!(left.digest(), right.digest());
    }

    #[test]
    fn crdt_tombstone_dominates_within_generation_and_higher_generation_supersedes(
        key in arb_resource_key(),
        generation in 0u64..100u64,
        base_wall in (BASE_EPOCH_MS - 10_000)..=(BASE_EPOCH_MS + 10_000),
        live_skew in -60_000i64..=60_000i64,
        tombstone_skew in -60_000i64..=60_000i64,
        recreate_skew in -60_000i64..=60_000i64,
        live_daemon in arb_daemon_name(),
        tombstone_daemon in arb_daemon_name(),
    ) {
        let live = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: generation,
                hlc: Hlc::new(base_wall.saturating_add_signed(live_skew), 9, live_daemon.clone()),
                owner_daemon: Some(live_daemon),
                lease_until: None,
                reap_action: Some("delete".into()),
                metadata: BTreeMap::new(),
            },
        };
        let tombstone = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "deleted".into(),
                tombstoned: true,
                provider_generation: generation,
                hlc: Hlc::new(
                    base_wall.saturating_add_signed(tombstone_skew),
                    0,
                    tombstone_daemon.clone(),
                ),
                owner_daemon: Some(tombstone_daemon.clone()),
                lease_until: None,
                reap_action: Some("delete".into()),
                metadata: BTreeMap::new(),
            },
        };

        let mut order_ab = DeltaCrdt::new();
        order_ab.merge(&live);
        order_ab.merge(&tombstone);

        let mut order_rev = DeltaCrdt::new();
        order_rev.merge(&tombstone);
        order_rev.merge(&live);

        prop_assert_eq!(order_ab.entries(), order_rev.entries());
        let resolved = order_ab.get(&key).expect("present");
        prop_assert!(resolved.tombstoned, "tombstone must dominate within same generation");

        // Strictly higher provider_generation supersedes the older tombstone even with earlier HLC.
        let recreated = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: generation + 1,
                hlc: Hlc::new(base_wall.saturating_add_signed(recreate_skew), 0, tombstone_daemon),
                owner_daemon: None,
                lease_until: None,
                reap_action: None,
                metadata: BTreeMap::new(),
            },
        };
        prop_assert!(order_ab.merge(&recreated));
        prop_assert!(!order_ab.get(&key).expect("recreated").tombstoned);
        prop_assert_eq!(order_ab.get(&key).expect("recreated").provider_generation, generation + 1);
    }

    #[test]
    fn crdt_digest_parity_and_single_delta_minimality(
        base in arb_crdt(),
        key in arb_resource_key(),
        origin in arb_daemon_name(),
    ) {
        let mut peer = base.clone();
        prop_assert!(base.digest().matches(&peer.digest()));
        prop_assert!(base.deltas_since(&peer.digest()).is_empty());
        prop_assert!(base.digest().differing_scopes(&peer.digest()).is_empty());

        // Construct a single causal mutation strictly newer than anything in `base`.
        let next_wall = base
            .digest()
            .clock_vector
            .values()
            .map(|(w, _)| *w)
            .max()
            .unwrap_or(BASE_EPOCH_MS)
            + 10;
        let next_gen = base
            .get(&key)
            .map_or(1, |s| s.provider_generation + 1);
        let mutation = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "stopped".into(),
                tombstoned: false,
                provider_generation: next_gen,
                hlc: Hlc::new(next_wall, 0, origin),
                owner_daemon: None,
                lease_until: None,
                reap_action: None,
                metadata: BTreeMap::new(),
            },
        };
        prop_assert!(peer.merge(&mutation));

        let deltas = peer.deltas_since(&base.digest());
        prop_assert_eq!(deltas.len(), 1);
        prop_assert_eq!(&deltas[0], &mutation);

        let mut synced = base.clone();
        prop_assert_eq!(synced.merge_all(&deltas), 1);
        prop_assert!(synced.digest().matches(&peer.digest()));
        prop_assert_eq!(synced.entries(), peer.entries());
    }

    #[test]
    fn crdt_three_to_five_node_anti_entropy_converges_under_chaos(
        n_nodes in 3usize..=5usize,
        steps in arb_chaos_steps(),
    ) {
        let scopes = vec![
            "sha256:1111111111111111".to_owned(),
            "sha256:2222222222222222".to_owned(),
            "sha256:3333333333333333".to_owned(),
        ];
        let peers: Vec<Arc<Federation>> = (0..n_nodes)
            .map(|i| standalone_federation(daemon_id(i as u128 + 1), NodeRole::Workstation, scopes.clone(), ts(0)))
            .collect();
        // Per-node outbox of deltas emitted so chaotic bursts can drop/duplicate/reorder them.
        let mut outboxes: Vec<Vec<RemoteResourceDelta>> = vec![Vec::new(); n_nodes];
        // Directed partition matrix: `blocked[from][to] == true` drops gossip from -> to.
        let mut blocked = vec![vec![false; n_nodes]; n_nodes];
        // Ground-truth oracle merging every generated mutation.
        let mut oracle = DeltaCrdt::new();
        let mut logical_step = 0i64;

        for step in steps {
            match step {
                ChaosStep::Mutate {
                    node,
                    key,
                    status,
                    tombstoned,
                    bump_generation,
                    clock_jitter_ms,
                } => {
                    let idx = node % n_nodes;
                    logical_step += 1;
                    let wall_ms = (BASE_EPOCH_MS + (logical_step as u64) * 100)
                        .saturating_add_signed(clock_jitter_ms);
                    let now = Timestamp::from_millisecond(i64::try_from(wall_ms).unwrap_or(BASE_EPOCH_SECS * 1000))
                        .unwrap_or_else(|_| ts(logical_step));
                    peers[idx].set_standalone_now(now);
                    let hlc = peers[idx].tick_hlc().expect("tick hlc");
                    let cur_gen = peers[idx]
                        .crdt_state(&key)
                        .map_or(1, |s| s.provider_generation);
                    let provider_generation = if bump_generation {
                        cur_gen.saturating_add(1)
                    } else {
                        cur_gen
                    };
                    let delta = RemoteResourceDelta {
                        key,
                        state: RemoteResourceState {
                            state: if tombstoned { "deleted".into() } else { status },
                            tombstoned,
                            provider_generation,
                            hlc,
                            owner_daemon: peers[idx].own_daemon_id().map(|d| d.to_string()),
                            lease_until: None,
                            reap_action: Some("delete".into()),
                            metadata: BTreeMap::new(),
                        },
                    };
                    peers[idx].crdt_merge(&delta);
                    oracle.merge(&delta);
                    outboxes[idx].push(delta);
                }
                ChaosStep::GossipBurst {
                    from,
                    to,
                    drop_mask,
                    duplicate,
                    reverse_order,
                } => {
                    let u = from % n_nodes;
                    let v = to % n_nodes;
                    if u == v || blocked[u][v] || outboxes[u].is_empty() {
                        continue;
                    }
                    let mut batch: Vec<RemoteResourceDelta> = outboxes[u]
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| ((drop_mask >> (i % 8)) & 1) == 1)
                        .map(|(_, d)| d.clone())
                        .collect();
                    if reverse_order {
                        batch.reverse();
                    }
                    if duplicate {
                        let copy = batch.clone();
                        batch.extend(copy);
                    }
                    peers[v].crdt_merge_all(&batch);
                }
                ChaosStep::TogglePartition { from, to, blocked: is_blocked } => {
                    let u = from % n_nodes;
                    let v = to % n_nodes;
                    if u != v {
                        blocked[u][v] = is_blocked;
                    }
                }
            }
        }

        // Healing anti-entropy gossip round across all peers (star collect into node 0, then
        // distribute from node 0 back to 1..n_nodes): every pairwise sync MUST converge!
        for i in 1..n_nodes {
            let converged = sync_pair_protocol(&peers[0], &peers[i]);
            prop_assert!(
                converged,
                "pairwise healing sync (0 <-> {i}) failed to converge"
            );
            prop_assert_eq!(peers[0].crdt_snapshot(), peers[i].crdt_snapshot());
        }
        for i in 1..n_nodes {
            let converged = sync_pair_protocol(&peers[i], &peers[0]);
            prop_assert!(
                converged,
                "pairwise healing distribution ({i} <-> 0) failed to converge"
            );
        }

        // Verify ALL 3..=5 peers converged to the exact oracle state (zero lost updates, zero
        // resurrection anomalies) and idle re-sync ships 0 deltas.
        let expected = oracle.entries().clone();
        for (k, exp_state) in &expected {
            let max_gen = exp_state.provider_generation;
            let any_tombstone_at_max_gen = outboxes.iter().flatten().any(|d| {
                &d.key == k && d.state.provider_generation == max_gen && d.state.tombstoned
            });
            if any_tombstone_at_max_gen {
                prop_assert!(
                    exp_state.tombstoned,
                    "tombstone at max generation must never resurrect for key {:?}",
                    k
                );
            }
        }
        for (i, peer) in peers.iter().enumerate() {
            prop_assert_eq!(
                peer.crdt_snapshot(),
                expected.clone(),
                "peer {} diverged from causal oracle after healing round",
                i
            );
            prop_assert!(peer.crdt_digest().matches(&peers[0].crdt_digest()));
            prop_assert!(peer.crdt_deltas_since(&peers[0].crdt_digest()).is_empty());
        }
    }
}

// ---------------------------------------------------------------------------
// Part 2: Hybrid Logical Clock (HLC) Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn hlc_tick_is_strictly_monotonic_under_backward_jumps_and_stalls(
        initial_wall in 0u64..=(u64::MAX - 100_000),
        initial_logical in prop_oneof![0u32..16u32, (u32::MAX - 4)..=u32::MAX],
        wall_samples in prop::collection::vec(0u64..=(u64::MAX - 100_000), 1..=32),
    ) {
        let mut hlc = Hlc::new(initial_wall, initial_logical, "dmn_local");
        let mut prev = hlc.clone();

        for now_ms in wall_samples {
            let next = hlc.tick(now_ms);
            prop_assert!(
                next > prev,
                "tick({now_ms}) must be strictly monotonic: prev={prev:?}, next={next:?}"
            );
            prop_assert!(next.wall_ms >= prev.wall_ms);
            prop_assert!(next.wall_ms >= now_ms);
            prop_assert_eq!(&next.daemon_id, "dmn_local");
            if now_ms > prev.wall_ms {
                prop_assert_eq!(next.wall_ms, now_ms);
                prop_assert_eq!(next.logical, 0);
            }
            prev = next;
        }
    }

    #[test]
    fn hlc_receive_preserves_causality_and_rejects_excessive_drift(
        local_wall in 0u64..=10_000_000_000_000u64,
        local_logical in 0u32..1_000u32,
        remote_wall in 0u64..=10_000_000_000_000u64,
        remote_logical in 0u32..1_000u32,
        now_ms in 0u64..=10_000_000_000_000u64,
        max_drift_ms in 0u64..=120_000u64,
        local_id in arb_daemon_name(),
        remote_id in arb_daemon_name(),
    ) {
        let mut local = Hlc::new(local_wall, local_logical, local_id.clone());
        let before = local.clone();
        let remote = Hlc::new(remote_wall, remote_logical, remote_id);

        let drift = remote_wall.saturating_sub(now_ms);
        let outcome = local.receive_with_max_drift(now_ms, &remote, max_drift_ms);

        if drift > max_drift_ms {
            let expected = Err(HlcError::ExcessiveDrift {
                local_wall_ms: now_ms,
                remote_wall_ms: remote_wall,
                drift_ms: drift,
                max_drift_ms,
            });
            prop_assert_eq!(outcome, expected);
            // Rejected drift must never mutate local state.
            prop_assert_eq!(local, before);
        } else {
            let merged = outcome.expect("within drift bound and below u32::MAX");
            prop_assert!(
                merged > before,
                "receive must strictly exceed previous local HLC: before={before:?}, merged={merged:?}"
            );
            prop_assert!(
                merged > remote,
                "receive must strictly exceed remote HLC: remote={remote:?}, merged={merged:?}"
            );
            prop_assert_eq!(merged.wall_ms, before.wall_ms.max(remote.wall_ms).max(now_ms));
            prop_assert!(merged.wall_ms <= now_ms.max(before.wall_ms).saturating_add(max_drift_ms));
            prop_assert_eq!(&merged.daemon_id, &local_id);
            prop_assert_eq!(local, merged);
        }
    }

    #[test]
    fn hlc_multi_node_causal_chain_survives_skew_and_backward_wall_jumps(
        skews in prop::collection::vec(-25_000i64..=25_000i64, 4),
        events in prop::collection::vec((0usize..4usize, 0usize..4usize, -5_000i64..=15_000i64), 5..=30),
    ) {
        let clocks: Vec<HlcClock> = (0..4)
            .map(|i| HlcClock::with_max_drift(format!("dmn_node_{i}"), DEFAULT_MAX_DRIFT_MS))
            .collect();
        let mut wall_base = BASE_EPOCH_MS;

        for (sender, receiver, step_delta) in events {
            wall_base = wall_base.saturating_add_signed(step_delta).max(1_000_000);
            let sender_now = wall_base.saturating_add_signed(skews[sender]);
            let receiver_now = wall_base.saturating_add_signed(skews[receiver]);

            let prev_sender = clocks[sender].current();
            let sent = clocks[sender].tick(sender_now);
            prop_assert!(sent > prev_sender);

            if sender != receiver {
                let prev_receiver = clocks[receiver].current();
                // Even if receiver experienced a backward jump, `receive` either succeeds with
                // strict causal ordering or cleanly refuses excessive drift without mutating state.
                match clocks[receiver].receive(receiver_now, &sent) {
                    Ok(received) => {
                        prop_assert!(received > prev_receiver);
                        prop_assert!(received > sent);
                    }
                    Err(HlcError::ExcessiveDrift { .. }) => {
                        prop_assert_eq!(clocks[receiver].current(), prev_receiver);
                    }
                    Err(other) => prop_assert!(false, "unexpected HLC error: {other}"),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Part 3: Rendezvous / HRW Primary Election Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn hrw_election_is_deterministic_and_permutation_invariant(
        key in "[a-z0-9:_-]{1,32}",
        peers in prop::collection::vec(
            (
                1u128..=20u128,
                arb_node_role(),
                any::<bool>(),
                any::<bool>(),
                prop::option::of(prop_oneof![Just(0u32), 1u32..=500u32]),
            ),
            1..=12,
        ),
        perm_seed in any::<u64>(),
    ) {
        let candidates: Vec<PeerCandidate> = peers
            .into_iter()
            .map(|(seed, role, healthy, has_scope, weight_override)| {
                let scopes = if has_scope {
                    vec![key.clone()]
                } else {
                    vec!["other-scope".to_owned()]
                };
                let mut c = PeerCandidate::new(daemon_id(seed), role, scopes).with_health(healthy);
                c.weight_override = weight_override;
                c
            })
            .collect();

        // Deterministic permutation derived from `perm_seed`.
        let mut shuffled = candidates.clone();
        let mut state = perm_seed;
        for i in (1..shuffled.len()).rev() {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let j = (state as usize) % (i + 1);
            shuffled.swap(i, j);
        }

        let primary_orig = elect_primary(&key, &candidates);
        let primary_shuf = elect_primary(&key, &shuffled);
        prop_assert_eq!(primary_orig, primary_shuf);

        let ranked_orig = rank_candidates(&key, &candidates);
        let ranked_shuf = rank_candidates(&key, &shuffled);
        prop_assert_eq!(&ranked_orig, &ranked_shuf);
        prop_assert_eq!(primary_orig, ranked_orig.first().copied());

        // Every ranked candidate must be unique and eligible; primary must have maximal weight.
        let unique: BTreeSet<DaemonId> = ranked_orig.iter().copied().collect();
        prop_assert_eq!(unique.len(), ranked_orig.len());

        let max_weight = candidates
            .iter()
            .filter(|c| c.healthy && c.advertises_scope(&key) && c.effective_weight() > 0)
            .map(PeerCandidate::effective_weight)
            .max();
        match (primary_orig, max_weight) {
            (None, None) => {}
            (Some(winner), Some(expected_max)) => {
                let winner_max_weight = candidates
                    .iter()
                    .filter(|c| {
                        c.daemon_id == winner
                            && c.healthy
                            && c.advertises_scope(&key)
                            && c.effective_weight() > 0
                    })
                    .map(PeerCandidate::effective_weight)
                    .max();
                prop_assert_eq!(winner_max_weight, Some(expected_max));
            }
            other => prop_assert!(false, "eligibility mismatch: {other:?}"),
        }
    }

    #[test]
    fn hrw_minimal_disruption_on_single_peer_join_and_leave(
        n_nodes in 2usize..=10usize,
        roles in prop::collection::vec(arb_node_role(), 11),
        leave_idx_raw in 0usize..10usize,
        key_prefix in "[a-z0-9]{1,8}",
    ) {
        let keys: Vec<String> = (0..24)
            .map(|i| format!("sha256:{key_prefix}-key-{i:02}"))
            .collect();

        // Cluster C of N distinct healthy peers all serving `keys`.
        let cluster: Vec<PeerCandidate> = (0..n_nodes)
            .map(|i| PeerCandidate::new(daemon_id((i + 1) as u128), roles[i], keys.clone()))
            .collect();

        // 1. Join invariant: add 1 new peer X -> keys only stay with their existing primary OR
        //    move to X, NEVER between two existing peers.
        let newcomer_id = daemon_id(100);
        let mut with_join = cluster.clone();
        with_join.push(PeerCandidate::new(newcomer_id, roles[n_nodes], keys.clone()));

        for k in &keys {
            let before = elect_primary(k, &cluster).expect("non-empty cluster");
            let after = elect_primary(k, &with_join).expect("non-empty cluster");
            prop_assert!(
                after == before || after == newcomer_id,
                "key {k} moved between surviving peers on join: {before} -> {after} (newcomer {newcomer_id})"
            );
        }

        // 2. Leave invariant: remove 1 peer Y -> keys NOT owned by Y MUST stay with their
        //    existing primary (both when removed and when marked unhealthy).
        let leave_idx = leave_idx_raw % n_nodes;
        let leaving_id = cluster[leave_idx].daemon_id;
        let without_y: Vec<PeerCandidate> = cluster
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != leave_idx)
            .map(|(_, c)| c.clone())
            .collect();
        let mut unhealthy_y = cluster.clone();
        unhealthy_y[leave_idx].healthy = false;

        for k in &keys {
            let before = elect_primary(k, &cluster).expect("non-empty cluster");
            let after_remove = elect_primary(k, &without_y).expect("N >= 2 leaves >= 1 peer");
            let after_unhealthy = elect_primary(k, &unhealthy_y).expect("N >= 2 leaves >= 1 peer");
            prop_assert_eq!(after_remove, after_unhealthy);
            if before != leaving_id {
                prop_assert_eq!(
                    after_remove,
                    before,
                    "key {} moved from surviving peer {} to {} when {} left",
                    k,
                    before,
                    after_remove,
                    leaving_id
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Part 4: CrossDaemonReaper Safety Properties
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PropReapExecutor {
    verify_calls: AtomicUsize,
    execute_calls: AtomicUsize,
    live_obs: Mutex<LiveResourceObservation>,
    clock_gaps: Mutex<Vec<RecordedClockGap>>,
}

impl PropReapExecutor {
    fn new(obs: LiveResourceObservation, gaps: Vec<RecordedClockGap>) -> Self {
        Self {
            verify_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            live_obs: Mutex::new(obs),
            clock_gaps: Mutex::new(gaps),
        }
    }
}

impl ReapExecutor for PropReapExecutor {
    fn verify_live<'a>(
        &'a self,
        _target: &'a ReapTarget,
    ) -> ReapFuture<'a, Result<LiveResourceObservation, String>> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        let obs = self
            .live_obs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move { Ok(obs) })
    }

    fn clock_gaps_since<'a>(
        &'a self,
        _since: Timestamp,
    ) -> ReapFuture<'a, Result<Vec<RecordedClockGap>, String>> {
        let gaps = self
            .clock_gaps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move { Ok(gaps) })
    }

    fn execute_reap<'a>(
        &'a self,
        target: &'a ReapTarget,
        reaped_by: &'a str,
    ) -> ReapFuture<'a, Result<ReapAuditRecord, String>> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        let mut obs = self.live_obs.lock().unwrap_or_else(PoisonError::into_inner);
        match target.reap_action {
            ReapKind::Delete => {
                obs.exists = false;
                obs.state = "deleted".into();
            }
            ReapKind::Stop => {
                obs.state = "stopped".into();
            }
        }
        let audit = ReapAuditRecord {
            machine: format!("{}/{}", target.key.provider_kind, target.key.external_id),
            provider_instance: target.key.provider_kind.clone(),
            owner_daemon: target.owner_daemon.clone(),
            lease_until: target.lease_until,
            reap_action: target.reap_action,
            account_scope: target.account_scope.clone(),
            reaped_by: reaped_by.to_owned(),
            changed: true,
            already_absent: false,
        };
        Box::pin(async move { Ok(audit) })
    }
}

fn build_reap_metadata(
    managed: bool,
    owner: &str,
    scope: &str,
    lease_until: Timestamp,
    action: ReapKind,
) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    if managed {
        meta.insert(META_MANAGED.into(), "true".into());
    }
    meta.insert(META_OWNER_DAEMON.into(), owner.to_owned());
    meta.insert(META_ACCOUNT_SCOPE.into(), scope.to_owned());
    meta.insert(META_LEASE_UNTIL.into(), lease_until.to_string());
    meta.insert(META_REAP_ACTION.into(), action.as_str().to_owned());
    meta
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn reaper_enforces_single_primary_lease_expiry_and_owner_liveness(
        n_nodes in 2usize..=5usize,
        roles in prop::collection::vec(arb_node_role(), 5),
        managed in any::<bool>(),
        lease_offset in -120i64..=120i64,
        owner_hb_age_secs in 0i64..=120i64,
        action in arb_reap_kind(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio current-thread runtime");

        let scope = "sha256:cccccccccccccccc".to_owned();
        let scopes = vec![scope.clone()];
        let now = ts(500);
        let lease_until = ts(500 + lease_offset);
        // Owner is node 0; other nodes 1..n_nodes observe node 0's heartbeat at `now - owner_hb_age_secs`.
        let owner_hb = now - SignedDuration::from_secs(owner_hb_age_secs);
        let owner_live = owner_hb_age_secs <= DEFAULT_LIVENESS_THRESHOLD.as_secs();

        let ids: Vec<DaemonId> = (0..n_nodes).map(|i| daemon_id((i + 1) as u128)).collect();
        let owner_str = ids[0].to_string();
        let key = RemoteResourceKey::new(&scope, "cloud-a", "sbx-prop-1");
        let meta = build_reap_metadata(managed, &owner_str, &scope, lease_until, action);

        let delta = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: 1,
                hlc: Hlc::new(BASE_EPOCH_MS, 0, owner_str.clone()),
                owner_daemon: Some(owner_str.clone()),
                lease_until: Some(lease_until),
                reap_action: Some(action.as_str().to_owned()),
                metadata: meta.clone(),
            },
        };

        // Build all non-owner peers (1..n_nodes) with consistent view of each other and owner (0).
        let mut peers = Vec::new();
        for i in 1..n_nodes {
            let fed = standalone_federation(ids[i], roles[i], scopes.clone(), now);
            fed.crdt_merge(&delta);
            // Enroll owner (node 0) with heartbeat at `owner_hb`.
            fed.links.know(&peer_record(ids[0], roles[0], scopes.clone(), ts(0)), ts(0));
            record_peer_heartbeat(&fed, ids[0], roles[0], scopes.clone(), owner_hb, now);
            // Enroll all other live peers (1..n_nodes, j != i) as freshly heartbeating at `now`.
            for j in 1..n_nodes {
                if j != i {
                    fed.links.know(&peer_record(ids[j], roles[j], scopes.clone(), ts(0)), ts(0));
                    record_peer_heartbeat(&fed, ids[j], roles[j], scopes.clone(), now, now);
                }
            }
            peers.push(fed);
        }

        let obs = LiveResourceObservation {
            exists: true,
            state: "running".into(),
            provider_generation: 1,
            metadata: meta,
            verified_at: now,
        };
        let executor = PropReapExecutor::new(obs, Vec::new());

        let mut planned_reapers = 0usize;
        let mut executed_reapers = 0usize;
        for fed in &peers {
            let reaper = CrossDaemonReaper::with_config(fed.clone(), ReapConfig::default());
            let plan = reaper.plan(now);
            planned_reapers += plan.targets.len();
            let report = rt.block_on(reaper.sweep(&executor, now));
            executed_reapers += report.reaped.len();
        }

        // Safety invariants:
        // 1. Unmanaged, unexpired (now <= lease_until), or healthy owner -> ZERO reaps!
        if !managed || now <= lease_until || owner_live {
            prop_assert_eq!(planned_reapers, 0);
            prop_assert_eq!(executed_reapers, 0);
            prop_assert_eq!(executor.verify_calls.load(Ordering::SeqCst), 0);
            prop_assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
        } else {
            // 2. Otherwise EXACTLY ONE elected HRW primary plans and executes the reap!
            prop_assert_eq!(planned_reapers, 1);
            prop_assert_eq!(executed_reapers, 1);
            prop_assert_eq!(executor.verify_calls.load(Ordering::SeqCst), 1);
            prop_assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn reaper_never_double_reaps_across_repeated_sweeps_even_under_owner_clock_skew(
        action in arb_reap_kind(),
        owner_skew_ms in -45_000i64..=45_000i64,
        second_sweep_delay_secs in 1i64..=120i64,
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio current-thread runtime");

        let scope = "sha256:dddddddddddddddd".to_owned();
        let scopes = vec![scope.clone()];
        let owner_id = daemon_id(1);
        let primary_id = daemon_id(2);
        let t_sweep = ts(500);
        let lease_until = ts(400); // expired

        let primary = standalone_federation(primary_id, NodeRole::Workstation, scopes.clone(), t_sweep);
        primary.links.know(&peer_record(owner_id, NodeRole::Laptop, scopes.clone(), ts(0)), ts(0));
        // Owner went dark 60s ago (> 45s liveness grace).
        record_peer_heartbeat(
            &primary,
            owner_id,
            NodeRole::Laptop,
            scopes,
            t_sweep - SignedDuration::from_secs(60),
            t_sweep - SignedDuration::from_secs(60),
        );

        let key = RemoteResourceKey::new(&scope, "cloud-a", "sbx-skew-reap");
        let meta = build_reap_metadata(true, &owner_id.to_string(), &scope, lease_until, action);
        // Owner's HLC was stamped with clock skew relative to `t_sweep` (e.g. +45s ahead!).
        let owner_wall_ms = (BASE_EPOCH_MS + 500_000).saturating_add_signed(owner_skew_ms);
        let entry = RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: 1,
                hlc: Hlc::new(owner_wall_ms, 3, owner_id.to_string()),
                owner_daemon: Some(owner_id.to_string()),
                lease_until: Some(lease_until),
                reap_action: Some(action.as_str().to_owned()),
                metadata: meta.clone(),
            },
        };
        primary.crdt_merge(&entry);

        let obs = LiveResourceObservation {
            exists: true,
            state: "running".into(),
            provider_generation: 1,
            metadata: meta,
            verified_at: t_sweep,
        };
        let executor = PropReapExecutor::new(obs, Vec::new());
        let reaper = CrossDaemonReaper::new(primary.clone());

        // First sweep reaps once.
        let first = rt.block_on(reaper.sweep(&executor, t_sweep));
        prop_assert_eq!(first.reaped.len(), 1);
        prop_assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 1);

        // Second sweep MUST NOT re-verify or double-reap: CRDT state must already reflect the
        // tombstone (`Delete`) or stopped state (`Stop`).
        let t_second = t_sweep + SignedDuration::from_secs(second_sweep_delay_secs);
        primary.set_standalone_now(t_second);
        let second = rt.block_on(reaper.sweep(&executor, t_second));
        prop_assert!(
            second.reaped.is_empty(),
            "second sweep must never double-reap (action={action:?}, skew={owner_skew_ms}ms)"
        );
        prop_assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 1);
        prop_assert_eq!(
            executor.verify_calls.load(Ordering::SeqCst),
            1,
            "second sweep should skip from CRDT without re-probing provider (action={:?}, skew={}ms)",
            action,
            owner_skew_ms
        );

        // When the sleeping owner wakes up still holding the stale Running entry and syncs CRDT,
        // both peers converge to the reaped state with zero resurrection.
        let owner_fed = standalone_federation(owner_id, NodeRole::Laptop, vec![scope.clone()], t_second);
        owner_fed.crdt_merge(&entry);
        let sync = exchange_crdt_in_memory(&owner_fed, &primary);
        prop_assert!(sync.converged);
        let converged = owner_fed.crdt_state(&key).expect("converged state");
        prop_assert_eq!(converged.state.as_str(), match action {
            ReapKind::Delete => "deleted",
            ReapKind::Stop => "stopped",
        });
        prop_assert_eq!(converged.tombstoned, action == ReapKind::Delete);
        prop_assert_eq!(owner_fed.crdt_snapshot(), primary.crdt_snapshot());
    }

    #[test]
    fn reaper_stale_view_aborts_when_live_lease_renewed_or_clock_gap_persists(
        renew_ahead_secs in 0i64..=300i64,
        inject_clock_gap in any::<bool>(),
        action in arb_reap_kind(),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio current-thread runtime");

        let scope = "sha256:eeeeeeeeeeeeeeee".to_owned();
        let scopes = vec![scope.clone()];
        let owner_id = daemon_id(1);
        let primary_id = daemon_id(2);
        let now = ts(500);
        let stale_lease = ts(400); // stale CRDT thinks it expired
        let renewed_lease = now + SignedDuration::from_secs(renew_ahead_secs);

        let primary = standalone_federation(primary_id, NodeRole::Workstation, scopes.clone(), now);
        primary.links.know(&peer_record(owner_id, NodeRole::Laptop, scopes.clone(), ts(0)), ts(0));
        record_peer_heartbeat(
            &primary,
            owner_id,
            NodeRole::Laptop,
            scopes,
            now - SignedDuration::from_secs(90),
            now - SignedDuration::from_secs(90),
        );

        let key = RemoteResourceKey::new(&scope, "cloud-a", "sbx-stale");
        let stale_meta = build_reap_metadata(true, &owner_id.to_string(), &scope, stale_lease, action);
        primary.crdt_merge(&RemoteResourceDelta {
            key: key.clone(),
            state: RemoteResourceState {
                state: "running".into(),
                tombstoned: false,
                provider_generation: 1,
                hlc: Hlc::new(BASE_EPOCH_MS, 0, owner_id.to_string()),
                owner_daemon: Some(owner_id.to_string()),
                lease_until: Some(stale_lease),
                reap_action: Some(action.as_str().to_owned()),
                metadata: stale_meta,
            },
        });

        let live_meta = build_reap_metadata(true, &owner_id.to_string(), &scope, renewed_lease, action);
        let obs = LiveResourceObservation {
            exists: true,
            state: "running".into(),
            provider_generation: 1,
            metadata: live_meta,
            verified_at: now,
        };
        let gaps = if inject_clock_gap {
            vec![RecordedClockGap {
                at: now,
                gap: ClockGap::Slept(SignedDuration::from_secs(90)),
            }]
        } else {
            Vec::new()
        };
        let executor = PropReapExecutor::new(obs, gaps);
        let reaper = CrossDaemonReaper::new(primary);

        let report = rt.block_on(reaper.sweep(&executor, now));
        prop_assert!(report.reaped.is_empty());
        prop_assert_eq!(executor.execute_calls.load(Ordering::SeqCst), 0);
        let expected_reason = if inject_clock_gap {
            ReapSkipReason::ClockGapDetected
        } else {
            ReapSkipReason::LeaseNotExpired
        };
        prop_assert!(
            report
                .skipped
                .iter()
                .any(|s| s.key == key && s.reason == expected_reason)
        );
    }
}

// ---------------------------------------------------------------------------
// Targeted regression tests for edge cases uncovered by proptest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exchange_crdt_over_http_recovers_from_asymmetric_out_of_order_clock_vector_gaps() {
    let scope = "sha256:1111111111111111".to_owned();
    let scopes = vec![scope.clone()];
    let now = ts(100);

    let node_a = standalone_federation(daemon_id(1), NodeRole::Workstation, scopes.clone(), now);
    let node_b = standalone_federation(daemon_id(2), NodeRole::Laptop, scopes, now);
    let origin_c = daemon_id(3).to_string();

    let mk = |ext: &str, wall_ms: u64, origin: &str| RemoteResourceDelta {
        key: RemoteResourceKey::new(&scope, "cloud-a", ext),
        state: RemoteResourceState {
            state: "running".into(),
            tombstoned: false,
            provider_generation: 1,
            hlc: Hlc::new(wall_ms, 0, origin),
            owner_daemon: Some(origin.to_owned()),
            lease_until: None,
            reap_action: Some("delete".into()),
            metadata: BTreeMap::new(),
        },
    };

    // Origin C produced three deltas; packets arrived out of order with asymmetric drops:
    // - node_a dropped `res-1` (t+100) and `res-2` (t+200) arrived out of order, PLUS node_a
    //   has `res-0` (t+50) that node_b dropped, and node_a also wrote its own `res-local` (t+400).
    // - node_b has `res-1` (t+100) and `res-2` (t+200), so BOTH peers already observed C@t+200!
    // Without bidirectional scope reconciliation, `res-0` and `res-1` were hidden behind both
    // peers' clock vectors and failed to converge in one sync round.
    node_a.crdt_merge(&mk("res-0", BASE_EPOCH_MS + 50, &origin_c));
    node_a.crdt_merge(&mk("res-2", BASE_EPOCH_MS + 200, &origin_c));
    node_a.crdt_merge(&mk(
        "res-local",
        BASE_EPOCH_MS + 400,
        &daemon_id(1).to_string(),
    ));

    node_b.crdt_merge(&mk("res-1", BASE_EPOCH_MS + 100, &origin_c));
    node_b.crdt_merge(&mk("res-2", BASE_EPOCH_MS + 200, &origin_c));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server_fed = node_b.clone();
    let mut server = tokio::task::JoinSet::new();
    server.spawn(async move {
        let _ = axum::serve(listener, local_sync_router(server_fed))
            .with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{addr}");
    let stats = exchange_crdt_over_http(&node_a, &client, &base_url)
        .await
        .expect("http crdt sync");
    assert!(
        stats.converged,
        "one exchange_crdt_over_http call must heal asymmetric out-of-order clock-vector gaps"
    );
    assert_eq!(node_a.crdt_snapshot(), node_b.crdt_snapshot());
    assert_eq!(node_a.crdt_snapshot().len(), 4);

    // Follow-up sync ships 0 payloads.
    let idle = exchange_crdt_over_http(&node_a, &client, &base_url)
        .await
        .expect("idle crdt sync");
    assert!(idle.converged);
    assert_eq!(idle.deltas_sent, 0);
    assert_eq!(idle.deltas_received, 0);
    assert_eq!(idle.payload_wire_bytes, 0);

    let _ = tx.send(());
    while server.join_next().await.is_some() {}
}

#[test]
fn hlc_tick_saturates_without_regressing_at_u64_max() {
    let mut hlc = Hlc::new(u64::MAX, u32::MAX, "dmn_max");
    let before = hlc.clone();
    let after = hlc.tick(u64::MAX);
    assert!(after >= before);
    assert_eq!(after.wall_ms, u64::MAX);
    assert_eq!(after.logical, u32::MAX);
}
