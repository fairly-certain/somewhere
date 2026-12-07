//! Deterministic weighted Highest Random Weight (Rendezvous) single-poller election.
//!
//! Peers in a Forge federation advertise their [`NodeRole`] and the non-secret SHA-256
//! `account_scopes` they have healthy providers configured for. For any given
//! `account_scope`, every live peer independently evaluates [`elect_primary`] over the same
//! candidate set without Raft or quorum:
//!
//! - Works cleanly for 1, 2, 3, or N nodes (including when 1 of 2 nodes sleeps).
//! - Strictly favors higher [`NodeRole`] tiers (`Server: 400` > `Workstation: 300` >
//!   `Laptop: 100` > `EphemeralCi: 20`).
//! - Breaks ties deterministically within the same tier via
//!   `SHA-256(account_scope || ":" || peer_id)`.
//! - Failover and recovery handback are immediate and deterministic once peer liveness
//!   crosses the heartbeat threshold.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_kernel::{DaemonId, Health};

/// Explicit deterministic election weights for each [`NodeRole`] tier.
pub const WEIGHT_SERVER: u32 = 400;
pub const WEIGHT_WORKSTATION: u32 = 300;
pub const WEIGHT_LAPTOP: u32 = 100;
pub const WEIGHT_EPHEMERAL_CI: u32 = 20;

/// Default peer liveness threshold for HRW candidate inclusion, aligned with
/// `Health::STALE` (45 seconds).
pub const DEFAULT_LIVENESS_THRESHOLD: SignedDuration = Health::STALE;

/// Host role tier advertised by a federated daemon to bias single-poller election toward
/// always-on hosts over laptops and ephemeral runners.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    Server,
    #[default]
    Workstation,
    Laptop,
    EphemeralCi,
}

impl NodeRole {
    /// Deterministic election weight for this tier.
    pub const fn weight(self) -> u32 {
        match self {
            NodeRole::Server => WEIGHT_SERVER,
            NodeRole::Workstation => WEIGHT_WORKSTATION,
            NodeRole::Laptop => WEIGHT_LAPTOP,
            NodeRole::EphemeralCi => WEIGHT_EPHEMERAL_CI,
        }
    }

    /// Canonical snake_case wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeRole::Server => "server",
            NodeRole::Workstation => "workstation",
            NodeRole::Laptop => "laptop",
            NodeRole::EphemeralCi => "ephemeral_ci",
        }
    }

    /// Whether this role equals [`NodeRole::default`], used by `skip_serializing_if` for
    /// backward-compatible wire omissions.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`NodeRole`] string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown node role {0:?}: expected server, workstation, laptop, or ephemeral_ci")]
pub struct ParseNodeRoleError(pub String);

impl FromStr for NodeRole {
    type Err = ParseNodeRoleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "server" => Ok(NodeRole::Server),
            "workstation" => Ok(NodeRole::Workstation),
            "laptop" => Ok(NodeRole::Laptop),
            "ephemeral_ci" => Ok(NodeRole::EphemeralCi),
            other => Err(ParseNodeRoleError(other.to_owned())),
        }
    }
}

fn default_true() -> bool {
    true
}

/// One candidate daemon considered during weighted HRW election for an `account_scope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCandidate {
    pub daemon_id: DaemonId,
    #[serde(default)]
    pub role: NodeRole,
    /// Non-secret SHA-256 `account_scope` hashes this peer advertises as configured/healthy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_scopes: Vec<String>,
    /// Whether this peer is currently healthy/live within the liveness threshold.
    #[serde(default = "default_true")]
    pub healthy: bool,
    /// Optional explicit weight override; defaults to `role.weight()` when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_override: Option<u32>,
    /// Whether this peer said a pre-sleep goodbye: it stays out of election until it wakes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

impl PeerCandidate {
    /// Constructs a healthy candidate advertising `account_scopes`.
    pub fn new(daemon_id: DaemonId, role: NodeRole, account_scopes: Vec<String>) -> Self {
        Self {
            daemon_id,
            role,
            account_scopes,
            healthy: true,
            weight_override: None,
            draining: false,
        }
    }

    /// Constructs a healthy candidate advertising a single `account_scope`.
    pub fn for_scope(daemon_id: DaemonId, role: NodeRole, scope: impl Into<String>) -> Self {
        Self::new(daemon_id, role, vec![scope.into()])
    }

    /// Sets the peer's health flag.
    pub fn with_health(mut self, healthy: bool) -> Self {
        self.healthy = healthy;
        self
    }

    /// Sets whether the peer is draining before sleep (excluded from election while set).
    pub fn with_draining(mut self, draining: bool) -> Self {
        self.draining = draining;
        self
    }

    /// Effective election weight for this candidate (`0` means ineligible).
    pub fn effective_weight(&self) -> u32 {
        self.weight_override.unwrap_or_else(|| self.role.weight())
    }

    /// Returns true if this candidate advertises `scope`.
    pub fn advertises_scope(&self, scope: &str) -> bool {
        self.account_scopes.iter().any(|s| s == scope)
    }
}

/// Deterministic weighted Rendezvous score for a `(scope, peer_id, role_weight)` tuple.
///
/// Lexicographic ordering strictly prefers higher `weight` tiers (`Server` > `Workstation` >
/// `Laptop` > `EphemeralCi`) and breaks ties deterministically within the same tier via
/// `SHA-256(account_scope || ":" || peer_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HrwScore {
    pub weight: u32,
    pub hash: [u8; 32],
}

/// Computes `SHA-256(account_scope || ":" || peer_id)`.
pub fn hrw_hash(scope: &str, peer_id: &DaemonId) -> [u8; 32] {
    let peer = peer_id.to_string();
    let mut input = Vec::with_capacity(scope.len() + 1 + peer.len());
    input.extend_from_slice(scope.as_bytes());
    input.push(b':');
    input.extend_from_slice(peer.as_bytes());
    sha256(&input)
}

/// Computes SHA-256 over arbitrary bytes via workspace `sha2`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// Computes the weighted HRW score for `candidate` on `scope`, returning `None` if the
/// candidate is unhealthy, draining before sleep, has weight `0`, or does not advertise
/// `scope`.
pub fn score_candidate(scope: &str, candidate: &PeerCandidate) -> Option<HrwScore> {
    if !candidate.healthy || candidate.draining || !candidate.advertises_scope(scope) {
        return None;
    }
    let weight = candidate.effective_weight();
    if weight == 0 {
        return None;
    }
    Some(HrwScore {
        weight,
        hash: hrw_hash(scope, &candidate.daemon_id),
    })
}

/// Ranks all healthy candidates advertising `scope` in descending HRW priority order
/// (index `0` is the elected primary, index `1` the deterministic failover peer, etc.).
pub fn rank_candidates(scope: &str, candidates: &[PeerCandidate]) -> Vec<DaemonId> {
    // Deduplicate by DaemonId so repeated entries in a caller's list cannot skew ranking.
    let mut scored: BTreeMap<DaemonId, HrwScore> = BTreeMap::new();
    for candidate in candidates {
        if let Some(score) = score_candidate(scope, candidate) {
            scored
                .entry(candidate.daemon_id)
                .and_modify(|existing| {
                    if score > *existing {
                        *existing = score;
                    }
                })
                .or_insert(score);
        }
    }
    let mut ranked: Vec<(HrwScore, DaemonId)> = scored
        .into_iter()
        .map(|(daemon_id, score)| (score, daemon_id))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    ranked.into_iter().map(|(_, id)| id).collect()
}

/// Elects the single deterministic primary poller for `scope` among healthy `candidates`.
pub fn elect_primary(scope: &str, candidates: &[PeerCandidate]) -> Option<DaemonId> {
    let mut best: Option<(HrwScore, DaemonId)> = None;
    for candidate in candidates {
        let Some(score) = score_candidate(scope, candidate) else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((best_score, best_id)) => {
                score > best_score || (score == best_score && candidate.daemon_id > best_id)
            }
        };
        if replace {
            best = Some((score, candidate.daemon_id));
        }
    }
    best.map(|(_, id)| id)
}

/// Decides whether `self_id` should run periodic background polling for `scope`.
///
/// - Always returns `true` when `explicit_fresh` is set (on-demand fresh read bypasses
///   election).
/// - Otherwise returns `true` ONLY when `self_id` is elected primary or no healthy peers
///   share `scope`.
pub fn should_poll_periodically(
    self_id: &DaemonId,
    scope: &str,
    candidates: &[PeerCandidate],
    explicit_fresh: bool,
) -> bool {
    if explicit_fresh {
        return true;
    }
    match elect_primary(scope, candidates) {
        Some(primary) => primary == *self_id,
        None => true,
    }
}

/// Returns true when a peer is reachable and its newest heartbeat is within `threshold` of
/// `now`. Slight forward skew on the remote timestamp yields a negative age and counts as
/// live.
pub fn is_peer_live(
    last_heartbeat: Option<Timestamp>,
    reachable: bool,
    now: Timestamp,
    threshold: SignedDuration,
) -> bool {
    if !reachable {
        return false;
    }
    last_heartbeat.is_some_and(|hb| now.duration_since(hb) <= threshold)
}

/// Returns true when a peer may take new placements: it is live under [`is_peer_live`] and
/// has not said a pre-sleep goodbye. A peer that stops without one still drops out once its
/// heartbeat is older than `threshold`.
pub fn is_peer_eligible_for_placement(
    last_heartbeat: Option<Timestamp>,
    reachable: bool,
    draining: bool,
    now: Timestamp,
    threshold: SignedDuration,
) -> bool {
    !draining && is_peer_live(last_heartbeat, reachable, now, threshold)
}

/// Builds HRW [`PeerCandidate`] entries for every enrolled non-revoked peer tracked in
/// `links`, marking each healthy when reachable and within `threshold` of `now`, and
/// draining when it said a pre-sleep goodbye.
pub fn candidates_from_links(
    links: &crate::links::Links,
    now: Timestamp,
    threshold: SignedDuration,
) -> Vec<PeerCandidate> {
    links
        .all()
        .into_iter()
        .filter(|(_, link)| !matches!(link, crate::links::Link::Revoked { .. }))
        .filter_map(|(daemon, link)| {
            let peer = links.peer(&daemon)?;
            let daemon_id: DaemonId = daemon.parse().ok()?;
            let last = link.last();
            let reachable = matches!(link, crate::links::Link::Answered(_));
            let hb = last.and_then(|a| a.heartbeat_at.or(Some(a.at)));
            let healthy = is_peer_live(hb, reachable, now, threshold);
            let role = last.map_or(peer.node_role, |a| a.meta.node_role);
            let scopes = last
                .filter(|a| !a.meta.account_scopes.is_empty())
                .map_or_else(
                    || peer.account_scopes.clone(),
                    |a| a.meta.account_scopes.clone(),
                );
            let draining = links.is_draining(&daemon);
            Some(
                PeerCandidate::new(daemon_id, role, scopes)
                    .with_health(healthy)
                    .with_draining(draining),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> DaemonId {
        DaemonId::from_parts(Timestamp::from_second(1_794_000_000).expect("ts"), n)
    }

    const SCOPE_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SCOPE_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn role_weights_and_serde_round_trip() {
        assert_eq!(NodeRole::Server.weight(), 400);
        assert_eq!(NodeRole::Workstation.weight(), 300);
        assert_eq!(NodeRole::Laptop.weight(), 100);
        assert_eq!(NodeRole::EphemeralCi.weight(), 20);
        assert_eq!(NodeRole::default(), NodeRole::Workstation);

        for (role, wire) in [
            (NodeRole::Server, "\"server\""),
            (NodeRole::Workstation, "\"workstation\""),
            (NodeRole::Laptop, "\"laptop\""),
            (NodeRole::EphemeralCi, "\"ephemeral_ci\""),
        ] {
            assert_eq!(serde_json::to_string(&role).expect("serialize"), wire);
            assert_eq!(
                serde_json::from_str::<NodeRole>(wire).expect("deserialize"),
                role
            );
            assert_eq!(role.as_str().parse::<NodeRole>().expect("parse"), role);
        }
    }

    #[test]
    fn higher_role_tiers_strictly_dominate_across_many_scopes() {
        let server = id(1);
        let workstation = id(2);
        let laptop = id(3);
        let ci = id(4);

        for i in 0..50 {
            let scope = format!("sha256:scope-{i:04}");
            let all = vec![
                PeerCandidate::for_scope(ci, NodeRole::EphemeralCi, &scope),
                PeerCandidate::for_scope(laptop, NodeRole::Laptop, &scope),
                PeerCandidate::for_scope(workstation, NodeRole::Workstation, &scope),
                PeerCandidate::for_scope(server, NodeRole::Server, &scope),
            ];
            assert_eq!(elect_primary(&scope, &all), Some(server));
            assert_eq!(
                rank_candidates(&scope, &all),
                vec![server, workstation, laptop, ci]
            );
        }
    }

    #[test]
    fn works_with_one_two_three_or_n_nodes_without_quorum() {
        let w = id(10);
        let l1 = id(20);
        let l2 = id(30);

        // 1 node: elects itself.
        let one = [PeerCandidate::for_scope(l1, NodeRole::Laptop, SCOPE_A)];
        assert_eq!(elect_primary(SCOPE_A, &one), Some(l1));
        assert!(should_poll_periodically(&l1, SCOPE_A, &one, false));

        // 2 nodes (workstation + laptop): workstation wins; if workstation sleeps, laptop wins.
        let two = [
            PeerCandidate::for_scope(w, NodeRole::Workstation, SCOPE_A),
            PeerCandidate::for_scope(l1, NodeRole::Laptop, SCOPE_A),
        ];
        assert_eq!(elect_primary(SCOPE_A, &two), Some(w));
        assert!(should_poll_periodically(&w, SCOPE_A, &two, false));
        assert!(!should_poll_periodically(&l1, SCOPE_A, &two, false));
        // explicit_fresh always overrides election.
        assert!(should_poll_periodically(&l1, SCOPE_A, &two, true));

        let two_sleeping = [
            PeerCandidate::for_scope(w, NodeRole::Workstation, SCOPE_A).with_health(false),
            PeerCandidate::for_scope(l1, NodeRole::Laptop, SCOPE_A),
        ];
        assert_eq!(elect_primary(SCOPE_A, &two_sleeping), Some(l1));
        assert!(should_poll_periodically(&l1, SCOPE_A, &two_sleeping, false));

        // 3 nodes (1 workstation + 2 laptops): workstation -> failover to exact 1 laptop -> handback.
        let three = [
            PeerCandidate::for_scope(w, NodeRole::Workstation, SCOPE_A),
            PeerCandidate::for_scope(l1, NodeRole::Laptop, SCOPE_A),
            PeerCandidate::for_scope(l2, NodeRole::Laptop, SCOPE_A),
        ];
        assert_eq!(elect_primary(SCOPE_A, &three), Some(w));

        let three_failed = [
            PeerCandidate::for_scope(w, NodeRole::Workstation, SCOPE_A).with_health(false),
            PeerCandidate::for_scope(l1, NodeRole::Laptop, SCOPE_A),
            PeerCandidate::for_scope(l2, NodeRole::Laptop, SCOPE_A),
        ];
        let failover = elect_primary(SCOPE_A, &three_failed).expect("laptop failover");
        assert!(failover == l1 || failover == l2);
        let other_laptop = if failover == l1 { l2 } else { l1 };
        assert!(should_poll_periodically(
            &failover,
            SCOPE_A,
            &three_failed,
            false
        ));
        assert!(!should_poll_periodically(
            &other_laptop,
            SCOPE_A,
            &three_failed,
            false
        ));
        // Order-independent across peers observing the candidate list in reverse order.
        let reversed: Vec<PeerCandidate> = three_failed.iter().rev().cloned().collect();
        assert_eq!(elect_primary(SCOPE_A, &reversed), Some(failover));

        // Workstation recovers -> deterministic handback.
        assert_eq!(elect_primary(SCOPE_A, &three), Some(w));
    }

    #[test]
    fn no_peers_sharing_scope_still_allows_self_to_poll() {
        let me = id(1);
        let peer = id(2);
        let candidates = [PeerCandidate::for_scope(peer, NodeRole::Server, SCOPE_B)];
        assert_eq!(elect_primary(SCOPE_A, &candidates), None);
        assert!(should_poll_periodically(&me, SCOPE_A, &candidates, false));
    }

    #[test]
    fn same_tier_ties_break_deterministically_by_sha256() {
        let a = id(101);
        let b = id(202);
        let c = id(303);
        let candidates = [
            PeerCandidate::for_scope(a, NodeRole::Laptop, SCOPE_A),
            PeerCandidate::for_scope(b, NodeRole::Laptop, SCOPE_A),
            PeerCandidate::for_scope(c, NodeRole::Laptop, SCOPE_A),
        ];
        let expected = [a, b, c]
            .into_iter()
            .max_by_key(|d| (hrw_hash(SCOPE_A, d), *d))
            .expect("non-empty");
        assert_eq!(elect_primary(SCOPE_A, &candidates), Some(expected));
    }

    #[test]
    fn peer_liveness_checks_reachability_and_threshold() {
        let now = Timestamp::from_second(1_794_000_100).expect("ts");
        let fresh = now - SignedDuration::from_secs(20);
        let boundary = now - DEFAULT_LIVENESS_THRESHOLD;
        let expired = now - DEFAULT_LIVENESS_THRESHOLD - SignedDuration::from_secs(1);

        assert!(is_peer_live(
            Some(fresh),
            true,
            now,
            DEFAULT_LIVENESS_THRESHOLD
        ));
        assert!(is_peer_live(
            Some(boundary),
            true,
            now,
            DEFAULT_LIVENESS_THRESHOLD
        ));
        assert!(!is_peer_live(
            Some(expired),
            true,
            now,
            DEFAULT_LIVENESS_THRESHOLD
        ));
        assert!(!is_peer_live(
            Some(fresh),
            false,
            now,
            DEFAULT_LIVENESS_THRESHOLD
        ));
        assert!(!is_peer_live(None, true, now, DEFAULT_LIVENESS_THRESHOLD));
    }

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        let hex =
            |bytes: [u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn a_draining_candidate_never_scores_and_is_never_offered_placements() {
        let live = PeerCandidate::for_scope(id(1), NodeRole::Server, SCOPE_A);
        let draining = live.clone().with_draining(true);
        assert!(score_candidate(SCOPE_A, &live).is_some());
        assert_eq!(score_candidate(SCOPE_A, &draining), None);
        let others = PeerCandidate::for_scope(id(2), NodeRole::Laptop, SCOPE_A);
        assert_eq!(
            elect_primary(SCOPE_A, &[live.clone(), others.clone()]),
            Some(id(1))
        );
        assert_eq!(
            elect_primary(SCOPE_A, &[draining.clone(), others]),
            Some(id(2))
        );

        // `draining` is omitted on the wire unless set, and older peers decode as not draining.
        let wire = serde_json::to_value(&live).unwrap();
        assert!(wire.get("draining").is_none());
        assert_eq!(serde_json::to_value(&draining).unwrap()["draining"], true);
        let legacy: PeerCandidate =
            serde_json::from_value(serde_json::json!({"daemon_id": id(3)})).unwrap();
        assert!(!legacy.draining && legacy.healthy);

        let t0 = Timestamp::from_second(1_794_000_000).unwrap();
        let after = |s: i64| t0 + SignedDuration::from_secs(s);
        let limit = DEFAULT_LIVENESS_THRESHOLD;
        assert_eq!(limit, SignedDuration::from_secs(45));
        assert!(is_peer_eligible_for_placement(
            Some(t0),
            true,
            false,
            after(45),
            limit
        ));
        assert!(!is_peer_eligible_for_placement(
            Some(t0),
            true,
            false,
            after(46),
            limit
        ));
        assert!(!is_peer_eligible_for_placement(
            Some(t0),
            true,
            true,
            after(0),
            limit
        ));
        assert!(!is_peer_eligible_for_placement(
            Some(t0),
            false,
            false,
            after(0),
            limit
        ));
    }
}
