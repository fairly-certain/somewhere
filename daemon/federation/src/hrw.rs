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

/// Pure-Rust FIPS 180-4 SHA-256 over arbitrary bytes (avoids altering `Cargo.lock` or
/// `boundary.toml` workspace edges).
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// Computes the weighted HRW score for `candidate` on `scope`, returning `None` if the
/// candidate is unhealthy, has weight `0`, or does not advertise `scope`.
pub fn score_candidate(scope: &str, candidate: &PeerCandidate) -> Option<HrwScore> {
    if !candidate.healthy || !candidate.advertises_scope(scope) {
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

/// Builds HRW [`PeerCandidate`] entries for every enrolled non-revoked peer tracked in
/// `links`, marking each healthy when reachable and within `threshold` of `now`.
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
            Some(PeerCandidate::new(daemon_id, role, scopes).with_health(healthy))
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
}
