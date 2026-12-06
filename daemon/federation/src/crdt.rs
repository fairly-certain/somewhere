//! Delta-State CRDT and compact `< 1 KB` reconnect digest for federated remote resources.
//!
//! Each remote resource is keyed by [`RemoteResourceKey`] and converges deterministically
//! across peers under [`DeltaCrdt::merge`] with exact precedence:
//!
//! 1. Higher `provider_generation` wins (when `a.provider_generation != b.provider_generation`).
//! 2. **Tombstone dominance**: within the same `provider_generation`, `tombstoned == true`
//!    (`Deleted`) ALWAYS dominates `tombstoned == false` (`Running`/`Stopped`), even under
//!    `±45 s` clock skew.
//! 3. Higher [`Hlc`] `(wall_ms, logical, daemon_id)` wins (total deterministic tie-breaker).
//!
//! Because this defines a total order on [`RemoteResourceState`], [`DeltaCrdt::merge`] is
//! algebraically commutative, associative, and idempotent.
//!
//! On reconnect after partition or sleep, peers exchange [`SyncDigest`] (`< 1 KB` wire JSON):
//! - Matching digests ship **0** resource payloads.
//! - Differing digests ship ONLY the missing or newer [`RemoteResourceDelta`] entries since
//!   the peer's observed HLC clock vector (with targeted per-scope reconciliation when needed).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::hlc::Hlc;
use crate::hrw::sha256;

/// Target serialized JSON wire ceiling for a typical federation's [`SyncDigest`].
pub const MAX_TYPICAL_DIGEST_BYTES: usize = 1024;

/// Stable cross-daemon identity for a provider-managed remote resource.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RemoteResourceKey {
    pub account_scope: String,
    pub provider_kind: String,
    pub external_id: String,
}

impl RemoteResourceKey {
    pub fn new(
        account_scope: impl Into<String>,
        provider_kind: impl Into<String>,
        external_id: impl Into<String>,
    ) -> Self {
        Self {
            account_scope: account_scope.into(),
            provider_kind: provider_kind.into(),
            external_id: external_id.into(),
        }
    }
}

/// Replicated state of one remote resource with causal HLC and tombstone dominance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteResourceState {
    pub state: String,
    #[serde(default)]
    pub tombstoned: bool,
    #[serde(default)]
    pub provider_generation: u64,
    pub hlc: Hlc,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_daemon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl RemoteResourceState {
    /// Strict total precedence order used by [`DeltaCrdt::merge`]:
    ///
    /// 1. Higher `provider_generation` wins.
    /// 2. Within the same `provider_generation`, `tombstoned == true` ALWAYS dominates
    ///    `tombstoned == false`.
    /// 3. Higher `Hlc(wall_ms, logical, daemon_id)` wins.
    /// 4. Remaining fields break synthetic ties deterministically so merge stays strictly
    ///    commutative and associative on all inputs.
    pub fn cmp_precedence(&self, other: &Self) -> Ordering {
        self.provider_generation
            .cmp(&other.provider_generation)
            .then_with(|| self.tombstoned.cmp(&other.tombstoned))
            .then_with(|| self.hlc.cmp(&other.hlc))
            .then_with(|| self.state.cmp(&other.state))
            .then_with(|| self.owner_daemon.cmp(&other.owner_daemon))
            .then_with(|| self.lease_until.cmp(&other.lease_until))
            .then_with(|| self.reap_action.cmp(&other.reap_action))
            .then_with(|| self.metadata.cmp(&other.metadata))
    }

    /// Returns true if `self` strictly outranks `other` under [`Self::cmp_precedence`].
    pub fn dominates(&self, other: &Self) -> bool {
        self.cmp_precedence(other) == Ordering::Greater
    }
}

/// One resource delta shipped between peers during CRDT reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteResourceDelta {
    pub key: RemoteResourceKey,
    pub state: RemoteResourceState,
}

/// Compact per-`account_scope` state digest (128-bit truncated SHA-256 hex + entry count).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDigest {
    pub digest: String,
    pub count: u32,
}

/// Compact `< 1 KB` reconnect digest exchanged between federated peers.
///
/// Size is `O(|scopes| + |daemons|)` and independent of the number of tracked resources.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SyncDigest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root_digest: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<String, ScopeDigest>,
    /// Per-origin-daemon high-water `(wall_ms, logical)` cursor observed by this node.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clock_vector: BTreeMap<String, (u64, u32)>,
}

impl SyncDigest {
    /// Returns true when both peers hold the exact same resource state across every scope.
    pub fn matches(&self, other: &SyncDigest) -> bool {
        self.root_digest == other.root_digest && self.scopes == other.scopes
    }

    /// Returns the sorted list of `account_scope` names whose state digest differs from
    /// `other` (including scopes present on only one side).
    pub fn differing_scopes(&self, other: &SyncDigest) -> Vec<String> {
        let mut out = Vec::new();
        for (scope, mine) in &self.scopes {
            if other.scopes.get(scope) != Some(mine) {
                out.push(scope.clone());
            }
        }
        for scope in other.scopes.keys() {
            if !self.scopes.contains_key(scope) {
                out.push(scope.clone());
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Exact serialized JSON byte length of this digest on the wire.
    pub fn serialized_bytes(&self) -> usize {
        serde_json::to_vec(self).map_or(usize::MAX, |v| v.len())
    }
}

/// Delta-State CRDT map of replicated remote resources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeltaCrdt {
    entries: BTreeMap<RemoteResourceKey, RemoteResourceState>,
    /// High-water `(wall_ms, logical)` seen from every origin daemon across all merged
    /// deltas (including dominated deltas), keeping reconnect delta filters tight.
    observed_clocks: BTreeMap<String, (u64, u32)>,
}

impl DeltaCrdt {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merges one [`RemoteResourceDelta`] into this CRDT.
    ///
    /// Returns `true` if the stored state changed (new key or strictly higher precedence),
    /// or `false` if the delta was idempotent or dominated.
    pub fn merge(&mut self, delta: &RemoteResourceDelta) -> bool {
        self.record_clock(&delta.state.hlc);
        match self.entries.get_mut(&delta.key) {
            None => {
                self.entries.insert(delta.key.clone(), delta.state.clone());
                true
            }
            Some(existing) => {
                if delta.state.dominates(existing) {
                    *existing = delta.state.clone();
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Merges a slice of deltas, returning how many changed local state.
    pub fn merge_all(&mut self, deltas: &[RemoteResourceDelta]) -> usize {
        let mut applied = 0;
        for delta in deltas {
            if self.merge(delta) {
                applied += 1;
            }
        }
        applied
    }

    /// Merges every entry from `other` into `self`, returning how many entries changed.
    pub fn merge_crdt(&mut self, other: &DeltaCrdt) -> usize {
        for (daemon, cursor) in &other.observed_clocks {
            self.observed_clocks
                .entry(daemon.clone())
                .and_modify(|existing| {
                    if *cursor > *existing {
                        *existing = *cursor;
                    }
                })
                .or_insert(*cursor);
        }
        let mut applied = 0;
        for (key, state) in &other.entries {
            if self.merge(&RemoteResourceDelta {
                key: key.clone(),
                state: state.clone(),
            }) {
                applied += 1;
            }
        }
        applied
    }

    /// Looks up the current converged state of `key`.
    pub fn get(&self, key: &RemoteResourceKey) -> Option<&RemoteResourceState> {
        self.entries.get(key)
    }

    /// Returns all tracked resource states in canonical key order.
    pub fn entries(&self) -> &BTreeMap<RemoteResourceKey, RemoteResourceState> {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all entries belonging to `scope` as deltas.
    pub fn entries_in_scope(&self, scope: &str) -> Vec<RemoteResourceDelta> {
        self.entries
            .iter()
            .filter(|(k, _)| k.account_scope == scope)
            .map(|(key, state)| RemoteResourceDelta {
                key: key.clone(),
                state: state.clone(),
            })
            .collect()
    }

    /// Computes the compact [`SyncDigest`] over this CRDT's current state.
    pub fn digest(&self) -> SyncDigest {
        let mut by_scope: BTreeMap<&str, Vec<(&RemoteResourceKey, &RemoteResourceState)>> =
            BTreeMap::new();
        for (key, state) in &self.entries {
            by_scope
                .entry(key.account_scope.as_str())
                .or_default()
                .push((key, state));
        }

        let mut scopes = BTreeMap::new();
        let mut root_buf = Vec::new();
        for (scope, items) in by_scope {
            let mut scope_buf = Vec::new();
            scope_buf.extend_from_slice(scope.as_bytes());
            scope_buf.push(0);
            for (key, state) in &items {
                encode_entry(&mut scope_buf, key, state);
            }
            let scope_hex = short_hex(&sha256(&scope_buf));
            let count = u32::try_from(items.len()).unwrap_or(u32::MAX);
            root_buf.extend_from_slice(scope.as_bytes());
            root_buf.push(b'=');
            root_buf.extend_from_slice(scope_hex.as_bytes());
            root_buf.push(b':');
            root_buf.extend_from_slice(&count.to_le_bytes());
            root_buf.push(b'\n');
            scopes.insert(
                scope.to_owned(),
                ScopeDigest {
                    digest: scope_hex,
                    count,
                },
            );
        }

        let root_digest = if scopes.is_empty() {
            String::new()
        } else {
            short_hex(&sha256(&root_buf))
        };

        SyncDigest {
            root_digest,
            scopes,
            clock_vector: self.observed_clocks.clone(),
        }
    }

    /// Computes ONLY the missing or newer [`RemoteResourceDelta`] entries relative to
    /// `peer_digest`. Returns an empty vector (0 payloads) when digests match.
    pub fn deltas_since(&self, peer_digest: &SyncDigest) -> Vec<RemoteResourceDelta> {
        self.deltas_for(peer_digest, &[])
    }

    /// Like [`Self::deltas_since`], plus optional explicit `reconcile_scopes` that ship all
    /// entries in those specific differing scopes to recover from out-of-order partial gossip.
    pub fn deltas_for(
        &self,
        peer_digest: &SyncDigest,
        reconcile_scopes: &[String],
    ) -> Vec<RemoteResourceDelta> {
        let mine = self.digest();
        if mine.matches(peer_digest) {
            return Vec::new();
        }
        let mut deltas = Vec::new();
        for (key, state) in &self.entries {
            let scope = key.account_scope.as_str();
            if mine.scopes.get(scope) == peer_digest.scopes.get(scope) {
                continue;
            }
            let force_scope = reconcile_scopes.iter().any(|s| s == scope);
            let peer_cursor = peer_digest.clock_vector.get(&state.hlc.daemon_id).copied();
            let entry_cursor = state.hlc.cursor();
            let is_newer = peer_cursor.is_none_or(|seen| entry_cursor > seen);
            if force_scope || is_newer {
                deltas.push(RemoteResourceDelta {
                    key: key.clone(),
                    state: state.clone(),
                });
            }
        }
        deltas
    }

    fn record_clock(&mut self, hlc: &Hlc) {
        let cursor = hlc.cursor();
        self.observed_clocks
            .entry(hlc.daemon_id.clone())
            .and_modify(|existing| {
                if cursor > *existing {
                    *existing = cursor;
                }
            })
            .or_insert(cursor);
    }
}

/// Encodes the first 16 bytes of a SHA-256 digest as 32 lowercase hex characters (128 bits).
fn short_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let take = bytes.len().min(16);
    let mut out = String::with_capacity(take * 2);
    for &b in bytes.iter().take(take) {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn encode_entry(buf: &mut Vec<u8>, key: &RemoteResourceKey, state: &RemoteResourceState) {
    let push_str = |b: &mut Vec<u8>, s: &str| {
        b.extend_from_slice(&(s.len() as u64).to_le_bytes());
        b.extend_from_slice(s.as_bytes());
    };
    push_str(buf, &key.account_scope);
    push_str(buf, &key.provider_kind);
    push_str(buf, &key.external_id);
    push_str(buf, &state.state);
    buf.push(u8::from(state.tombstoned));
    buf.extend_from_slice(&state.provider_generation.to_le_bytes());
    buf.extend_from_slice(&state.hlc.wall_ms.to_le_bytes());
    buf.extend_from_slice(&state.hlc.logical.to_le_bytes());
    push_str(buf, &state.hlc.daemon_id);
    match &state.owner_daemon {
        Some(owner) => {
            buf.push(1u8);
            push_str(buf, owner);
        }
        None => buf.push(0u8),
    }
    match state.lease_until {
        Some(ts) => {
            buf.push(1u8);
            buf.extend_from_slice(&ts.as_nanosecond().to_le_bytes());
        }
        None => buf.push(0u8),
    }
    match &state.reap_action {
        Some(action) => {
            buf.push(1u8);
            push_str(buf, action);
        }
        None => buf.push(0u8),
    }
    buf.extend_from_slice(&(state.metadata.len() as u64).to_le_bytes());
    for (k, v) in &state.metadata {
        push_str(buf, k);
        push_str(buf, v);
    }
}

/// Builds this daemon's compact [`crate::wire::PeerHeartbeat`] for `/v1/peers/heartbeat`.
pub async fn handle_heartbeat(
    federation: &crate::Federation,
) -> Result<crate::wire::PeerHeartbeat, sw_kernel::EffectError> {
    let claim = federation.claim().await?;
    Ok(crate::wire::PeerHeartbeat {
        daemon: claim.daemon,
        epoch: claim.epoch,
        build: claim.build,
        display_name: claim.display_name,
        endpoints: claim.endpoints,
        heartbeat_at: claim.heartbeat_at,
        node_role: claim.node_role,
        account_scopes: claim.account_scopes,
        hlc: claim.hlc,
    })
}

/// Returns this daemon's compact `< 1 KB` [`SyncDigest`].
pub fn handle_crdt_digest(federation: &crate::Federation) -> SyncDigest {
    federation.crdt_digest()
}

/// Handles an inbound [`crate::wire::CrdtSyncRequest`]: merges pushed caller deltas,
/// synchronizes bounded HLC, and returns ONLY missing or newer deltas (0 payloads when
/// digests match).
pub fn handle_crdt_sync(
    federation: &crate::Federation,
    request: crate::wire::CrdtSyncRequest,
) -> crate::wire::CrdtSyncResponse {
    if let Some(remote_hlc) = &request.hlc {
        let _ = federation.receive_hlc(remote_hlc);
    }
    if !request.deltas.is_empty() {
        federation.crdt_merge_all(&request.deltas);
    }
    let local_digest = federation.crdt_digest();
    let matched = local_digest.matches(&request.digest);
    let deltas = if matched {
        Vec::new()
    } else {
        federation.crdt_deltas_for(&request.digest, &request.reconcile_scopes)
    };
    crate::wire::CrdtSyncResponse {
        digest: local_digest,
        hlc: federation.hlc_now(),
        matched,
        deltas,
    }
}

/// Builds an `axum::Router` serving `/v1/peers/heartbeat`, `/v1/peers/crdt/digest`, and
/// `/v1/peers/crdt/sync` for local HTTP transport.
pub fn local_sync_router(federation: std::sync::Arc<crate::Federation>) -> axum::Router {
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};

    async fn heartbeat_route(
        State(fed): State<std::sync::Arc<crate::Federation>>,
    ) -> Result<Json<crate::wire::PeerHeartbeat>, StatusCode> {
        handle_heartbeat(&fed)
            .await
            .map(Json)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    async fn digest_route(
        State(fed): State<std::sync::Arc<crate::Federation>>,
    ) -> Json<SyncDigest> {
        Json(handle_crdt_digest(&fed))
    }

    async fn sync_route(
        State(fed): State<std::sync::Arc<crate::Federation>>,
        Json(req): Json<crate::wire::CrdtSyncRequest>,
    ) -> Json<crate::wire::CrdtSyncResponse> {
        Json(handle_crdt_sync(&fed, req))
    }

    Router::new()
        .route("/v1/peers/heartbeat", get(heartbeat_route))
        .route("/v1/peers/crdt/digest", get(digest_route))
        .route("/v1/peers/crdt/sync", post(sync_route))
        .with_state(federation)
}

/// Authenticated peer routes for `/v1/peers/heartbeat`, `/v1/peers/crdt/digest`, and
/// `/v1/peers/crdt/sync`, merged into the tailnet listener by [`crate::serve_gated`].
pub(crate) fn peer_sync_router(federation: std::sync::Arc<crate::Federation>) -> axum::Router {
    use std::net::SocketAddr;

    use axum::extract::{ConnectInfo, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};

    fn claimed_header(headers: &HeaderMap) -> Option<sw_contract::DaemonId> {
        headers
            .get(crate::client::CLAIM_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| serde_json::from_value(serde_json::Value::String(v.to_owned())).ok())
    }

    async fn peer_heartbeat(State(fed): State<std::sync::Arc<crate::Federation>>) -> Response {
        match handle_heartbeat(&fed).await {
            Ok(hb) => (StatusCode::OK, Json(hb)).into_response(),
            Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    async fn peer_digest(
        State(fed): State<std::sync::Arc<crate::Federation>>,
        ConnectInfo(remote): ConnectInfo<SocketAddr>,
        headers: HeaderMap,
    ) -> Response {
        let routes = crate::PeerRoutes::new(fed.clone());
        let claimed = claimed_header(&headers);
        if routes
            .enrolled(remote, claimed.as_ref(), None)
            .await
            .is_err()
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        (StatusCode::OK, Json(handle_crdt_digest(&fed))).into_response()
    }

    async fn peer_sync(
        State(fed): State<std::sync::Arc<crate::Federation>>,
        ConnectInfo(remote): ConnectInfo<SocketAddr>,
        headers: HeaderMap,
        Json(req): Json<crate::wire::CrdtSyncRequest>,
    ) -> Response {
        let routes = crate::PeerRoutes::new(fed.clone());
        let claimed = claimed_header(&headers);
        if routes
            .enrolled(remote, claimed.as_ref(), None)
            .await
            .is_err()
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        (StatusCode::OK, Json(handle_crdt_sync(&fed, req))).into_response()
    }

    Router::new()
        .route("/v1/peers/heartbeat", get(peer_heartbeat))
        .route("/v1/peers/crdt/digest", get(peer_digest))
        .route("/v1/peers/crdt/sync", post(peer_sync))
        .with_state(federation)
}

/// Fetches a peer's [`crate::wire::PeerHeartbeat`] over HTTP (`base_url` such as
/// `http://127.0.0.1:PORT`).
pub async fn fetch_heartbeat_over_http(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<crate::wire::PeerHeartbeat, String> {
    let url = format!("{}/v1/peers/heartbeat", base_url.trim_end_matches('/'));
    let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("heartbeat HTTP {}", resp.status()));
    }
    let body = resp.bytes().await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

fn apply_sync_response(
    local: &crate::Federation,
    stats: &mut crate::wire::CrdtExchangeStats,
    resp: &crate::wire::CrdtSyncResponse,
) {
    if let Some(hlc) = &resp.hlc {
        let _ = local.receive_hlc(hlc);
    }
    if !resp.deltas.is_empty() {
        stats.deltas_received += resp.deltas.len();
        stats.payload_wire_bytes += serde_json::to_vec(&resp.deltas).map_or(0, |v| v.len());
        local.crdt_merge_all(&resp.deltas);
    }
}

fn build_push_request(
    local: &crate::Federation,
    local_digest: SyncDigest,
    remote_digest: &SyncDigest,
    force_reconcile: bool,
    stats: &mut crate::wire::CrdtExchangeStats,
) -> (crate::wire::CrdtSyncRequest, bool) {
    let mut reconcile_scopes = if force_reconcile {
        local_digest.differing_scopes(remote_digest)
    } else {
        Vec::new()
    };
    let mut deltas = local.crdt_deltas_for(remote_digest, &reconcile_scopes);
    let mut reconciled = force_reconcile;
    if !reconciled && deltas.is_empty() {
        reconcile_scopes = local_digest.differing_scopes(remote_digest);
        deltas = local.crdt_deltas_for(remote_digest, &reconcile_scopes);
        reconciled = true;
    }
    stats.deltas_sent += deltas.len();
    if !deltas.is_empty() {
        stats.payload_wire_bytes += serde_json::to_vec(&deltas).map_or(0, |v| v.len());
    }
    let req = crate::wire::CrdtSyncRequest {
        digest: local_digest,
        hlc: local.hlc_now(),
        deltas,
        reconcile_scopes,
    };
    (req, reconciled)
}

async fn post_crdt_sync(
    client: &reqwest::Client,
    url: &str,
    req: &crate::wire::CrdtSyncRequest,
) -> Result<crate::wire::CrdtSyncResponse, String> {
    let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    let resp_bytes = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())
}

/// Runs a complete two-way compact digest + delta-only CRDT sync in-memory against `remote`,
/// using the exact same round protocol and scope-reconciliation fallback as
/// [`exchange_crdt_over_http`].
pub fn exchange_crdt_in_memory(
    local: &crate::Federation,
    remote: &crate::Federation,
) -> crate::wire::CrdtExchangeStats {
    let probe = crate::wire::CrdtSyncRequest {
        digest: local.crdt_digest(),
        hlc: local.hlc_now(),
        deltas: Vec::new(),
        reconcile_scopes: Vec::new(),
    };
    let mut stats = crate::wire::CrdtExchangeStats {
        digest_wire_bytes: probe.digest.serialized_bytes(),
        ..crate::wire::CrdtExchangeStats::default()
    };
    let resp = handle_crdt_sync(remote, probe);
    apply_sync_response(local, &mut stats, &resp);
    let after_pull = local.crdt_digest();
    if resp.matched || after_pull.matches(&resp.digest) {
        stats.converged = true;
        return stats;
    }
    let (push, reconciled) = build_push_request(local, after_pull, &resp.digest, false, &mut stats);
    let second = handle_crdt_sync(remote, push);
    apply_sync_response(local, &mut stats, &second);
    let after_second = local.crdt_digest();
    if after_second.matches(&second.digest) || reconciled {
        stats.converged = after_second.matches(&second.digest);
        return stats;
    }
    let (reconcile, _) = build_push_request(local, after_second, &second.digest, true, &mut stats);
    let third = handle_crdt_sync(remote, reconcile);
    apply_sync_response(local, &mut stats, &third);
    stats.converged = local.crdt_digest().matches(&third.digest);
    stats
}

/// Runs a complete two-way compact digest + delta-only CRDT sync over HTTP (`base_url`
/// such as `http://127.0.0.1:PORT`), returning exact wire-byte measurements.
pub async fn exchange_crdt_over_http(
    local: &crate::Federation,
    client: &reqwest::Client,
    base_url: &str,
) -> Result<crate::wire::CrdtExchangeStats, String> {
    let url = format!("{}/v1/peers/crdt/sync", base_url.trim_end_matches('/'));
    let probe = crate::wire::CrdtSyncRequest {
        digest: local.crdt_digest(),
        hlc: local.hlc_now(),
        deltas: Vec::new(),
        reconcile_scopes: Vec::new(),
    };
    let mut stats = crate::wire::CrdtExchangeStats {
        digest_wire_bytes: probe.digest.serialized_bytes(),
        ..crate::wire::CrdtExchangeStats::default()
    };
    let resp = post_crdt_sync(client, &url, &probe).await?;
    apply_sync_response(local, &mut stats, &resp);
    let after_pull = local.crdt_digest();
    if resp.matched || after_pull.matches(&resp.digest) {
        stats.converged = true;
        return Ok(stats);
    }
    let (push, reconciled) = build_push_request(local, after_pull, &resp.digest, false, &mut stats);
    let second = post_crdt_sync(client, &url, &push).await?;
    apply_sync_response(local, &mut stats, &second);
    let after_second = local.crdt_digest();
    if after_second.matches(&second.digest) || reconciled {
        stats.converged = after_second.matches(&second.digest);
        return Ok(stats);
    }
    let (reconcile, _) = build_push_request(local, after_second, &second.digest, true, &mut stats);
    let third = post_crdt_sync(client, &url, &reconcile).await?;
    apply_sync_response(local, &mut stats, &third);
    stats.converged = local.crdt_digest().matches(&third.digest);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(scope: &str, id: &str) -> RemoteResourceKey {
        RemoteResourceKey::new(scope, "cloud-a", id)
    }

    fn state(
        status: &str,
        tombstoned: bool,
        generation: u64,
        wall_ms: u64,
        logical: u32,
        daemon: &str,
    ) -> RemoteResourceState {
        RemoteResourceState {
            state: status.into(),
            tombstoned,
            provider_generation: generation,
            hlc: Hlc::new(wall_ms, logical, daemon),
            owner_daemon: Some(daemon.into()),
            lease_until: None,
            reap_action: None,
            metadata: BTreeMap::new(),
        }
    }

    fn delta(k: RemoteResourceKey, s: RemoteResourceState) -> RemoteResourceDelta {
        RemoteResourceDelta { key: k, state: s }
    }

    #[test]
    fn crdt_satisfies_commutativity_associativity_and_idempotence() {
        let k = key("sha256:scope1", "vm-1");
        let samples = [
            delta(k.clone(), state("running", false, 1, 100_000, 0, "dmn_a")),
            delta(k.clone(), state("stopped", false, 1, 100_000, 1, "dmn_a")),
            delta(k.clone(), state("running", false, 1, 145_000, 0, "dmn_b")),
            delta(k.clone(), state("deleted", true, 1, 55_000, 0, "dmn_c")),
            delta(k.clone(), state("running", false, 2, 10_000, 0, "dmn_a")),
            delta(k.clone(), state("deleted", true, 2, 9_000, 0, "dmn_b")),
        ];

        // Idempotence: merge(x, x) == x
        for x in &samples {
            let mut c1 = DeltaCrdt::new();
            assert!(c1.merge(x));
            let snapshot = c1.clone();
            assert!(!c1.merge(x));
            assert_eq!(c1.entries(), snapshot.entries());
        }

        // Commutativity: merge(a, b) == merge(b, a)
        for a in &samples {
            for b in &samples {
                let mut ab = DeltaCrdt::new();
                ab.merge(a);
                ab.merge(b);

                let mut rev = DeltaCrdt::new();
                rev.merge(b);
                rev.merge(a);

                assert_eq!(ab.entries(), rev.entries());
                assert_eq!(ab.digest().root_digest, rev.digest().root_digest);
            }
        }

        // Associativity: merge(merge(a, b), c) == merge(a, merge(b, c))
        for a in &samples {
            for b in &samples {
                for c in &samples {
                    let mut left = DeltaCrdt::new();
                    left.merge(a);
                    left.merge(b);
                    let mut left_c = DeltaCrdt::new();
                    left_c.merge(c);
                    left.merge_crdt(&left_c);

                    let mut bc = DeltaCrdt::new();
                    bc.merge(b);
                    bc.merge(c);
                    let mut right = DeltaCrdt::new();
                    right.merge(a);
                    right.merge_crdt(&bc);

                    assert_eq!(left.entries(), right.entries());
                    assert_eq!(left.digest().root_digest, right.digest().root_digest);
                }
            }
        }
    }

    #[test]
    fn tombstone_dominates_running_within_same_generation_under_45s_clock_skew() {
        let k = key("sha256:scope1", "vm-skew");
        let base_ms = 1_794_000_000_000u64;

        // Node A's clock is +45s ahead and reports Running.
        let stale_running = delta(
            k.clone(),
            state("running", false, 5, base_ms + 45_000, 10, "dmn_workstation"),
        );
        // Node B's clock is -45s behind (90s earlier wall time!) and tombstones Deleted.
        let tombstone_deleted = delta(
            k.clone(),
            state("deleted", true, 5, base_ms - 45_000, 0, "dmn_laptop"),
        );

        let mut node_a = DeltaCrdt::new();
        node_a.merge(&stale_running);
        assert!(node_a.merge(&tombstone_deleted));
        assert!(node_a.get(&k).expect("present").tombstoned);
        assert_eq!(node_a.get(&k).expect("present").state, "deleted");

        let mut node_b = DeltaCrdt::new();
        node_b.merge(&tombstone_deleted);
        assert!(!node_b.merge(&stale_running));
        assert!(node_b.get(&k).expect("present").tombstoned);
        assert_eq!(node_a.entries(), node_b.entries());

        // A strictly higher provider_generation still supersedes an older generation's tombstone.
        let recreated = delta(
            k.clone(),
            state("running", false, 6, base_ms - 45_000, 0, "dmn_laptop"),
        );
        assert!(node_a.merge(&recreated));
        assert!(!node_a.get(&k).expect("present").tombstoned);
        assert_eq!(node_a.get(&k).expect("present").provider_generation, 6);
    }

    #[test]
    fn sync_digest_stays_under_1kb_and_ships_only_missing_deltas() {
        let scope_1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let scope_2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let mut node_a = DeltaCrdt::new();
        let mut node_b = DeltaCrdt::new();

        for i in 0..100u64 {
            let scope = if i % 2 == 0 { scope_1 } else { scope_2 };
            let daemon = match i % 3 {
                0 => "dmn_01M6FYH37WM416B4G08RYAJBBG",
                1 => "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW",
                _ => "dmn_01M6G4SN3EDVQ0Q013B4DMDYMX",
            };
            let d = delta(
                key(scope, &format!("res-{i:03}")),
                state("running", false, 1, 1_794_000_000_000 + i, 0, daemon),
            );
            node_a.merge(&d);
            node_b.merge(&d);
        }

        let digest_a = node_a.digest();
        let digest_b = node_b.digest();
        let bytes = digest_a.serialized_bytes();
        assert!(
            bytes < MAX_TYPICAL_DIGEST_BYTES,
            "SyncDigest wire size {bytes} bytes must be < {MAX_TYPICAL_DIGEST_BYTES} bytes"
        );
        assert!(digest_a.matches(&digest_b));
        assert!(node_a.deltas_since(&digest_b).is_empty());

        // Mutate just 1 resource on node_a out of 100.
        let mutation = delta(
            key(scope_1, "res-042"),
            state(
                "deleted",
                true,
                1,
                1_794_000_000_500,
                1,
                "dmn_01M6FYH37WM416B4G08RYAJBBG",
            ),
        );
        node_a.merge(&mutation);
        let deltas = node_a.deltas_since(&digest_b);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0], mutation);

        // Merging that 1 delta brings node_b into exact digest parity.
        assert_eq!(node_b.merge_all(&deltas), 1);
        assert!(node_a.digest().matches(&node_b.digest()));
        assert!(node_a.deltas_since(&node_b.digest()).is_empty());
    }
}
