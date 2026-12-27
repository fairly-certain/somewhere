//! How Forge daemons know each other over Tailscale (rust-r2.md, "forge-federation";
//! core-and-federation.md, "Knowing the fleet over Tailscale"), from R2 commit 17:
//! enrolment and peer identity through the host's `tailscaled`, and heartbeats.
//!
//! - [`localapi`] reads the host's `tailscaled`: its status, `whois` per connection and the
//!   node's certificate pair. There is no embedded node, so the daemon's tailnet identity is
//!   the host node's and nothing switches between nodes.
//! - [`listener`] serves the peer routes over HTTPS on the host node's tailnet addresses at
//!   `fleet.port`, following `tailscaled` through an explicit lifecycle, and [`server`]
//!   answers them: `GET /v1/peers/hello`, generated from the contract's `peers` tag.
//! - [`peers`] holds the rules of a peer's identity and its explicit standing, and
//!   [`capabilities`] the person's enrolment and revocation and the daemon's quarantine,
//!   which fold into the `peers` View.
//! - [`client`] reads another daemon's hello and asks the host's `tailscaled` who answered,
//!   and [`links`] greets every enrolled peer on the heartbeat schedule, so the `daemon`
//!   View says whether each answers and how old its newest heartbeat is.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod authority;
mod authority_dedupe;
pub mod blobs;
pub mod capabilities;
pub mod carrier;
pub mod catalogue;
pub mod client;
pub mod client_devices;
mod client_intents;
pub mod crdt;
mod hints;
pub mod hlc;
pub mod hrw;
mod link_state;
pub mod links;
mod links_row;
pub mod listener;
pub mod localapi;
pub mod notices;
pub mod peer_claim;
mod peer_context;
pub mod peer_evidence;
pub mod peers;
pub mod presleep;
pub mod proxy;
mod proxy_keyed;
mod proxy_wire;
pub mod reaper;
pub mod rebuild;
pub mod replica;
pub mod seat;
mod server;
pub mod store;
pub mod sync;
mod sync_endpoints;
pub mod tailnet_clients;
mod tls;
pub mod transfer;
pub mod transfer_client;
pub mod transfer_tailscale;
mod transfer_types;
pub mod tunnel;
mod tunnel_client;
mod view_cache;
pub mod wire;

pub use hints::HINTS;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use sw_core::{Composer, Daemon, DaemonSlot};
use sw_kernel::{Code, DaemonId, EffectError};
use tokio::sync::watch;

pub use blobs::{MAX_BLOB_BYTES, PeerBlobRelay, PeerBlobStore};
pub use carrier::{RevokeHook, peer_app};
pub use client::{PeerClient, PeerError};
pub use client_devices::ClientDeviceStore;
pub use crdt::{
    DeltaCrdt, MAX_TYPICAL_DIGEST_BYTES, RemoteResourceDelta, RemoteResourceKey,
    RemoteResourceState, ScopeDigest, SyncDigest,
};
pub use hlc::{DEFAULT_MAX_DRIFT_MS, Hlc, HlcClock, HlcError, timestamp_to_ms};
pub use hrw::{
    DEFAULT_LIVENESS_THRESHOLD, HrwScore, NodeRole, PeerCandidate, WEIGHT_EPHEMERAL_CI,
    WEIGHT_LAPTOP, WEIGHT_SERVER, WEIGHT_WORKSTATION, elect_primary, hrw_hash,
    is_peer_eligible_for_placement, is_peer_live, rank_candidates, score_candidate,
    should_poll_periodically,
};
pub use listener::{Incoming, Listener, ListenerState, Waiting};
pub use localapi::{Endpoint, LocalApi, LocalApiError};
pub use peer_claim::{PeerBundle, PeerClaimV2, PeerProtocols, PeerRelease, PeerUpdateStatus};
pub use peer_evidence::PeerEvidence;
pub(crate) use peer_evidence::hello_failed;
pub use peers::{Peer, PeerIdentity, Role, Standing};
pub use presleep::{
    PEER_LIFECYCLE_SCOPE, PEER_SLEEP_KIND, PeerDrainMark, PresleepReport, WakeReport,
};
pub use proxy_keyed::LivePeerHealth;
pub use reaper::{
    CrossDaemonReaper, FailedReap, LiveResourceObservation, ReapAuditRecord, ReapConfig,
    ReapExecutor, ReapFuture, ReapKind, ReapPlan, ReapSkipReason, ReapSweepReport, ReapTarget,
    ReapedEntry, SkippedResource, is_owner_daemon_live,
};
pub use seat::{
    PeerScreenOfferRequest, PeerScreenStopRequest, PeerSeatAccessRequest, PeerSeatAnswer,
    PeerSeatBackend, PeerSeatCaller, PeerSeatOfferRequest, PeerSeatStopRequest,
};
pub use server::PeerRoutes;
pub use transfer::PeerTransferBackend;
pub use transfer_client::{
    CrossHostCopyReceipt, PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport,
    copy_peer_to_peer, relay_reader_to_peer,
};
pub use tunnel::{PeerPreviewAnswer, PeerPreviewBackend, PeerPreviewRequest, PeerTunnelHub};
pub use tunnel_client::{
    INGRESS_HOP_HEADER, MAX_INGRESS_HOPS, normalize_peer_label, validate_hop_header,
};

/// The adapter the federation's capabilities run on: the key of their bulkhead.
pub const ADAPTER: &str = "federation";

/// The peer protocol's name and dated revision, which a hello names.
pub const PROTOCOL: &str = "peers";
pub const PROTOCOL_REVISION: &str = "2026-11-08.2";

/// Minimum peer protocol revision that supports content-addressed artifact deduplication (F28).
pub const ARTIFACT_DEDUPE_PROTOCOL_REVISION: &str = "2026-11-08.2";

/// The port the listener serves on the host node's addresses unless `fleet.port` says
/// otherwise: the host node's 443 and 80 are `tailscaled`'s and the host's, and an
/// unprivileged daemon cannot bind them.
pub const DEFAULT_PORT: u16 = 7443;

/// Why the federation could not register.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error(transparent)]
    Capability(#[from] sw_kernel::InvalidCapability),
    #[error(transparent)]
    Registry(#[from] sw_kernel::RegistryError),
}

/// The host's node as the federation reaches it: its LocalAPI and the peer client.
#[derive(Debug, Clone)]
pub struct Node {
    pub api: LocalApi,
    pub client: PeerClient,
}

impl Node {
    /// This node's Tailscale identity, refused until it runs.
    pub async fn identity(&self) -> Result<PeerIdentity, EffectError> {
        let status = self.api.status(false).await.map_err(|e| {
            peers::failed(
                Code::Failed,
                peers::reason::SW_TAILNET_HOST_UNAVAILABLE,
                format!("{e}. Start Tailscale and log it in, then enrol again."),
            )
        })?;
        status.identity().ok_or_else(|| {
            peers::not_joined(&format!(
                "the host's tailscaled is {}",
                status.backend_state
            ))
        })
    }
}

/// Lightweight cursor-keyed cache for `peers` View reads and this daemon's own heartbeat
/// timestamp, avoiding repeated kernel driver round-trips while the local log has not moved.
#[derive(Debug, Default)]
struct PeersCache {
    peers: Option<(Option<sw_kernel::Cursor>, u64, Arc<Vec<Peer>>)>,
    peers_gen: u64,
    heartbeat: Option<(Option<sw_kernel::Cursor>, Option<Timestamp>)>,
}

/// Local HRW role/scope advertisement, HLC clock, and Delta-State CRDT held by one daemon.
#[derive(Debug, Default)]
struct LocalSyncState {
    node_role: NodeRole,
    account_scopes: BTreeSet<String>,
    hlc: Option<Hlc>,
    crdt: DeltaCrdt,
    /// Optional explicit identity override for lightweight local transport tests without a
    /// full kernel daemon open.
    override_daemon_id: Option<DaemonId>,
    /// Optional explicit clock override for deterministic multi-node skew tests.
    override_now: Option<Timestamp>,
    /// Additive `PeerClaim` v2 metadata (release, protocols, contexts, bundles, update_status).
    peer_v2: PeerClaimV2,
}

/// One daemon's federation: its handle, the host's node when it runs with `--tailnet`, the
/// listener, every enrolled peer's link, what it serves its catalogues and the authorities
/// it replicates.
#[derive(Debug)]
pub struct Federation {
    daemon: DaemonSlot,
    node: Option<Node>,
    listener: Listener,
    pub links: links::Links,
    pub served: authority::Served,
    pub replicas: sync::Replicas,
    /// Content-addressed blob store for peer blob relay (`GET /v1/peers/blobs/{digest}`).
    pub blobs: PeerBlobStore,
    /// The daemons to tell when the Operations they carried here change.
    pub notices: notices::Notices,
    /// Per-replica and merged catalogue View cache (F36).
    pub(crate) view_cache: view_cache::CatalogueCache,
    /// Active local loopback listeners tunneling to remote peers' VMs over Tailscale.
    pub tunnels: Arc<tunnel::PeerTunnelHub>,
    peers_cache: std::sync::Mutex<PeersCache>,
    sync_state: std::sync::Mutex<LocalSyncState>,
    /// The standalone epoch a pre-sleep goodbye scopes itself to ([`presleep`]).
    lifecycle: presleep::Lifecycle,
    preview_backend: std::sync::OnceLock<Arc<dyn tunnel::PeerPreviewBackend>>,
    seat_backend: std::sync::OnceLock<Arc<dyn seat::PeerSeatBackend>>,
    transfer_backend: std::sync::OnceLock<Arc<dyn transfer::PeerTransferBackend>>,
    pub(crate) transfer_sessions: transfer::PeerTransferSessions,
    revocation_hooks: carrier::RevokeHooks,
    tailnet_clients: std::sync::OnceLock<tailnet_clients::TailnetClientApp>,
}

impl Federation {
    /// The federation of the daemon `daemon` will be, over `node`, none without
    /// `--tailnet`, serving through `listener`, keeping its replicas in `replicas`, none to
    /// keep them in memory only, and folding replicated rows with `views`, the catalogue
    /// Views' declarations, which a daemon that runs no machine of its own folds too.
    pub fn new(
        daemon: DaemonSlot,
        node: Option<Node>,
        listener: Listener,
        replicas: Option<store::Replicas>,
        views: Vec<sw_kernel::ViewDecl>,
    ) -> Self {
        Self {
            daemon,
            node,
            listener,
            links: links::Links::default(),
            served: authority::Served::default(),
            replicas: sync::Replicas::new(replicas, views),
            blobs: PeerBlobStore::memory(),
            notices: notices::Notices::default(),
            view_cache: view_cache::CatalogueCache::default(),
            tunnels: Arc::new(tunnel::PeerTunnelHub::new()),
            peers_cache: std::sync::Mutex::default(),
            sync_state: std::sync::Mutex::default(),
            lifecycle: presleep::Lifecycle::default(),
            preview_backend: std::sync::OnceLock::new(),
            seat_backend: std::sync::OnceLock::new(),
            transfer_backend: std::sync::OnceLock::new(),
            transfer_sessions: transfer::PeerTransferSessions::default(),
            revocation_hooks: carrier::RevokeHooks::default(),
            tailnet_clients: std::sync::OnceLock::new(),
        }
    }

    /// Serves enrolled client devices on the tailnet listener beside the peer routes (G3);
    /// set before [`serve`] starts, once.
    pub fn set_tailnet_client_app(&self, app: tailnet_clients::TailnetClientApp) {
        let _ = self.tailnet_clients.set(app);
    }

    /// The SHA-256 of the tailnet listener's certificate public key, while it holds one.
    pub fn tailnet_tls_spki_sha256(&self) -> Option<String> {
        self.listener.tls_spki_sha256()
    }

    /// Attaches the composition-root preview & TCP tunnel backend served on `/v1/peers/preview`
    /// and `/v1/peers/tunnel`.
    pub fn set_preview_backend(&self, backend: Arc<dyn tunnel::PeerPreviewBackend>) {
        let _ = self.preview_backend.set(backend);
    }

    pub(crate) fn preview_backend(&self) -> Option<&Arc<dyn tunnel::PeerPreviewBackend>> {
        self.preview_backend.get()
    }

    /// Attaches the composition-root Plugged-In device seat backend served on `/v1/peers/seat/*`.
    pub fn set_seat_backend(&self, backend: Arc<dyn seat::PeerSeatBackend>) {
        let _ = self.seat_backend.set(backend);
    }

    pub(crate) fn seat_backend(&self) -> Option<&Arc<dyn seat::PeerSeatBackend>> {
        self.seat_backend.get()
    }

    /// Binds an on-disk [`PeerBlobStore`] under `dir`.
    pub fn with_blobs_dir(mut self, dir: impl AsRef<std::path::Path>) -> Result<Self, EffectError> {
        self.blobs = PeerBlobStore::open(dir)?;
        Ok(self)
    }

    /// Sets this daemon's additive `PeerClaim` v2 metadata.
    pub fn set_peer_claim_v2(&self, meta: PeerClaimV2) {
        if let Ok(mut state) = self.sync_state.lock() {
            state.peer_v2 = meta;
        }
    }

    /// Returns a snapshot of this daemon's additive `PeerClaim` v2 metadata.
    pub fn peer_claim_v2(&self) -> PeerClaimV2 {
        self.sync_state
            .lock()
            .map(|s| s.peer_v2.clone())
            .unwrap_or_default()
    }

    /// Configures this daemon's advertised [`NodeRole`] for weighted HRW election.
    pub fn set_node_role(&self, role: NodeRole) {
        if let Ok(mut state) = self.sync_state.lock() {
            state.node_role = role;
        }
    }

    /// Returns this daemon's configured [`NodeRole`].
    pub fn node_role(&self) -> NodeRole {
        self.sync_state
            .lock()
            .map(|s| s.node_role)
            .unwrap_or_default()
    }

    /// Replaces the non-secret SHA-256 `account_scopes` advertised by this daemon.
    pub fn set_account_scopes(&self, scopes: impl IntoIterator<Item = String>) {
        if let Ok(mut state) = self.sync_state.lock() {
            state.account_scopes = scopes.into_iter().collect();
        }
    }

    /// Returns the sorted list of non-secret `account_scopes` advertised by this daemon.
    pub fn account_scopes(&self) -> Vec<String> {
        self.sync_state
            .lock()
            .map(|s| s.account_scopes.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Configures a lightweight identity and clock for standalone transport integration tests
    /// without a full kernel daemon slot.
    pub fn set_standalone_identity(&self, daemon_id: DaemonId, now: Timestamp) {
        if let Ok(mut state) = self.sync_state.lock() {
            state.override_daemon_id = Some(daemon_id);
            state.override_now = Some(now);
            if state.hlc.is_none() {
                state.hlc = Some(Hlc::from_timestamp(now, daemon_id.to_string()));
            }
        }
    }

    /// Updates the standalone clock override (when set).
    pub fn set_standalone_now(&self, now: Timestamp) {
        if let Ok(mut state) = self.sync_state.lock() {
            state.override_now = Some(now);
        }
    }

    /// This daemon's ID, from its open kernel handle or standalone override.
    pub fn own_daemon_id(&self) -> Option<DaemonId> {
        if let Some(daemon) = self.daemon.get() {
            return Some(daemon.info().id);
        }
        self.sync_state
            .lock()
            .ok()
            .and_then(|s| s.override_daemon_id)
    }

    /// Returns this daemon's current [`Hlc`] if initialized or resolvable.
    pub fn hlc_now(&self) -> Option<Hlc> {
        let own = self.own_daemon_id()?;
        let now = self.now();
        let mut state = self.sync_state.lock().ok()?;
        let hlc = state
            .hlc
            .get_or_insert_with(|| Hlc::from_timestamp(now, own.to_string()));
        Some(hlc.clone())
    }

    /// Advances this daemon's local [`Hlc`] at `self.now()`.
    pub fn tick_hlc(&self) -> Option<Hlc> {
        let own = self.own_daemon_id()?;
        let now_ms = hlc::timestamp_to_ms(self.now());
        let mut state = self.sync_state.lock().ok()?;
        let hlc = state.hlc.get_or_insert_with(|| Hlc::zero(own.to_string()));
        Some(hlc.tick(now_ms))
    }

    /// Advances this daemon's local [`Hlc`] at `at.max(self.now())`, causally after
    /// `causal_dep` whenever `causal_dep` is within [`DEFAULT_MAX_DRIFT_MS`].
    pub fn tick_hlc_after(&self, at: Timestamp, causal_dep: Option<&Hlc>) -> Option<Hlc> {
        let own = self.own_daemon_id()?;
        let now_ms = hlc::timestamp_to_ms(at.max(self.now()));
        let mut state = self.sync_state.lock().ok()?;
        let hlc = state.hlc.get_or_insert_with(|| Hlc::zero(own.to_string()));
        if let Some(dep) = causal_dep
            && let Ok(merged) = hlc.receive(now_ms, dep)
        {
            return Some(merged);
        }
        Some(hlc.tick(now_ms))
    }

    /// Merges a remote peer's [`Hlc`] into this daemon's clock with bounded drift safety.
    pub fn receive_hlc(&self, remote: &Hlc) -> Result<Option<Hlc>, HlcError> {
        let Some(own) = self.own_daemon_id() else {
            return Ok(None);
        };
        let now_ms = hlc::timestamp_to_ms(self.now());
        let Ok(mut state) = self.sync_state.lock() else {
            return Ok(None);
        };
        let hlc = state.hlc.get_or_insert_with(|| Hlc::zero(own.to_string()));
        hlc.receive(now_ms, remote).map(Some)
    }

    /// Merges one [`RemoteResourceDelta`] into this daemon's [`DeltaCrdt`].
    pub fn crdt_merge(&self, delta: &RemoteResourceDelta) -> bool {
        self.crdt_merge_all(std::slice::from_ref(delta)) > 0
    }

    /// Merges a batch of deltas into this daemon's [`DeltaCrdt`], then folds any peer
    /// lifecycle (pre-sleep goodbye or wake) it carried into the links.
    pub fn crdt_merge_all(&self, deltas: &[RemoteResourceDelta]) -> usize {
        let applied = self
            .sync_state
            .lock()
            .map(|mut s| s.crdt.merge_all(deltas))
            .unwrap_or(0);
        self.observe_lifecycle(deltas);
        applied
    }

    /// Computes this daemon's compact `< 1 KB` [`SyncDigest`].
    pub fn crdt_digest(&self) -> SyncDigest {
        self.sync_state
            .lock()
            .map(|s| s.crdt.digest())
            .unwrap_or_default()
    }

    /// Computes ONLY the deltas missing or newer than `peer_digest`.
    pub fn crdt_deltas_since(&self, peer_digest: &SyncDigest) -> Vec<RemoteResourceDelta> {
        self.sync_state
            .lock()
            .map(|s| s.crdt.deltas_since(peer_digest))
            .unwrap_or_default()
    }

    /// Computes missing/newer deltas relative to `peer_digest` plus any `reconcile_scopes`.
    pub fn crdt_deltas_for(
        &self,
        peer_digest: &SyncDigest,
        reconcile_scopes: &[String],
    ) -> Vec<RemoteResourceDelta> {
        self.sync_state
            .lock()
            .map(|s| s.crdt.deltas_for(peer_digest, reconcile_scopes))
            .unwrap_or_default()
    }

    /// Reads one resource's converged CRDT state.
    pub fn crdt_state(&self, key: &RemoteResourceKey) -> Option<RemoteResourceState> {
        self.sync_state
            .lock()
            .ok()
            .and_then(|s| s.crdt.get(key).cloned())
    }

    /// Returns a cloned snapshot of all tracked CRDT resource states.
    pub fn crdt_snapshot(&self) -> BTreeMap<RemoteResourceKey, RemoteResourceState> {
        self.sync_state
            .lock()
            .map(|s| s.crdt.entries().clone())
            .unwrap_or_default()
    }

    /// Builds the full HRW candidate set (self + all enrolled non-revoked peers) at `now`.
    pub fn live_candidates(&self, now: Timestamp, threshold: SignedDuration) -> Vec<PeerCandidate> {
        let mut candidates = hrw::candidates_from_links(&self.links, now, threshold);
        if let Some(self_id) = self.own_daemon_id() {
            candidates.push(
                PeerCandidate::new(self_id, self.node_role(), self.account_scopes())
                    .with_draining(self.is_draining()),
            );
        }
        candidates
    }

    /// Elects the single deterministic primary poller for `scope` at `now`.
    pub fn elect_scope_primary(&self, scope: &str, now: Timestamp) -> Option<DaemonId> {
        let candidates = self.live_candidates(now, DEFAULT_LIVENESS_THRESHOLD);
        hrw::elect_primary(scope, &candidates)
    }

    /// Returns whether this daemon should periodically poll `scope` at `now`.
    pub fn should_poll_scope(&self, scope: &str, now: Timestamp, explicit_fresh: bool) -> bool {
        if explicit_fresh {
            return true;
        }
        let Some(self_id) = self.own_daemon_id() else {
            return true;
        };
        let candidates = self.live_candidates(now, DEFAULT_LIVENESS_THRESHOLD);
        hrw::should_poll_periodically(&self_id, scope, &candidates, explicit_fresh)
    }

    /// Cached heartbeat timestamp of this daemon, refreshed only when `daemon.feed().newest()`
    /// advances.
    pub(crate) async fn own_heartbeat_at(&self, daemon: &Daemon) -> Option<Timestamp> {
        let newest = daemon.feed().newest();
        if let Ok(cache) = self.peers_cache.lock()
            && let Some((at, hb)) = cache.heartbeat
            && at == newest
        {
            return hb;
        }
        let hb = sw_transport::heartbeat_at(daemon).await;
        if let Ok(mut cache) = self.peers_cache.lock() {
            cache.heartbeat = Some((newest, hb));
        }
        hb
    }

    pub(crate) fn cached_peers(
        &self,
        newest: Option<sw_kernel::Cursor>,
    ) -> Option<(u64, Arc<Vec<Peer>>)> {
        let cache = self.peers_cache.lock().ok()?;
        let (at, generation, peers) = cache.peers.as_ref()?;
        (*at == newest).then(|| (*generation, Arc::clone(peers)))
    }

    pub(crate) fn store_peers(
        &self,
        newest: Option<sw_kernel::Cursor>,
        peers: Vec<Peer>,
    ) -> (u64, Arc<Vec<Peer>>) {
        let Ok(mut cache) = self.peers_cache.lock() else {
            return (0, Arc::new(peers));
        };
        let unchanged = cache
            .peers
            .as_ref()
            .is_some_and(|(_, _, prev)| prev.as_ref() == &peers);
        if !unchanged || cache.peers_gen == 0 {
            cache.peers_gen = cache.peers_gen.wrapping_add(1);
        }
        let generation = cache.peers_gen;
        let arc = if unchanged && let Some((_, _, prev)) = &cache.peers {
            Arc::clone(prev)
        } else {
            Arc::new(peers)
        };
        cache.peers = Some((newest, generation, Arc::clone(&arc)));
        (generation, arc)
    }

    pub(crate) fn invalidate_peers_cache(&self) {
        if let Ok(mut cache) = self.peers_cache.lock() {
            cache.peers = None;
        }
    }

    pub fn listener(&self) -> &Listener {
        &self.listener
    }

    pub(crate) fn daemon(&self) -> Result<&Daemon, EffectError> {
        self.daemon.get().ok_or_else(|| {
            peers::failed(
                Code::Failed,
                peers::reason::SW_TAILNET_NOT_JOINED,
                "the daemon is not open yet",
            )
        })
    }

    pub(crate) fn node(&self) -> Result<&Node, EffectError> {
        self.node
            .as_ref()
            .ok_or_else(|| peers::not_joined("swd runs without --tailnet"))
    }

    /// The daemon's time now.
    pub(crate) fn now(&self) -> Timestamp {
        if let Some(daemon) = self.daemon.get() {
            return daemon.now();
        }
        self.sync_state
            .lock()
            .ok()
            .and_then(|s| s.override_now)
            .unwrap_or(Timestamp::UNIX_EPOCH)
    }

    /// This daemon's claim: its ID, epoch and build, the URL its listener serves, when
    /// its heartbeat last ran, plus additive HRW/HLC metadata (`node_role`,
    /// `account_scopes`, `hlc`).
    pub async fn claim(&self) -> Result<peers::Claim, EffectError> {
        let (daemon_id, epoch, build, heartbeat_at) = if let Ok(daemon) = self.daemon() {
            let info = daemon.info();
            (
                info.id.to_string(),
                info.epoch.get(),
                info.build.clone(),
                self.own_heartbeat_at(daemon).await,
            )
        } else if let Some(id) = self.own_daemon_id() {
            let epoch = self.lifecycle.epoch();
            (id.to_string(), epoch, "standalone".into(), Some(self.now()))
        } else {
            return Err(peers::failed(
                Code::Failed,
                peers::reason::SW_TAILNET_NOT_JOINED,
                "the daemon is not open yet",
            ));
        };
        let v2 = self.peer_claim_v2();
        let url = self.listener.state().url().map(str::to_owned);
        Ok(peers::Claim {
            daemon: daemon_id,
            epoch,
            build,
            display_name: None,
            endpoints: url.into_iter().collect(),
            heartbeat_at,
            node_role: self.node_role(),
            account_scopes: self.account_scopes(),
            hlc: self.hlc_now(),
            release: v2.release,
            protocols: v2.protocols,
            contexts: v2.contexts,
            bundles: v2.bundles,
            update_status: v2.update_status,
            draining: self.is_draining(),
        })
    }
}

impl sw_transport::Fleet for Federation {
    fn rows(&self, now: Timestamp) -> Vec<serde_json::Value> {
        // The replicas are read before the links, and never under their lock.
        let heartbeats: std::collections::BTreeMap<String, Timestamp> = self
            .replicas
            .each(|r| (r.origin.clone(), r.heartbeat_at()))
            .into_iter()
            .filter_map(|(origin, at)| Some((origin, at?)))
            .collect();
        self.links
            .rows(now, |daemon| heartbeats.get(daemon).copied())
    }

    fn active_exchanges(&self) -> usize {
        self.links.active_exchanges()
    }
}

/// Registers the federation's capabilities and the `peers` View.
pub fn register(
    composer: &mut Composer,
    federation: &Arc<Federation>,
) -> Result<(), RegisterError> {
    composer.adapter(ADAPTER);
    composer.catalogue(federation.clone());
    capabilities::register(composer, federation)?;
    proxy::register(composer, federation)
}

/// A gate every peer request passes before its route runs: the harness holds the peer
/// routes through it, as a peer that accepts a connection and never answers. The shipped
/// daemon passes none.
pub type PeerGate =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Serves the peer routes on `incoming` and greets every enrolled peer, until `stop` turns
/// true.
pub async fn serve(
    federation: Arc<Federation>,
    incoming: Incoming,
    stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    serve_gated(federation, incoming, stop, None).await
}

/// [`serve`] with every peer request passing `gate` first.
pub async fn serve_gated(
    federation: Arc<Federation>,
    incoming: Incoming,
    stop: watch::Receiver<bool>,
    gate: Option<PeerGate>,
) -> std::io::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let tunnels_for_shutdown = federation.tunnels.clone();
    tunnels_for_shutdown.attach_stop(stop.clone());
    tasks.spawn(links::greet(federation.clone(), stop.clone()));
    if let Ok(daemon) = federation.daemon() {
        tasks.spawn(notices::follow(
            federation.clone(),
            daemon.clone(),
            stop.clone(),
        ));
    }
    let clients = federation.tailnet_clients.get().cloned();
    let mut app = carrier::peer_app_with_clients(federation, clients);
    if let Some(gate) = gate {
        app = app.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let gate = gate.clone();
                async move {
                    gate().await;
                    next.run(request).await
                }
            },
        ));
    }
    let app = app.layer(axum::middleware::from_fn(tailnet_clients::bind_connection));
    let mut stopped = stop;
    let served = axum::serve(
        incoming,
        app.into_make_service_with_connect_info::<tailnet_clients::TailnetConnection>(),
    )
    .with_graceful_shutdown(async move {
        let _ = stopped.wait_for(|s| *s).await;
    })
    .await;
    tasks.abort_all();
    tunnels_for_shutdown.abort_all();
    served
}

async fn unknown_route() -> axum::response::Response {
    sw_transport::errors::raw(
        axum::http::StatusCode::NOT_FOUND,
        &sw_kernel::Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_REQUEST_ROUTE_UNKNOWN"),
            "the tailnet listener serves only the contract's peer routes",
        ),
    )
}

#[cfg(test)]
mod test_support {
    use std::time::Duration;

    /// Bound a real socket exchange if a peer never arrives. Passing tests never wait out the limit.
    pub(crate) async fn loopback<F: Future>(limit: Duration, exchange: F) -> F::Output {
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): real loopback socket transitions
        tokio::time::timeout(limit, exchange)
            .await
            .unwrap_or_else(|_| panic!("loopback exchange exceeded {limit:?}"))
    }
}
