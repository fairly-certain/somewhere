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
mod hints;
pub mod lifecycle;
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
pub mod transport_client;
mod transport_registry;
mod transport_tailscale;
pub mod tunnel;
mod tunnel_client;
mod view_cache;
pub mod wire;

pub use hints::HINTS;

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::Timestamp;
use sw_core::{Composer, Daemon, DaemonSlot};
use sw_kernel::{Code, DaemonId, EffectError};
use tokio::sync::watch;

pub use blobs::{MAX_BLOB_BYTES, PeerBlobRelay, PeerBlobStore};
pub use carrier::{CarrierRoutes, RevokeHook, carrier_routes, peer_app};
pub use client::{PeerClient, PeerError};
pub use client_devices::ClientDeviceStore;
pub use lifecycle::{PeerLifecycleAnnouncement, PeerLifecycleStatus, handle_heartbeat};
pub use links::{DEFAULT_LIVENESS_THRESHOLD, is_peer_live};
pub use listener::{Incoming, Listener, ListenerState, Waiting};
pub use localapi::{Endpoint, LocalApi, LocalApiError};
pub use peer_claim::{
    NodeRole, PeerBundle, PeerClaimV2, PeerProtocols, PeerRelease, PeerUpdateStatus,
};
pub(crate) use peer_evidence::hello_failed;
pub use peer_evidence::{
    EvidenceResolver, PeerEvidence, TailscaleEvidenceResolver, with_carrier_evidence,
};
pub use peers::{Peer, PeerIdentity, Role, Standing};
pub use presleep::{PeerDrainMark, PresleepReport, WakeReport};
pub use proxy_keyed::LivePeerHealth;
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
pub use transport_client::{
    DynamicPeerClient, HelloAnswer, TailscaleTransport, TransportPeerClient, TransportTransfer,
};
pub use transport_registry::PeerTransportResolver;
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

/// Local role/scope advertisement and additive `PeerClaim` v2 metadata held by one daemon.
#[derive(Debug, Default)]
struct LocalSyncState {
    node_role: NodeRole,
    account_scopes: BTreeSet<String>,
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
    sync_state: std::sync::Mutex<LocalSyncState>,
    /// The standalone epoch a pre-sleep goodbye scopes itself to ([`presleep`]).
    lifecycle: presleep::Lifecycle,
    preview_backend: std::sync::OnceLock<Arc<dyn tunnel::PeerPreviewBackend>>,
    seat_backend: std::sync::OnceLock<Arc<dyn seat::PeerSeatBackend>>,
    transfer_backend: std::sync::OnceLock<Arc<dyn transfer::PeerTransferBackend>>,
    pub(crate) transfer_sessions: transfer::PeerTransferSessions,
    transports: transport_registry::TransportRegistry,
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
            sync_state: std::sync::Mutex::default(),
            lifecycle: presleep::Lifecycle::default(),
            preview_backend: std::sync::OnceLock::new(),
            seat_backend: std::sync::OnceLock::new(),
            transfer_backend: std::sync::OnceLock::new(),
            transfer_sessions: transfer::PeerTransferSessions::default(),
            transports: transport_registry::TransportRegistry::default(),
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

    /// Configures this daemon's advertised [`NodeRole`].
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

    /// Cached heartbeat timestamp of this daemon, refreshed only when `daemon.feed().newest()`
    /// advances (stored in the unified [`view_cache::CatalogueCache`]).
    pub(crate) async fn own_heartbeat_at(&self, daemon: &Daemon) -> Option<Timestamp> {
        let newest = daemon.feed().newest();
        if let Some(hb) = self.view_cache.cached_heartbeat(newest) {
            return hb;
        }
        let hb = sw_transport::heartbeat_at(daemon).await;
        self.view_cache.store_heartbeat(newest, hb);
        hb
    }

    pub(crate) fn cached_peers(
        &self,
        newest: Option<sw_kernel::Cursor>,
    ) -> Option<(u64, Arc<Vec<Peer>>)> {
        self.view_cache.cached_peers(newest)
    }

    pub(crate) fn store_peers(
        &self,
        newest: Option<sw_kernel::Cursor>,
        peers: Vec<Peer>,
    ) -> (u64, Arc<Vec<Peer>>) {
        self.view_cache.store_peers(newest, peers)
    }

    pub(crate) fn invalidate_peers_cache(&self) {
        self.view_cache.invalidate_peers();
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
    /// its heartbeat last ran, plus additive metadata (`node_role`, `account_scopes`).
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
            release: v2.release,
            protocols: v2.protocols,
            contexts: v2.contexts,
            bundles: v2.bundles,
            update_status: v2.update_status,
            draining: self.is_draining(),
            lifecycle_seq: self.lifecycle_seq(),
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
