//! Carrier-facing composition hooks over [`Federation`].
//!
//! Keeps alternative carriers (such as `sw-federation-iroh`, linked only by `swd`) strictly
//! decoupled from `sw-federation`'s internals while reusing the exact same contract `axum`
//! peer routes, live `peers` View standing, duplicate-claim quarantine, generation pinning,
//! and preview/tunnel backends.

use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use jiff::Timestamp;
use sw_kernel::{DaemonIdentity, EffectError};

use crate::peers::{Peer, PeerIdentity, Quarantine};
use crate::tunnel::PeerPreviewBackend;
use crate::{
    Federation, PeerRoutes, crdt, lifecycle, peer_context, peer_evidence, seat, transfer, tunnel,
};

/// Structurally separated route trees served by a carrier listener.
///
/// `peers` and `clients` are intentionally distinct fields so peer-only routes
/// (replication, CRDT sync, lifecycle announcements, tunnels, transfers) can never
/// be merged accidentally onto a client-facing router.
#[derive(Debug)]
pub struct CarrierRoutes {
    pub peers: Router,
    pub clients: Option<Router>,
    pub hello: Option<Router>,
}

/// Callback invoked synchronously as soon as a peer daemon is revoked (`sw daemon revoke`).
pub type RevokeHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Registry of carrier hooks notified immediately when a peer daemon is revoked.
#[derive(Default)]
pub(crate) struct RevokeHooks {
    hooks: Mutex<Vec<RevokeHook>>,
}

impl std::fmt::Debug for RevokeHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("RevokeHooks")
            .field("count", &count)
            .finish()
    }
}

impl RevokeHooks {
    pub(crate) fn register(&self, hook: RevokeHook) {
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    pub(crate) fn notify(&self, daemon_id: &str) {
        let hooks = self
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hook in hooks {
            hook(daemon_id);
        }
    }
}

/// Builds the structurally separated [`CarrierRoutes`] for any authenticated carrier.
pub fn carrier_routes(
    federation: Arc<Federation>,
    clients: Option<crate::tailnet_clients::TailnetClientApp>,
) -> CarrierRoutes {
    let resolver: Arc<dyn peer_evidence::EvidenceResolver> =
        Arc::new(peer_evidence::TailscaleEvidenceResolver(federation.clone()));
    let peers = sw_transport::peer_routes::peer_router(PeerRoutes::new(federation.clone()))
        .merge(crdt::peer_sync_router(federation.clone()))
        .merge(lifecycle::peer_lifecycle_router(federation.clone()))
        .merge(tunnel::peer_tunnel_router(federation.clone()))
        .merge(seat::peer_seat_router(federation.clone()))
        .merge(transfer::peer_transfer_router(federation))
        .layer(axum::middleware::from_fn(peer_context::with_peer_context))
        .layer(axum::middleware::from_fn_with_state(
            resolver.clone(),
            peer_evidence::with_carrier_evidence,
        ));
    let clients = clients.map(|c| {
        crate::tailnet_clients::client_router(c).layer(axum::middleware::from_fn_with_state(
            resolver,
            peer_evidence::with_carrier_evidence,
        ))
    });
    CarrierRoutes {
        peers,
        clients,
        hello: None,
    }
}

/// Builds the full contract peer HTTP [`Router`] for any authenticated carrier.
///
/// Requests carrying a pre-injected [`crate::PeerEvidence`] extension keep that carrier's
/// verified identity; requests without one fall back to Tailscale `LocalApi::whois` via
/// `ConnectInfo<SocketAddr>`.
pub fn peer_app(federation: Arc<Federation>) -> Router {
    peer_app_with_clients(federation, None)
}

/// [`peer_app`], with the tailnet listener's client devices served as its fallback (G3) under
/// the same `whois` evidence layer without merging `PeerRoutes` and `ClientRoutes`.
pub(crate) fn peer_app_with_clients(
    federation: Arc<Federation>,
    clients: Option<crate::tailnet_clients::TailnetClientApp>,
) -> Router {
    let split = carrier_routes(federation, clients);
    match split.clients {
        Some(client_router) => split.peers.fallback_service(client_router),
        None => split.peers.fallback(crate::unknown_route),
    }
}

impl Federation {
    /// Registers a hook called immediately whenever a peer daemon is revoked.
    pub fn on_peer_revoked(&self, hook: RevokeHook) {
        self.revocation_hooks.register(hook);
    }

    /// Fires all registered peer-revocation hooks for `daemon_id` and immediately cancels every
    /// active federated peer transfer session owned by `daemon_id`.
    pub fn notify_peer_revoked(&self, daemon_id: &str) {
        let aborted = self.transfer_sessions.revoke_peer(daemon_id);
        if !aborted.is_empty()
            && let Some(backend) = self.transfer_backend().cloned()
        {
            self.transfer_sessions.schedule_abort(backend, aborted);
        }
        self.revocation_hooks.notify(daemon_id);
    }

    /// Waits for all scheduled revoked-transfer staging aborts to complete cleanly.
    pub async fn drain_revoked_transfer_aborts(&self) {
        self.transfer_sessions
            .drain_aborts(self.transfer_backend().cloned())
            .await;
    }

    /// Reads the live `peers` View rows, cursor-cached against the local log head.
    pub async fn peers_now_cached(&self) -> Result<(u64, Arc<Vec<Peer>>), EffectError> {
        crate::capabilities::peers_now_cached(self).await
    }

    /// Reads the live `peers` View rows.
    pub async fn peers_now(&self) -> Result<Vec<Peer>, EffectError> {
        crate::capabilities::peers_now(self).await
    }

    /// Submits a duplicate-claim [`Quarantine`] row as this daemon.
    pub async fn submit_quarantine(&self, quarantine: &Quarantine, presented: &PeerIdentity) {
        crate::capabilities::submit_quarantine(self, quarantine, presented).await;
    }

    /// Verifies that a locally owned machine matches `expected` (`<resource_id>:<generation>`).
    pub async fn verify_machine_generation_for_carrier(
        &self,
        machine: &str,
        expected: &str,
    ) -> Result<(), EffectError> {
        self.verify_machine_generation(machine, expected).await
    }

    /// Returns the attached machine preview & TCP tunnel backend, if configured.
    pub fn preview_backend_for_carrier(&self) -> Option<Arc<dyn PeerPreviewBackend>> {
        self.preview_backend().cloned()
    }

    /// Returns this daemon's [`DaemonIdentity`], if open (or standalone test override).
    pub fn daemon_identity(&self) -> Result<DaemonIdentity, EffectError> {
        if let Ok(daemon) = self.daemon() {
            return Ok(DaemonIdentity::alone(daemon.info().id));
        }
        if let Some(id) = self.own_daemon_id() {
            return Ok(DaemonIdentity::alone(id));
        }
        Err(crate::peers::failed(
            sw_kernel::Code::Failed,
            crate::peers::reason::SW_TAILNET_NOT_JOINED,
            "the daemon is not open yet",
        ))
    }

    /// Returns the daemon's current timestamp.
    pub fn clock_now(&self) -> Timestamp {
        self.now()
    }
}
