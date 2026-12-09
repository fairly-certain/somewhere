//! Top-level sovereign `iroh 1.6.0` carrier composition handle owned by `swd`.

use std::sync::Arc;

use axum::Router;
use iroh::endpoint::Endpoint;
use iroh::{EndpointAddr, EndpointId};
use sw_federation::{ClientDeviceStore, Federation};
use sw_transport::ClientDevices;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::auth::{CarrierAuthorizer, PeerOwnerGrants};
use crate::endpoint::{EndpointConfigError, SovereignEndpointConfig, build_sovereign_endpoint};
use crate::p256_client::P256ClientMode;
use crate::registry::ConnectionRegistry;
use crate::router::IrohCarrierRouter;
use crate::tunnel::{DEFAULT_MAX_STREAMS_PER_PEER, PeerStreamQuotas};

/// Running sovereign `iroh` carrier instance serving `sw-hello/1`, `sw-peers/1`, and
/// `sw-client/1`.
pub struct IrohCarrier {
    endpoint: Endpoint,
    registry: Arc<ConnectionRegistry>,
    owner_grants: Arc<PeerOwnerGrants>,
    quotas: Arc<PeerStreamQuotas>,
    stop_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl std::fmt::Debug for IrohCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohCarrier")
            .field("endpoint_id", &self.endpoint.id().to_string())
            .field("active_connections", &self.registry.active_count())
            .finish_non_exhaustive()
    }
}

/// Optional settings for [`IrohCarrier::start`].
#[derive(Debug, Clone)]
pub struct CarrierOptions {
    /// Sovereign `iroh` endpoint configuration.
    pub endpoint: SovereignEndpointConfig,
    /// Per-peer concurrent QUIC tunnel stream quota (defaults to `128`).
    pub max_streams_per_peer: usize,
    /// Serve hardware-anchored P-256 controllers on `sw-client/1` (off by default).
    pub p256_clients: Option<P256ClientMode>,
}

impl Default for CarrierOptions {
    fn default() -> Self {
        Self {
            endpoint: SovereignEndpointConfig::default(),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            p256_clients: None,
        }
    }
}

impl IrohCarrier {
    /// Starts the sovereign `iroh` carrier and wires instant live revocation callbacks onto
    /// `federation` and (when provided) `client_device_store`.
    pub async fn start(
        options: CarrierOptions,
        federation: Arc<Federation>,
        client_device_store: Option<Arc<ClientDeviceStore>>,
        remote_client_router: Option<Router>,
        owner_grants: Arc<PeerOwnerGrants>,
    ) -> Result<Self, EndpointConfigError> {
        let client_devices: Option<Arc<dyn ClientDevices>> = client_device_store
            .as_ref()
            .map(|store| Arc::clone(store) as Arc<dyn ClientDevices>);
        let registry = Arc::new(ConnectionRegistry::new());
        let quotas = Arc::new(PeerStreamQuotas::new(options.max_streams_per_peer));
        let authorizer = Arc::new(
            CarrierAuthorizer::new(
                Arc::clone(&federation),
                client_devices,
                Arc::clone(&owner_grants),
            )
            .with_p256_clients(options.p256_clients.is_some()),
        );

        // Wire synchronous instant revocation callbacks before accepting any connection.
        {
            let reg = Arc::clone(&registry);
            federation.on_peer_revoked(Arc::new(move |daemon_id| {
                let closed = reg.revoke_daemon(daemon_id);
                if closed > 0 {
                    tracing::info!(daemon = %daemon_id, closed, "iroh.peer_revoked");
                }
            }));
        }
        if let Some(store) = &client_device_store {
            let reg = Arc::clone(&registry);
            store.on_device_revoked(Arc::new(move |device| {
                let closed = reg.revoke_client_device_record(&device.device_id, &device.device_key);
                if closed > 0 {
                    tracing::info!(
                        device_id = %device.device_id,
                        closed,
                        "iroh.client_device_revoked"
                    );
                }
            }));
        }

        let endpoint =
            build_sovereign_endpoint(options.endpoint, Some((*authorizer).clone())).await?;
        let peer_router = sw_federation::peer_app(federation);
        let router = IrohCarrierRouter::new(
            authorizer,
            Arc::clone(&registry),
            Arc::clone(&quotas),
            peer_router,
            remote_client_router,
        )
        .with_p256_clients(options.p256_clients);

        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(router.serve(endpoint.clone(), stop_rx));

        Ok(Self {
            endpoint,
            registry,
            owner_grants,
            quotas,
            stop_tx,
            tasks,
        })
    }

    /// The bound `iroh` endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// This endpoint's Ed25519 [`EndpointId`].
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// This endpoint's current [`EndpointAddr`] (direct UDP addresses + custom relays, if any).
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Live connection registry for revocation and active connection inspection.
    #[must_use]
    pub fn registry(&self) -> &Arc<ConnectionRegistry> {
        &self.registry
    }

    /// Explicit owner-grant bindings for `iroh` peers without an IdP login.
    #[must_use]
    pub fn owner_grants(&self) -> &Arc<PeerOwnerGrants> {
        &self.owner_grants
    }

    /// Per-peer QUIC tunnel stream quotas.
    #[must_use]
    pub fn quotas(&self) -> &Arc<PeerStreamQuotas> {
        &self.quotas
    }

    /// Gracefully stops the accept loop, closes all active connections, and shuts down the
    /// `iroh` endpoint.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        self.registry.close_all(b"carrier shutdown");
        self.endpoint.close().await;
        while self.tasks.join_next().await.is_some() {}
    }
}
