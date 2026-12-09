//! Opt-in sovereign `iroh 1.6.0` carrier composition hook for `swd` (`--features iroh`).
//!
//! Even when `swd` is built with `--features iroh`, the carrier stays completely inactive
//! unless explicitly enabled by operator configuration (`SW_IROH_ENABLE=1`), starts strictly
//! from `Builder::empty()`, refuses public n0 relay domains by default, and wires live
//! revocation callbacks onto both `Federation` and `ClientDeviceStore`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_federation::{ClientDeviceStore, Federation};
use sw_federation_iroh::{
    CarrierOptions, DEFAULT_MAX_STREAMS_PER_PEER, EndpointConfigError, IrohCarrier,
    IrohRelayPolicy, PeerOwnerGrants, SovereignEndpointConfig, load_or_create_secret_key,
};
use sw_transport::{ClientDevices, Transport};
use tokio::sync::watch;
use tokio::task::JoinSet;

const ENV_IROH_ENABLE: &str = "SW_IROH_ENABLE";
const ENV_IROH_RELAYS: &str = "SW_IROH_RELAYS";
const ENV_IROH_RELAY_TOKEN: &str = "SW_IROH_RELAY_TOKEN";
const ENV_IROH_BIND_ADDR: &str = "SW_IROH_BIND_ADDR";

/// Operator-supplied runtime settings for the opt-in sovereign `iroh` carrier.
#[derive(Clone, PartialEq, Eq)]
pub struct IrohCarrierConfig {
    /// Whether the operator explicitly enabled the `iroh` carrier (default `false`).
    pub enabled: bool,
    /// Relay policy (`Disabled` by default; public n0 relay domains refused).
    pub relay_policy: IrohRelayPolicy,
    /// Optional Bearer admission token sent to custom relays (`SW_IROH_RELAY_TOKEN`).
    pub relay_admission_token: Option<String>,
    /// Optional explicit UDP bind addresses.
    pub bind_addrs: Vec<SocketAddr>,
    /// Persistent `0600` Ed25519 node secret key file beside `swd.db`.
    pub key_path: PathBuf,
    /// Maximum concurrent QUIC tunnel streams per enrolled peer.
    pub max_streams_per_peer: usize,
}

impl std::fmt::Debug for IrohCarrierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohCarrierConfig")
            .field("enabled", &self.enabled)
            .field("relay_policy", &self.relay_policy)
            .field(
                "relay_admission_token",
                &self.relay_admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("bind_addrs", &self.bind_addrs)
            .field("key_path", &self.key_path)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .finish()
    }
}

impl IrohCarrierConfig {
    /// Reads operator configuration from environment variables with safe sovereign defaults
    /// (`enabled = false`, `IrohRelayPolicy::Disabled`).
    pub fn from_env(state_dir: &Path) -> Result<Self, EndpointConfigError> {
        let enabled = std::env::var(ENV_IROH_ENABLE).ok().is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        let relay_policy = match std::env::var(ENV_IROH_RELAYS) {
            Ok(raw) if !raw.trim().is_empty() => IrohRelayPolicy::parse_custom_list(&raw)?,
            _ => IrohRelayPolicy::Disabled,
        };
        let mut bind_addrs = Vec::new();
        if let Ok(raw) = std::env::var(ENV_IROH_BIND_ADDR) {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let addr: SocketAddr =
                    part.parse()
                        .map_err(|e| EndpointConfigError::InvalidRelayUrl {
                            url: part.to_owned(),
                            message: format!("invalid {ENV_IROH_BIND_ADDR} socket addr: {e}"),
                        })?;
                bind_addrs.push(addr);
            }
        }
        let relay_admission_token = std::env::var(ENV_IROH_RELAY_TOKEN)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        Ok(Self {
            enabled,
            relay_policy,
            relay_admission_token,
            bind_addrs,
            key_path: state_dir.join("swd.iroh.key"),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
        })
    }
}

/// Spawns the opt-in sovereign `iroh` carrier task into `background` ONLY when explicitly
/// configured by the operator.
pub(crate) fn spawn_if_configured(
    background: &mut JoinSet<()>,
    state_dir: &Path,
    federation: Arc<Federation>,
    client_devices: Arc<ClientDeviceStore>,
    transport: Transport,
    clock: Arc<dyn sw_compute::Clock>,
    mut stopped: watch::Receiver<bool>,
) {
    let config = match IrohCarrierConfig::from_env(state_dir) {
        Ok(cfg) => cfg,
        Err(error) => {
            tracing::error!(%error, "iroh.config_invalid: refusing to start iroh carrier");
            return;
        }
    };
    if !config.enabled {
        return;
    }

    background.spawn(async move {
        let secret_key = match load_or_create_secret_key(&config.key_path) {
            Ok(key) => key,
            Err(error) => {
                tracing::error!(%error, path = %config.key_path.display(), "iroh.key_load_failed");
                return;
            }
        };
        let client_devices_dyn: Arc<dyn ClientDevices> =
            Arc::clone(&client_devices) as Arc<dyn ClientDevices>;
        let device_seats = transport.device_seats();
        // Hardware-anchored P-256 controllers redeem a pairing and prove their key per request.
        let p256_clients = device_seats
            .clone()
            .map(|seats| sw_federation_iroh::P256ClientMode {
                redeem: sw_transport::seat_redeem_app(&transport),
                spki: Arc::new(move |key_id: &str| seats.controller_spki(key_id)),
                now: Arc::new(move || clock.now().as_second()),
            });
        let remote_client_router = sw_transport::remote_client_app(transport, client_devices_dyn);
        let owner_grants = Arc::new(PeerOwnerGrants::new());
        let options = CarrierOptions {
            endpoint: SovereignEndpointConfig {
                secret_key: Some(secret_key),
                relay_policy: config.relay_policy,
                relay_admission_token: config.relay_admission_token,
                bind_addrs: config.bind_addrs,
                ..SovereignEndpointConfig::default()
            },
            max_streams_per_peer: config.max_streams_per_peer,
            p256_clients,
        };
        let carrier = match IrohCarrier::start(
            options,
            federation,
            Some(client_devices),
            Some(remote_client_router),
            owner_grants,
        )
        .await
        {
            Ok(carrier) => carrier,
            Err(error) => {
                tracing::error!(%error, "iroh.start_failed");
                return;
            }
        };
        tracing::info!(
            endpoint_id = %carrier.endpoint_id(),
            "iroh.carrier_started"
        );
        if let Some(seats) = device_seats {
            seats.attach(sw_transport::SeatAttachment::IrohEndpoint(
                carrier.endpoint_id().to_string(),
            ));
        }
        let _ = stopped.wait_for(|s| *s).await;
        carrier.shutdown().await;
    });
}
