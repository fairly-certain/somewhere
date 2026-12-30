//! Sovereign `iroh 1.6.0` endpoint configuration delegated to [`sw_sovereign`].
//!
//! Keeps the carrier-facing types ([`IrohRelayPolicy`], [`SovereignEndpointConfig`],
//! [`EndpointConfigError`], [`build_sovereign_endpoint`]) backwards-compatible while all
//! sovereignty checks, relay validation, hybrid PQ `X25519MLKEM768` provider setup,
//! `Builder::empty()` endpoint construction, and `0600` key persistence live in `sw-sovereign`.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use iroh::endpoint::{Endpoint, EndpointHooks};
use iroh::{RelayMode, RelayUrl, SecretKey};
use sw_sovereign::{EndpointSpec, RelayPolicy, SovereignError, build_endpoint};

pub use sw_sovereign::{FORBIDDEN_PUBLIC_N0_SUFFIXES, is_public_n0_domain, pq_crypto_provider};

use crate::{ALL_ALPNS, ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1};

/// Default per-connection QUIC bidirectional stream ceiling.
pub const DEFAULT_MAX_CONCURRENT_BIDI_STREAMS: u32 = 256;

/// Default QUIC keep-alive interval for long-lived federation and client connections.
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Operator-configured relay policy for a sovereign `iroh` endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IrohRelayPolicy {
    /// Direct UDP / authenticated `EndpointAddr` only; zero relay servers configured.
    #[default]
    Disabled,
    /// Explicit operator-owned relay URLs (public n0 relay domains refused by default).
    Custom(Vec<RelayUrl>),
}

impl From<IrohRelayPolicy> for RelayPolicy {
    fn from(policy: IrohRelayPolicy) -> Self {
        match policy {
            IrohRelayPolicy::Disabled => Self::Disabled,
            IrohRelayPolicy::Custom(urls) => {
                Self::Custom(urls.into_iter().map(|u| u.to_string()).collect())
            }
        }
    }
}

impl From<&IrohRelayPolicy> for RelayPolicy {
    fn from(policy: &IrohRelayPolicy) -> Self {
        match policy {
            IrohRelayPolicy::Disabled => Self::Disabled,
            IrohRelayPolicy::Custom(urls) => {
                Self::Custom(urls.iter().map(ToString::to_string).collect())
            }
        }
    }
}

impl IrohRelayPolicy {
    /// Parses a comma-separated list of custom relay URLs (`Disabled` when empty).
    pub fn parse_custom_list(raw: &str) -> Result<Self, EndpointConfigError> {
        match RelayPolicy::parse_custom_list(raw) {
            RelayPolicy::Disabled => Ok(Self::Disabled),
            RelayPolicy::Custom(raw_urls) => {
                let mut urls = Vec::with_capacity(raw_urls.len());
                for part in raw_urls {
                    let url: RelayUrl =
                        part.parse()
                            .map_err(|e| EndpointConfigError::InvalidRelayUrl {
                                url: part,
                                message: format!("{e}"),
                            })?;
                    urls.push(url);
                }
                Ok(Self::Custom(urls))
            }
        }
    }

    /// Validates the policy and returns the corresponding [`RelayMode`].
    pub fn into_relay_mode(
        &self,
        allow_public_n0_override: bool,
        allow_insecure_loopback: bool,
    ) -> Result<RelayMode, EndpointConfigError> {
        self.into_relay_mode_with_token(allow_public_n0_override, allow_insecure_loopback, None)
    }

    /// Validates the policy and returns the corresponding [`RelayMode`], attaching an optional
    /// Bearer admission token (`SW_IROH_RELAY_TOKEN`) to custom relays.
    pub fn into_relay_mode_with_token(
        &self,
        allow_public_n0_override: bool,
        allow_insecure_loopback: bool,
        admission_token: Option<&str>,
    ) -> Result<RelayMode, EndpointConfigError> {
        RelayPolicy::from(self)
            .into_relay_mode(
                allow_public_n0_override,
                allow_insecure_loopback,
                admission_token,
            )
            .map_err(EndpointConfigError::from)
    }
}

/// Configuration for building a sovereign `iroh 1.6.0` endpoint.
#[derive(Clone)]
pub struct SovereignEndpointConfig {
    /// Persistent Ed25519 node secret key; generated ephemerally if `None`.
    pub secret_key: Option<SecretKey>,
    /// Operator relay policy (defaults to [`IrohRelayPolicy::Disabled`]).
    pub relay_policy: IrohRelayPolicy,
    /// Optional Bearer admission token presented to custom sovereign relays (`SW_IROH_RELAY_TOKEN`).
    pub relay_admission_token: Option<String>,
    /// Explicit override for tests/ops to allow public n0 relay domains (default `false`).
    pub allow_public_n0_override: bool,
    /// Explicit test override allowing `http://` loopback relay canaries (default `false`).
    pub allow_insecure_loopback_relay: bool,
    /// Explicit UDP socket bind addresses; when empty, binds default IPv4/IPv6 sockets.
    pub bind_addrs: Vec<SocketAddr>,
    /// ALPNs registered on the server listener (defaults to all 3 Somewhere ALPNs).
    pub alpns: Vec<Vec<u8>>,
    /// Maximum concurrent incoming QUIC bidirectional streams per connection.
    pub max_concurrent_bidi_streams: u32,
    /// If `true`, offer only `X25519MLKEM768` (no classical fallback for custom HTTPS relays).
    pub require_pq_only: bool,
    /// Optional QUIC keep-alive interval.
    pub keep_alive_interval: Option<Duration>,
}

impl std::fmt::Debug for SovereignEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SovereignEndpointConfig")
            .field(
                "public_key",
                &self.secret_key.as_ref().map(|k| k.public().to_string()),
            )
            .field("relay_policy", &self.relay_policy)
            .field(
                "relay_admission_token",
                &self.relay_admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_public_n0_override", &self.allow_public_n0_override)
            .field(
                "allow_insecure_loopback_relay",
                &self.allow_insecure_loopback_relay,
            )
            .field("bind_addrs", &self.bind_addrs)
            .field("alpns", &self.alpns)
            .field(
                "max_concurrent_bidi_streams",
                &self.max_concurrent_bidi_streams,
            )
            .field("require_pq_only", &self.require_pq_only)
            .field("keep_alive_interval", &self.keep_alive_interval)
            .finish()
    }
}

impl Default for SovereignEndpointConfig {
    fn default() -> Self {
        Self {
            secret_key: None,
            relay_policy: IrohRelayPolicy::Disabled,
            relay_admission_token: None,
            allow_public_n0_override: false,
            allow_insecure_loopback_relay: false,
            bind_addrs: Vec::new(),
            alpns: ALL_ALPNS.iter().map(|a| a.to_vec()).collect(),
            max_concurrent_bidi_streams: DEFAULT_MAX_CONCURRENT_BIDI_STREAMS,
            require_pq_only: false,
            keep_alive_interval: Some(DEFAULT_KEEP_ALIVE_INTERVAL),
        }
    }
}

impl SovereignEndpointConfig {
    /// Loopback-only server configuration for deterministic local tests (`127.0.0.1:0`,
    /// `RelayMode::Disabled`, all 3 ALPNs registered).
    #[must_use]
    pub fn loopback_server() -> Self {
        Self {
            bind_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            alpns: vec![
                ALPN_SW_HELLO_V1.to_vec(),
                ALPN_SW_PEERS_V1.to_vec(),
                ALPN_SW_CLIENT_V1.to_vec(),
            ],
            ..Self::default()
        }
    }

    /// Loopback-only client configuration (`127.0.0.1:0`, `RelayMode::Disabled`, no server ALPNs).
    #[must_use]
    pub fn loopback_client() -> Self {
        Self {
            bind_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            alpns: Vec::new(),
            ..Self::default()
        }
    }
}

/// Errors returned when validating or binding a sovereign `iroh` endpoint.
#[derive(Debug, thiserror::Error)]
pub enum EndpointConfigError {
    #[error("custom iroh relay policy requires at least one operator relay URL")]
    EmptyCustomRelays,
    #[error("invalid iroh relay URL {url:?}: {message}")]
    InvalidRelayUrl { url: String, message: String },
    #[error(
        "refused public n0 relay URL {url:?} (host {host:?}): configure an operator-owned relay or disable relays"
    )]
    PublicN0RelayForbidden { url: String, host: String },
    #[error("relay admission token must be a non-empty header-safe ASCII token")]
    InvalidAdmissionToken,
    #[error("invalid UDP bind address {addr}: {message}")]
    InvalidBindAddr { addr: SocketAddr, message: String },
    #[error("failed to bind sovereign iroh endpoint: {0}")]
    Bind(String),
}

impl From<SovereignError> for EndpointConfigError {
    fn from(err: SovereignError) -> Self {
        match err {
            SovereignError::EmptyCustomRelays => Self::EmptyCustomRelays,
            SovereignError::InvalidRelayUrl { url, message } => {
                Self::InvalidRelayUrl { url, message }
            }
            SovereignError::PublicN0RelayForbidden { url, host } => {
                Self::PublicN0RelayForbidden { url, host }
            }
            SovereignError::InvalidAdmissionToken => Self::InvalidAdmissionToken,
            SovereignError::InvalidBindAddr { addr, message } => {
                Self::InvalidBindAddr { addr, message }
            }
            SovereignError::Bind(msg) => Self::Bind(msg),
            other => Self::Bind(other.to_string()),
        }
    }
}

/// Constructs and binds a sovereign `iroh 1.6.0` [`Endpoint`] via [`sw_sovereign::build_endpoint`].
pub async fn build_sovereign_endpoint<H>(
    config: SovereignEndpointConfig,
    hooks: Option<H>,
) -> Result<Endpoint, EndpointConfigError>
where
    H: EndpointHooks + 'static,
{
    let spec = EndpointSpec {
        secret_key: config.secret_key.unwrap_or_else(SecretKey::generate),
        relay: config.relay_policy.into(),
        admission_token: config.relay_admission_token,
        bind_addrs: config.bind_addrs,
        max_bidi_streams: config.max_concurrent_bidi_streams,
        keep_alive: config.keep_alive_interval,
        require_pq_only: config.require_pq_only,
        allow_public_n0: config.allow_public_n0_override,
        allow_insecure_loopback: config.allow_insecure_loopback_relay,
        alpns: config.alpns,
    };
    build_endpoint(spec, hooks)
        .await
        .map_err(EndpointConfigError::from)
}

/// Loads a persisted 32-byte Ed25519 `iroh` [`SecretKey`] from `path`, or generates and
/// persists a new key with `0600` permissions via [`sw_sovereign::load_or_create_secret_key`].
pub fn load_or_create_secret_key(path: &Path) -> std::io::Result<SecretKey> {
    sw_sovereign::load_or_create_secret_key(path).map_err(|err| match err {
        SovereignError::SecretKeyIo { source, .. } => source,
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_n0_relay_domains_are_refused_by_default() {
        for forbidden in [
            "https://use1-1.relay.iroh.network",
            "https://euw1-1.relay.iroh.network/",
            "https://relay.iroh.network",
            "https://dns.iroh.link",
            "https://sub.iroh.link.",
            "https://anything.iroh.network",
        ] {
            let url: RelayUrl = forbidden.parse().expect("valid url");
            let err = IrohRelayPolicy::Custom(vec![url])
                .into_relay_mode(false, false)
                .expect_err("must reject public n0 domain");
            assert!(
                matches!(err, EndpointConfigError::PublicN0RelayForbidden { .. }),
                "unexpected error for {forbidden}: {err}"
            );
        }
    }

    #[test]
    fn custom_operator_https_relay_is_accepted_and_http_refused() {
        let corp: RelayUrl = "https://relay-eu.corp.example.com".parse().expect("valid");
        let mode = IrohRelayPolicy::Custom(vec![corp])
            .into_relay_mode(false, false)
            .expect("operator relay accepted");
        assert!(matches!(mode, RelayMode::Custom(_)));

        let http_url: RelayUrl = "http://relay-eu.corp.example.com".parse().expect("valid");
        assert!(matches!(
            IrohRelayPolicy::Custom(vec![http_url]).into_relay_mode(false, false),
            Err(EndpointConfigError::InvalidRelayUrl { .. })
        ));
    }

    #[test]
    fn pq_provider_places_x25519mlkem768_first() {
        let provider = pq_crypto_provider(false);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        let pq_only = pq_crypto_provider(true);
        assert_eq!(pq_only.kx_groups.len(), 1);
        assert_eq!(
            pq_only.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
