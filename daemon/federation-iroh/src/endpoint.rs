//! Sovereign `iroh 1.6.0` endpoint construction and hybrid post-quantum TLS 1.3 policy.
//!
//! Endpoints are constructed strictly from [`iroh::endpoint::Builder::empty`] — never
//! `presets::N0` or `presets::N0DisableRelay` — guaranteeing zero DNS discovery to
//! `dns.iroh.link`, zero public `*.relay.iroh.network` relays, `portmapper` disabled,
//! `X25519MLKEM768` preferred first in `rustls` (`aws-lc-rs`, zero `ring`), TLS 1.3 only,
//! and 0-RTT disabled (`max_tls_tickets(0)` + server-side early-data rejection).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    Builder, Endpoint, EndpointHooks, NetReportConfig, PortmapperConfig, QuicTransportConfig,
    VarInt,
};
use iroh::{RelayMap, RelayMode, RelayUrl, SecretKey};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};

use crate::{ALL_ALPNS, ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1};

/// Public n0 domains refused by default under [`IrohRelayPolicy::Custom`].
const FORBIDDEN_PUBLIC_N0_SUFFIXES: &[&str] = &[
    "relay.iroh.network",
    "iroh.network",
    "iroh.link",
    "n0.computer",
];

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

impl IrohRelayPolicy {
    /// Parses a comma-separated list of custom relay URLs (`Disabled` when empty).
    pub fn parse_custom_list(raw: &str) -> Result<Self, EndpointConfigError> {
        let mut urls = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let url: RelayUrl = part
                .parse()
                .map_err(|e| EndpointConfigError::InvalidRelayUrl {
                    url: part.to_owned(),
                    message: format!("{e}"),
                })?;
            urls.push(url);
        }
        if urls.is_empty() {
            Ok(Self::Disabled)
        } else {
            Ok(Self::Custom(urls))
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
        match self {
            Self::Disabled => Ok(RelayMode::Disabled),
            Self::Custom(urls) => {
                if urls.is_empty() {
                    return Err(EndpointConfigError::EmptyCustomRelays);
                }
                for url in urls {
                    validate_relay_url(url, allow_public_n0_override, allow_insecure_loopback)?;
                }
                let map = RelayMap::from_iter(urls.iter().cloned());
                Ok(RelayMode::Custom(match admission_token {
                    Some(token) if !token.trim().is_empty() => map.with_auth_token(token.trim()),
                    _ => map,
                }))
            }
        }
    }
}

/// Returns `true` if `host` belongs to a public n0 relay or discovery domain.
#[must_use]
pub fn is_public_n0_domain(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    FORBIDDEN_PUBLIC_N0_SUFFIXES.iter().any(|suffix| {
        normalized == *suffix
            || normalized
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate_relay_url(
    url: &RelayUrl,
    allow_public_n0_override: bool,
    allow_insecure_loopback: bool,
) -> Result<(), EndpointConfigError> {
    let scheme = url.scheme();
    let host = url
        .host_str()
        .ok_or_else(|| EndpointConfigError::InvalidRelayUrl {
            url: url.to_string(),
            message: "relay URL must include a host".into(),
        })?;
    match scheme {
        "https" => {}
        "http" if allow_insecure_loopback && is_loopback_host(host) => {}
        other => {
            return Err(EndpointConfigError::InvalidRelayUrl {
                url: url.to_string(),
                message: format!("relay URL must use https (got {other:?})"),
            });
        }
    }
    if !allow_public_n0_override && is_public_n0_domain(host) {
        return Err(EndpointConfigError::PublicN0RelayForbidden {
            url: url.to_string(),
            host: host.to_owned(),
        });
    }
    Ok(())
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
    #[error("invalid UDP bind address {addr}: {message}")]
    InvalidBindAddr { addr: SocketAddr, message: String },
    #[error("failed to bind sovereign iroh endpoint: {0}")]
    Bind(String),
}

/// Builds the `rustls` `aws-lc-rs` [`CryptoProvider`] with hybrid post-quantum
/// **`X25519MLKEM768` first** in `kx_groups` (independent of `rustls` crate features).
///
/// When `pq_only` is `false`, classical TLS 1.3 groups remain as fallback for custom
/// operator HTTPS relay connections while `iroh <-> iroh` handshakes always negotiate
/// `X25519MLKEM768`.
#[must_use]
pub fn pq_crypto_provider(pq_only: bool) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if pq_only {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ]
    };
    Arc::new(provider)
}

/// Constructs and binds a sovereign `iroh 1.6.0` [`Endpoint`] strictly from
/// [`Builder::empty`], enforcing:
/// - zero public n0 relays or DNS discovery (`clear_address_lookup`),
/// - `PortmapperConfig::Disabled`,
/// - `max_tls_tickets(0)` (0-RTT disabled on outgoing connections),
/// - `aws-lc-rs` with `X25519MLKEM768` first in `kx_groups` (TLS 1.3 only),
/// - unidirectional streams disabled (`max_concurrent_uni_streams = 0`).
pub async fn build_sovereign_endpoint<H>(
    config: SovereignEndpointConfig,
    hooks: Option<H>,
) -> Result<Endpoint, EndpointConfigError>
where
    H: EndpointHooks + 'static,
{
    let relay_mode = config.relay_policy.into_relay_mode_with_token(
        config.allow_public_n0_override,
        config.allow_insecure_loopback_relay,
        config.relay_admission_token.as_deref(),
    )?;
    let has_custom_relay = matches!(config.relay_policy, IrohRelayPolicy::Custom(_));

    let mut transport_builder = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(config.max_concurrent_bidi_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0));
    if let Some(keep_alive) = config.keep_alive_interval {
        transport_builder = transport_builder.keep_alive_interval(keep_alive);
    }
    let transport_config = transport_builder.build();

    let mut net_report = NetReportConfig::default();
    net_report.captive_portal_check = false;
    net_report.https_probes = has_custom_relay;

    // Start strictly from Builder::empty() — never presets::N0 or N0DisableRelay.
    // 0-RTT disabled: max_tls_tickets(0) prevents storing resumption tickets, and the
    // server accept loop never calls Accepting::into_0rtt() and rejects RecvStream::is_0rtt().
    let mut builder = Builder::empty()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(net_report)
        .max_tls_tickets(0)
        .crypto_provider(pq_crypto_provider(config.require_pq_only))
        .relay_mode(relay_mode)
        .transport_config(transport_config)
        .alpns(config.alpns);

    if let Some(secret_key) = config.secret_key {
        builder = builder.secret_key(secret_key);
    }
    if !config.bind_addrs.is_empty() {
        builder = builder.clear_ip_transports();
        for addr in config.bind_addrs {
            builder =
                builder
                    .bind_addr(addr)
                    .map_err(|e| EndpointConfigError::InvalidBindAddr {
                        addr,
                        message: e.to_string(),
                    })?;
        }
    }
    if let Some(hooks) = hooks {
        builder = builder.hooks(hooks);
    }

    builder
        .bind()
        .await
        .map_err(|e| EndpointConfigError::Bind(e.to_string()))
}

/// Loads a persisted 32-byte Ed25519 `iroh` [`SecretKey`] from `path`, or generates and
/// persists a new key with `0600` permissions if `path` does not exist yet.
pub fn load_or_create_secret_key(path: &Path) -> std::io::Result<SecretKey> {
    if path.exists() {
        let bytes = std::fs::read(path)?;
        let raw: [u8; 32] = bytes.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("iroh key file {} must be exactly 32 bytes", path.display()),
            )
        })?;
        return Ok(SecretKey::from_bytes(&raw));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = SecretKey::generate();
    use std::io::Write as _;
    let mut file = sw_store::durable::create_private(path)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    file.write_all(&key.to_bytes())?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort folder sync after key file fsync
        let _ = sw_store::durable::sync_folder(parent);
    }
    Ok(key)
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
