//! Sovereign mobile `iroh 1.6.0` endpoint configuration, relay policy, and PQ TLS 1.3 provider.
//!
//! Endpoints are constructed strictly from [`iroh::endpoint::Builder::empty`] — never
//! `presets::N0` or `presets::N0DisableRelay` — enforcing:
//! - zero public n0 relay or DNS discovery egress (`*.relay.iroh.network`, `*.iroh.network`,
//!   `*.iroh.link`, `*.n0.computer` refused),
//! - `PortmapperConfig::Disabled`,
//! - `max_tls_tickets(0)` (0-RTT disabled),
//! - `aws-lc-rs` with hybrid post-quantum `X25519MLKEM768` first in `kx_groups` (zero `ring`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Endpoint;
use iroh::{EndpointAddr, RelayMode, RelayUrl, SecretKey};
use rustls::crypto::CryptoProvider;
use sw_client_core::seat_auth::{RelayDescriptor, SeatAuthError};
use sw_sovereign::{EndpointSpec, RelayPolicy, SovereignError};

use crate::ALPN_SW_CLIENT_V1;
use crate::lifecycle::DEFAULT_NETWORK_CHANGE_DEBOUNCE;

/// Default per-connection QUIC bidirectional stream ceiling for mobile clients.
pub const DEFAULT_MAX_CONCURRENT_BIDI_STREAMS: u32 = 128;

/// Default QUIC keep-alive interval for mobile WAN sessions.
pub const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Default dial timeout when opening a `sw-client/1` connection or stream.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Sovereign relay policy for a mobile `iroh` client endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RemoteRelayPolicy {
    /// Direct UDP / authenticated `EndpointAddr` only; zero relay servers configured.
    #[default]
    Disabled,
    /// Explicit operator- or user-configured HTTPS relay URLs (public n0 domains refused).
    Custom(Vec<RelayUrl>),
}

impl RemoteRelayPolicy {
    /// Parses a comma-separated list of custom relay URLs (`Disabled` when empty).
    pub fn parse_custom_list(raw: &str) -> Result<Self, RemoteError> {
        let mut urls = Vec::new();
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let url: RelayUrl = part.parse().map_err(|e| RemoteError::InvalidRelayUrl {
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

    /// The policy a [`RelayDescriptor`] names, after the shared sovereignty check
    /// (`*.iroh.network`, `*.iroh.link`, `*.n0.computer` refused; https only, or http to
    /// loopback when `allow_insecure_loopback`). An empty descriptor is `Disabled`.
    pub fn from_descriptor(
        relay: &RelayDescriptor,
        allow_insecure_loopback: bool,
    ) -> Result<Self, RemoteError> {
        relay
            .validate(allow_insecure_loopback)
            .map_err(|e| seat_auth_relay_error(e, relay))?;
        Self::parse_custom_list(&relay.urls.join(","))
    }

    /// Validates this policy and converts it into an `iroh` [`RelayMode`].
    pub fn into_relay_mode(
        &self,
        allow_public_n0_override: bool,
        allow_insecure_loopback: bool,
    ) -> Result<RelayMode, RemoteError> {
        self.into_relay_mode_with_token(allow_public_n0_override, allow_insecure_loopback, None)
    }

    /// As [`Self::into_relay_mode`], sending `admission_token` to every relay as
    /// `Authorization: Bearer` on the relay's WebSocket upgrade (the operator's front door,
    /// `fc-edge` or Caddy, checks it).
    pub fn into_relay_mode_with_token(
        &self,
        allow_public_n0_override: bool,
        allow_insecure_loopback: bool,
        admission_token: Option<&str>,
    ) -> Result<RelayMode, RemoteError> {
        self.to_sovereign_policy()
            .into_relay_mode(
                allow_public_n0_override,
                allow_insecure_loopback,
                admission_token,
            )
            .map_err(sovereign_error_to_remote)
    }

    fn to_sovereign_policy(&self) -> RelayPolicy {
        match self {
            Self::Disabled => RelayPolicy::Disabled,
            Self::Custom(urls) => {
                RelayPolicy::Custom(urls.iter().map(ToString::to_string).collect())
            }
        }
    }
}

/// Returns `true` if `host` belongs to a public n0 relay or discovery domain
/// (`*.iroh.network`, `*.iroh.link`, `*.n0.computer`), delegating to
/// [`sw_sovereign::is_public_n0_domain`].
#[must_use]
pub fn is_public_n0_domain(host: &str) -> bool {
    sw_sovereign::is_public_n0_domain(host)
}

fn sovereign_error_to_remote(err: SovereignError) -> RemoteError {
    match err {
        SovereignError::EmptyCustomRelays => RemoteError::EmptyCustomRelays,
        SovereignError::InvalidRelayUrl { url, message } => {
            RemoteError::InvalidRelayUrl { url, message }
        }
        SovereignError::PublicN0RelayForbidden { url, host } => {
            RemoteError::PublicN0RelayForbidden { url, host }
        }
        SovereignError::InvalidAdmissionToken => RemoteError::InvalidRelayUrl {
            url: String::new(),
            message: err.to_string(),
        },
        SovereignError::InvalidBindAddr { addr, message } => {
            RemoteError::InvalidBindAddr { addr, message }
        }
        SovereignError::Bind(msg) => RemoteError::Bind(msg),
        SovereignError::SecretKeyIo { .. } | SovereignError::InvalidSecretKeyLength { .. } => {
            RemoteError::Bind(err.to_string())
        }
    }
}

fn seat_auth_relay_error(err: SeatAuthError, relay: &RelayDescriptor) -> RemoteError {
    match err {
        SeatAuthError::Sovereignty { url, host } => {
            RemoteError::PublicN0RelayForbidden { url, host }
        }
        other => RemoteError::InvalidRelayUrl {
            url: relay.urls.join(","),
            message: other.to_string(),
        },
    }
}

/// Configuration for building a mobile sovereign `iroh 1.6.0` WAN bridge.
#[derive(Clone)]
pub struct RemoteClientConfig {
    /// Persistent Ed25519 client device secret key; generated ephemerally if `None`.
    pub secret_key: Option<SecretKey>,
    /// Target `swd` daemon [`EndpointAddr`].
    pub target: EndpointAddr,
    /// Application-layer protocol to negotiate (defaults to `ALPN_SW_CLIENT_V1`).
    pub alpn: Vec<u8>,
    /// Sovereign relay policy (defaults to [`RemoteRelayPolicy::Disabled`]).
    pub relay_policy: RemoteRelayPolicy,
    /// Explicit override for tests/ops to allow public n0 relay domains (default `false`).
    pub allow_public_n0_override: bool,
    /// Explicit test override allowing `http://` loopback relay canaries (default `false`).
    pub allow_insecure_loopback_relay: bool,
    /// Explicit UDP bind addresses; when empty, binds default IPv4/IPv6 sockets.
    pub bind_addrs: Vec<SocketAddr>,
    /// Maximum concurrent QUIC bidirectional streams per connection.
    pub max_concurrent_bidi_streams: u32,
    /// If `true`, offer only `X25519MLKEM768` (no classical fallback for custom HTTPS relays).
    pub require_pq_only: bool,
    /// Optional QUIC keep-alive interval.
    pub keep_alive_interval: Option<Duration>,
    /// Default dial timeout used by Unix bridge forwarding and helper calls.
    pub connect_timeout: Duration,
    /// Trailing-edge debounce window for native mobile network callbacks.
    pub network_change_debounce: Duration,
    /// Bearer admission token sent to every configured relay (from a [`RelayDescriptor`]).
    pub relay_admission_token: Option<String>,
    /// The relay set's region label, for diagnostics.
    pub relay_region: Option<String>,
}

impl std::fmt::Debug for RemoteClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteClientConfig")
            .field(
                "public_key",
                &self.secret_key.as_ref().map(|k| k.public().to_string()),
            )
            .field("target", &self.target)
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .field("relay_policy", &self.relay_policy)
            .field("allow_public_n0_override", &self.allow_public_n0_override)
            .field(
                "allow_insecure_loopback_relay",
                &self.allow_insecure_loopback_relay,
            )
            .field("bind_addrs", &self.bind_addrs)
            .field(
                "max_concurrent_bidi_streams",
                &self.max_concurrent_bidi_streams,
            )
            .field("require_pq_only", &self.require_pq_only)
            .field("keep_alive_interval", &self.keep_alive_interval)
            .field("connect_timeout", &self.connect_timeout)
            .field("network_change_debounce", &self.network_change_debounce)
            .field(
                "has_relay_admission_token",
                &self.relay_admission_token.is_some(),
            )
            .field("relay_region", &self.relay_region)
            .finish()
    }
}

impl RemoteClientConfig {
    /// Creates a sovereign mobile client configuration targeting `target` on `sw-client/1`
    /// with `RemoteRelayPolicy::Disabled`.
    #[must_use]
    pub fn new(target: EndpointAddr) -> Self {
        Self {
            secret_key: None,
            target,
            alpn: ALPN_SW_CLIENT_V1.to_vec(),
            relay_policy: RemoteRelayPolicy::Disabled,
            allow_public_n0_override: false,
            allow_insecure_loopback_relay: false,
            bind_addrs: Vec::new(),
            max_concurrent_bidi_streams: DEFAULT_MAX_CONCURRENT_BIDI_STREAMS,
            require_pq_only: false,
            keep_alive_interval: Some(DEFAULT_KEEP_ALIVE_INTERVAL),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            network_change_debounce: DEFAULT_NETWORK_CHANGE_DEBOUNCE,
            relay_admission_token: None,
            relay_region: None,
        }
    }

    /// Applies a sovereign [`RelayDescriptor`]: its URLs become the relay policy (refusing
    /// public n0 domains), its admission token rides every relay handshake.
    pub fn with_relay_descriptor(mut self, relay: &RelayDescriptor) -> Result<Self, RemoteError> {
        self.relay_policy =
            RemoteRelayPolicy::from_descriptor(relay, self.allow_insecure_loopback_relay)?;
        self.relay_admission_token = relay.admission_token.clone();
        self.relay_region = relay.region.clone();
        Ok(self)
    }

    /// The relay set as a [`RelayDescriptor`].
    #[must_use]
    pub fn relay_descriptor(&self) -> RelayDescriptor {
        let urls = match &self.relay_policy {
            RemoteRelayPolicy::Disabled => Vec::new(),
            RemoteRelayPolicy::Custom(urls) => urls.iter().map(ToString::to_string).collect(),
        };
        RelayDescriptor {
            urls,
            admission_token: self.relay_admission_token.clone(),
            region: self.relay_region.clone(),
        }
    }

    /// Validates that `self.alpn` is strictly [`ALPN_SW_CLIENT_V1`].
    pub fn validate_alpn(&self) -> Result<(), RemoteError> {
        if self.alpn != ALPN_SW_CLIENT_V1 {
            return Err(RemoteError::Connect(format!(
                "refused outgoing ALPN {:?}: sw-client-remote permits only sw-client/1",
                String::from_utf8_lossy(&self.alpn)
            )));
        }
        Ok(())
    }

    /// Loopback-bound mobile client configuration (`127.0.0.1:0`, `RemoteRelayPolicy::Disabled`)
    /// for deterministic local tests.
    #[must_use]
    pub fn loopback(target: EndpointAddr) -> Self {
        Self {
            bind_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            ..Self::new(target)
        }
    }
}

/// Errors returned by [`crate::IrohClientBridge`] and mobile endpoint construction.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("custom iroh relay policy requires at least one relay URL")]
    EmptyCustomRelays,
    #[error("invalid iroh relay URL {url:?}: {message}")]
    InvalidRelayUrl { url: String, message: String },
    #[error(
        "refused public n0 relay URL {url:?} (host {host:?}): configure an operator-owned relay or disable relays"
    )]
    PublicN0RelayForbidden { url: String, host: String },
    #[error("invalid UDP bind address {addr}: {message}")]
    InvalidBindAddr { addr: SocketAddr, message: String },
    #[error("failed to bind sovereign mobile iroh endpoint: {0}")]
    Bind(String),
    #[error("failed to create mobile Tokio runtime: {0}")]
    Runtime(String),
    #[error("mobile client device was revoked by swd: {0}")]
    Revoked(String),
    #[error("timed out connecting to swd over iroh ({0:?})")]
    TimedOut(Duration),
    #[error("failed to connect to swd over iroh: {0}")]
    Connect(String),
    #[error("failed to open sw-client/1 QUIC bi-stream: {0}")]
    StreamOpen(String),
    #[error("Unix socket bridge error: {0}")]
    UnixBridge(String),
    #[error("sw-client-core initialization failed: {0}")]
    Core(#[from] Box<sw_client_core::CoreError>),
}

#[derive(Debug)]
struct EmptyHooks;

impl iroh::endpoint::EndpointHooks for EmptyHooks {}

/// Builds the `rustls` `aws-lc-rs` [`CryptoProvider`] with hybrid post-quantum
/// **`X25519MLKEM768` first** in `kx_groups`, delegating to [`sw_sovereign::pq_crypto_provider`].
#[must_use]
pub fn pq_crypto_provider(pq_only: bool) -> Arc<CryptoProvider> {
    sw_sovereign::pq_crypto_provider(pq_only)
}

/// Constructs and binds a sovereign mobile `iroh 1.6.0` [`Endpoint`] through
/// [`sw_sovereign::build_endpoint`], enforcing zero n0 discovery/relays, `portmapper` disabled,
/// `max_tls_tickets(0)` (no 0-RTT), and `X25519MLKEM768` first on `aws-lc-rs`.
pub async fn build_mobile_endpoint(config: &RemoteClientConfig) -> Result<Endpoint, RemoteError> {
    config.validate_alpn()?;
    let spec = EndpointSpec {
        secret_key: config
            .secret_key
            .clone()
            .unwrap_or_else(SecretKey::generate),
        relay: config.relay_policy.to_sovereign_policy(),
        admission_token: config.relay_admission_token.clone(),
        bind_addrs: config.bind_addrs.clone(),
        max_bidi_streams: config.max_concurrent_bidi_streams,
        keep_alive: config.keep_alive_interval,
        require_pq_only: config.require_pq_only,
        allow_public_n0: config.allow_public_n0_override,
        allow_insecure_loopback: config.allow_insecure_loopback_relay,
        alpns: Vec::new(),
    };
    sw_sovereign::build_endpoint(spec, None::<EmptyHooks>)
        .await
        .map_err(sovereign_error_to_remote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_n0_domains_including_n0_computer_are_refused() {
        for forbidden in [
            "https://use1-1.relay.iroh.network",
            "https://euw1-1.relay.iroh.network/",
            "https://relay.iroh.network",
            "https://anything.iroh.network",
            "https://dns.iroh.link",
            "https://sub.iroh.link.",
            "https://relay.n0.computer",
            "https://n0.computer",
        ] {
            let url: RelayUrl = forbidden.parse().expect("valid url");
            let err = RemoteRelayPolicy::Custom(vec![url])
                .into_relay_mode(false, false)
                .expect_err("must reject public n0 domain");
            assert!(
                matches!(err, RemoteError::PublicN0RelayForbidden { .. }),
                "unexpected error for {forbidden}: {err}"
            );
        }
    }

    #[test]
    fn custom_operator_https_relay_is_accepted_and_http_refused() {
        let corp: RelayUrl = "https://relay-eu.corp.example.com".parse().expect("valid");
        let mode = RemoteRelayPolicy::Custom(vec![corp])
            .into_relay_mode(false, false)
            .expect("operator relay accepted");
        assert!(matches!(mode, RelayMode::Custom(_)));

        let http_url: RelayUrl = "http://relay-eu.corp.example.com".parse().expect("valid");
        assert!(matches!(
            RemoteRelayPolicy::Custom(vec![http_url]).into_relay_mode(false, false),
            Err(RemoteError::InvalidRelayUrl { .. })
        ));
    }

    #[test]
    fn relay_descriptor_drives_policy_token_and_blocklist() {
        let target = EndpointAddr::new(SecretKey::from_bytes(&[5u8; 32]).public());
        let relay = RelayDescriptor {
            urls: vec!["https://relay-eu.corp.example.com".into()],
            admission_token: Some("adm_123".into()),
            region: Some("eu-west".into()),
        };
        let cfg = RemoteClientConfig::new(target.clone())
            .with_relay_descriptor(&relay)
            .expect("sovereign relay accepted");
        assert!(matches!(cfg.relay_policy, RemoteRelayPolicy::Custom(ref u) if u.len() == 1));
        assert_eq!(cfg.relay_admission_token.as_deref(), Some("adm_123"));
        assert!(!format!("{cfg:?}").contains("adm_123"));
        let back = cfg.relay_descriptor();
        assert_eq!(back.admission_token, relay.admission_token);
        assert_eq!(back.region, relay.region);
        let mode = cfg
            .relay_policy
            .into_relay_mode_with_token(false, false, Some("adm_123"))
            .expect("mode");
        let RelayMode::Custom(map) = mode else {
            panic!("custom relay mode expected");
        };
        let url: RelayUrl = "https://relay-eu.corp.example.com".parse().expect("url");
        assert_eq!(
            map.get(&url).and_then(|c| c.auth_token.clone()).as_deref(),
            Some("adm_123")
        );

        for bad in [
            "https://euw1-1.relay.iroh.network",
            "https://relay.n0.computer",
        ] {
            let err = RemoteClientConfig::new(target.clone())
                .with_relay_descriptor(&RelayDescriptor::from_csv(bad))
                .expect_err("n0 refused");
            assert!(
                matches!(err, RemoteError::PublicN0RelayForbidden { .. }),
                "{bad}: {err}"
            );
        }
        let empty = RemoteClientConfig::new(target)
            .with_relay_descriptor(&RelayDescriptor::default())
            .expect("empty descriptor disables relays");
        assert_eq!(empty.relay_policy, RemoteRelayPolicy::Disabled);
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

    #[test]
    fn rejects_non_client_alpns() {
        let target = EndpointAddr::new(SecretKey::from_bytes(&[9u8; 32]).public());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        for bad in [
            b"sw-peers/1".as_slice(),
            b"sw-hello/1".as_slice(),
            b"".as_slice(),
        ] {
            let mut cfg = RemoteClientConfig::loopback(target.clone());
            cfg.alpn = bad.to_vec();
            assert!(matches!(cfg.validate_alpn(), Err(RemoteError::Connect(_))));
            let err = rt
                .block_on(build_mobile_endpoint(&cfg))
                .expect_err("must refuse non-client ALPN");
            assert!(matches!(err, RemoteError::Connect(_)));
        }
        let ok = RemoteClientConfig::loopback(target);
        assert!(ok.validate_alpn().is_ok());
    }

    #[test]
    fn n0_blocklist_matches_sw_sovereign() {
        assert_eq!(
            sw_client_core::seat_auth::FORBIDDEN_PUBLIC_N0_SUFFIXES.as_slice(),
            sw_sovereign::FORBIDDEN_PUBLIC_N0_SUFFIXES
        );
    }
}
