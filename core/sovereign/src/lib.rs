//! Shared sovereign `iroh 1.6.0` endpoint construction and hybrid post-quantum TLS 1.3 policy.
//!
//! Endpoints are constructed strictly from [`iroh::endpoint::Builder::empty`] — never
//! `presets::N0` or `presets::N0DisableRelay` — enforcing:
//! - zero public n0 relay or DNS discovery egress (`*.iroh.network`, `*.iroh.link`,
//!   `*.n0.computer`, and apex domains refused by default),
//! - `PortmapperConfig::Disabled`,
//! - `max_tls_tickets(0)` (0-RTT disabled on outgoing connections),
//! - `aws-lc-rs` with hybrid post-quantum `X25519MLKEM768` first in `kx_groups` (zero `ring`),
//! - unidirectional QUIC streams disabled (`max_concurrent_uni_streams = 0`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::fmt;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    Builder, Endpoint, EndpointHooks, NetReportConfig, PortmapperConfig, QuicTransportConfig,
    VarInt,
};
use iroh::{RelayMap, RelayMode, RelayUrl, SecretKey};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};

/// Canonical public n0 relay and discovery domain suffixes refused by default.
pub const FORBIDDEN_PUBLIC_N0_SUFFIXES: &[&str] = &["iroh.network", "iroh.link", "n0.computer"];

/// Errors returned when validating relay policy, persisting keys, or binding a sovereign endpoint.
#[derive(Debug, thiserror::Error)]
pub enum SovereignError {
    /// A [`RelayPolicy::Custom`] contained zero relay URLs.
    #[error("custom iroh relay policy requires at least one operator relay URL")]
    EmptyCustomRelays,
    /// A relay URL failed syntax, scheme, or host validation.
    #[error("invalid iroh relay URL {url:?}: {message}")]
    InvalidRelayUrl { url: String, message: String },
    /// A relay URL resolved to a forbidden public n0 relay or discovery domain.
    #[error(
        "refused public n0 relay URL {url:?} (host {host:?}): configure an operator-owned relay or disable relays"
    )]
    PublicN0RelayForbidden { url: String, host: String },
    /// A custom relay admission token contained whitespace, control bytes, or non-ASCII data.
    #[error("relay admission token must be a non-empty header-safe ASCII token")]
    InvalidAdmissionToken,
    /// A configured UDP bind address was rejected by `iroh`.
    #[error("invalid UDP bind address {addr}: {message}")]
    InvalidBindAddr { addr: SocketAddr, message: String },
    /// Binding the sovereign `iroh` endpoint failed.
    #[error("failed to bind sovereign iroh endpoint: {0}")]
    Bind(String),
    /// Reading or writing the persisted secret key file failed.
    #[error("failed to access sovereign secret key file {path}: {source}")]
    SecretKeyIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The persisted secret key file did not contain exactly 32 Ed25519 bytes.
    #[error("sovereign secret key file {path} must be exactly 32 bytes (found {len})")]
    InvalidSecretKeyLength { path: PathBuf, len: usize },
}

/// Operator-configured relay policy for a sovereign `iroh` endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RelayPolicy {
    /// Direct UDP / authenticated `EndpointAddr` only; zero relay servers configured.
    #[default]
    Disabled,
    /// Explicit operator-owned relay URL strings (public n0 relay domains refused by default).
    Custom(Vec<String>),
}

impl RelayPolicy {
    /// Parses a comma-separated list of custom relay URLs (`Disabled` when empty).
    #[must_use]
    pub fn parse_custom_list(raw: &str) -> Self {
        let urls: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if urls.is_empty() {
            Self::Disabled
        } else {
            Self::Custom(urls)
        }
    }

    /// Validates this policy and converts it into an [`iroh::RelayMode`], optionally attaching
    /// a Bearer admission token to custom relays.
    pub fn into_relay_mode(
        &self,
        allow_public_n0: bool,
        allow_insecure_loopback: bool,
        admission_token: Option<&str>,
    ) -> Result<RelayMode, SovereignError> {
        match self {
            Self::Disabled => Ok(RelayMode::Disabled),
            Self::Custom(raw_urls) => {
                if raw_urls.is_empty() {
                    return Err(SovereignError::EmptyCustomRelays);
                }
                let mut urls = Vec::with_capacity(raw_urls.len());
                for raw in raw_urls {
                    urls.push(validate_relay_url(
                        raw,
                        allow_public_n0,
                        allow_insecure_loopback,
                    )?);
                }
                let map = RelayMap::from_iter(urls);
                let token = validate_admission_token(admission_token)?;
                Ok(RelayMode::Custom(match token {
                    Some(tok) => map.with_auth_token(tok),
                    None => map,
                }))
            }
        }
    }
}

/// Returns `true` if `host` belongs to a public n0 relay or discovery domain
/// (`*.iroh.network`, `*.iroh.link`, `*.n0.computer`, or an apex domain).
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

/// Returns `true` if `host` is `localhost` or a loopback IPv4/IPv6 literal (bracketed or bare).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates a relay URL string against scheme, host, and public-n0 sovereignty rules.
pub fn validate_relay_url(
    raw: &str,
    allow_public_n0: bool,
    allow_insecure_loopback: bool,
) -> Result<RelayUrl, SovereignError> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|e| SovereignError::InvalidRelayUrl {
        url: trimmed.to_owned(),
        message: e.to_string(),
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SovereignError::InvalidRelayUrl {
            url: trimmed.to_owned(),
            message: "relay URL must include a host".into(),
        })?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_loopback && is_loopback_host(host) => {}
        other => {
            return Err(SovereignError::InvalidRelayUrl {
                url: trimmed.to_owned(),
                message: format!("relay URL must use https (got {other:?})"),
            });
        }
    }
    if !allow_public_n0 && is_public_n0_domain(host) {
        return Err(SovereignError::PublicN0RelayForbidden {
            url: trimmed.to_owned(),
            host: host.to_owned(),
        });
    }
    trimmed
        .parse::<RelayUrl>()
        .map_err(|e| SovereignError::InvalidRelayUrl {
            url: trimmed.to_owned(),
            message: e.to_string(),
        })
}

fn validate_admission_token(token: Option<&str>) -> Result<Option<&str>, SovereignError> {
    let Some(raw) = token else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || !b.is_ascii())
    {
        return Err(SovereignError::InvalidAdmissionToken);
    }
    Ok(Some(trimmed))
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

/// Specification for constructing a sovereign `iroh 1.6.0` [`Endpoint`].
#[derive(Clone)]
pub struct EndpointSpec {
    /// Ed25519 node secret key.
    pub secret_key: SecretKey,
    /// Operator relay policy.
    pub relay: RelayPolicy,
    /// Optional Bearer admission token presented to custom sovereign relays.
    pub admission_token: Option<String>,
    /// Explicit UDP socket bind addresses; when empty, binds default IPv4/IPv6 sockets.
    pub bind_addrs: Vec<SocketAddr>,
    /// Maximum concurrent incoming QUIC bidirectional streams per connection.
    pub max_bidi_streams: u32,
    /// Optional QUIC keep-alive interval.
    pub keep_alive: Option<Duration>,
    /// If `true`, offer only `X25519MLKEM768` (no classical fallback for custom HTTPS relays).
    pub require_pq_only: bool,
    /// Explicit override for tests/ops to allow public n0 relay domains (default `false`).
    pub allow_public_n0: bool,
    /// Explicit test override allowing `http://` loopback relay canaries (default `false`).
    pub allow_insecure_loopback: bool,
    /// ALPNs registered on the server listener (empty for client-only endpoints).
    pub alpns: Vec<Vec<u8>>,
}

impl fmt::Debug for EndpointSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointSpec")
            .field("public_key", &self.secret_key.public().to_string())
            .field("relay", &self.relay)
            .field(
                "admission_token",
                &self.admission_token.as_ref().map(|_| "<redacted>"),
            )
            .field("bind_addrs", &self.bind_addrs)
            .field("max_bidi_streams", &self.max_bidi_streams)
            .field("keep_alive", &self.keep_alive)
            .field("require_pq_only", &self.require_pq_only)
            .field("allow_public_n0", &self.allow_public_n0)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .field("alpns", &self.alpns)
            .finish()
    }
}

/// Constructs and binds a sovereign `iroh 1.6.0` [`Endpoint`] strictly from
/// [`Builder::empty`], enforcing zero public n0 relays/DNS discovery,
/// `PortmapperConfig::Disabled`, `max_tls_tickets(0)` (0-RTT disabled), `X25519MLKEM768`
/// first on `aws-lc-rs`, and unidirectional streams disabled.
pub async fn build_endpoint<H: EndpointHooks + 'static>(
    spec: EndpointSpec,
    hooks: Option<H>,
) -> Result<Endpoint, SovereignError> {
    let relay_mode = spec.relay.into_relay_mode(
        spec.allow_public_n0,
        spec.allow_insecure_loopback,
        spec.admission_token.as_deref(),
    )?;
    let has_custom_relay = matches!(spec.relay, RelayPolicy::Custom(_));

    let mut transport_builder = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(spec.max_bidi_streams))
        .max_concurrent_uni_streams(VarInt::from_u32(0));
    if let Some(keep_alive) = spec.keep_alive {
        transport_builder = transport_builder.keep_alive_interval(keep_alive);
    }
    let transport_config = transport_builder.build();

    let mut net_report = NetReportConfig::default();
    net_report.captive_portal_check = false;
    net_report.https_probes = has_custom_relay;

    // Start strictly from Builder::empty() — never presets::N0 or N0DisableRelay.
    // 0-RTT is disabled via max_tls_tickets(0).
    let mut builder = Builder::empty()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(net_report)
        .max_tls_tickets(0)
        .crypto_provider(pq_crypto_provider(spec.require_pq_only))
        .relay_mode(relay_mode)
        .transport_config(transport_config)
        .secret_key(spec.secret_key)
        .alpns(spec.alpns);

    if !spec.bind_addrs.is_empty() {
        builder = builder.clear_ip_transports();
        for addr in spec.bind_addrs {
            builder = builder
                .bind_addr(addr)
                .map_err(|e| SovereignError::InvalidBindAddr {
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
        .map_err(|e| SovereignError::Bind(e.to_string()))
}

/// Loads a persisted 32-byte Ed25519 `iroh` [`SecretKey`] from `path`, or generates and
/// atomically persists a new key with `0600` permissions on Unix if `path` does not exist.
pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey, SovereignError> {
    if path.exists() {
        let bytes = std::fs::read(path).map_err(|source| SovereignError::SecretKeyIo {
            path: path.to_path_buf(),
            source,
        })?;
        let len = bytes.len();
        let raw: [u8; 32] =
            bytes
                .try_into()
                .map_err(|_| SovereignError::InvalidSecretKeyLength {
                    path: path.to_path_buf(),
                    len,
                })?;
        return Ok(SecretKey::from_bytes(&raw));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|source| SovereignError::SecretKeyIo {
        path: parent.to_path_buf(),
        source,
    })?;

    let key = SecretKey::generate();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("iroh.key");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): sovereign secret key uses 0600 create_new + fsync + rename without pulling sw-store/rusqlite into sw-sovereign"
    )]
    let mut file = options
        .open(&tmp)
        .map_err(|source| SovereignError::SecretKeyIo {
            path: tmp.clone(),
            source,
        })?;
    if let Err(source) = file
        .write_all(&key.to_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        if let Err(rm_err) = std::fs::remove_file(&tmp) {
            drop(rm_err);
        }
        return Err(SovereignError::SecretKeyIo { path: tmp, source });
    }
    drop(file);

    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): sovereign secret key atomic publish after fsync"
    )]
    if let Err(source) = std::fs::rename(&tmp, path) {
        if let Err(rm_err) = std::fs::remove_file(&tmp) {
            drop(rm_err);
        }
        return Err(SovereignError::SecretKeyIo {
            path: path.to_path_buf(),
            source,
        });
    }
    if let Ok(dir) = std::fs::File::open(parent)
        && let Err(sync_err) = dir.sync_all()
    {
        drop(sync_err);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_n0_domains_are_refused_by_default() {
        for forbidden in [
            "https://use1-1.relay.iroh.network",
            "https://foo.relay.iroh.network",
            "https://euw1-1.relay.iroh.network/",
            "https://iroh.network",
            "https://anything.iroh.network",
            "https://dns.iroh.link",
            "https://sub.iroh.link.",
            "https://relay.n0.computer",
            "https://n0.computer",
            "https://user@EUW1.RELAY.IROH.NETWORK:443/path",
        ] {
            let err = validate_relay_url(forbidden, false, false)
                .expect_err("must reject public n0 domain");
            assert!(
                matches!(err, SovereignError::PublicN0RelayForbidden { .. }),
                "unexpected error for {forbidden}: {err}"
            );
            let mode_err = RelayPolicy::Custom(vec![forbidden.to_owned()])
                .into_relay_mode(false, false, None)
                .expect_err("policy must reject public n0 domain");
            assert!(
                matches!(mode_err, SovereignError::PublicN0RelayForbidden { .. }),
                "unexpected policy error for {forbidden}: {mode_err}"
            );
        }
        assert!(is_public_n0_domain("foo.relay.iroh.network"));
        assert!(is_public_n0_domain("iroh.link"));
        assert!(is_public_n0_domain("n0.computer"));
        assert!(!is_public_n0_domain("notn0.computer"));
        assert!(!is_public_n0_domain("myiroh.network"));
        assert!(!is_public_n0_domain("relay.corp.example.com"));
        // Explicit override permits testing against public n0 domains.
        validate_relay_url("https://foo.relay.iroh.network", true, false).unwrap();
    }

    #[test]
    fn loopback_and_scheme_policy() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("relay.corp.example.com"));

        validate_relay_url("https://relay-eu.corp.example.com", false, false).unwrap();
        validate_relay_url("http://127.0.0.1:3340", false, true).unwrap();
        validate_relay_url("http://localhost:3340", false, true).unwrap();
        validate_relay_url("http://[::1]:3340", false, true).unwrap();

        assert!(matches!(
            validate_relay_url("http://127.0.0.1:3340", false, false),
            Err(SovereignError::InvalidRelayUrl { .. })
        ));
        assert!(matches!(
            validate_relay_url("http://relay-eu.corp.example.com", false, true),
            Err(SovereignError::InvalidRelayUrl { .. })
        ));
        assert!(matches!(
            validate_relay_url("ftp://relay-eu.corp.example.com", false, false),
            Err(SovereignError::InvalidRelayUrl { .. })
        ));
        assert!(matches!(
            validate_relay_url("not-a-url", false, false),
            Err(SovereignError::InvalidRelayUrl { .. })
        ));
    }

    #[test]
    fn relay_policy_and_admission_token() {
        assert_eq!(RelayPolicy::parse_custom_list(" , "), RelayPolicy::Disabled);
        assert!(matches!(
            RelayPolicy::Disabled.into_relay_mode(false, false, None),
            Ok(RelayMode::Disabled)
        ));
        assert!(matches!(
            RelayPolicy::Custom(Vec::new()).into_relay_mode(false, false, None),
            Err(SovereignError::EmptyCustomRelays)
        ));

        let policy = RelayPolicy::parse_custom_list("https://relay-eu.corp.example.com");
        let mode = policy
            .into_relay_mode(false, false, Some("  adm_123  "))
            .unwrap();
        let RelayMode::Custom(map) = mode else {
            panic!("custom relay mode expected");
        };
        let url: RelayUrl = "https://relay-eu.corp.example.com".parse().unwrap();
        assert_eq!(
            map.get(&url).and_then(|c| c.auth_token.clone()).as_deref(),
            Some("adm_123")
        );

        assert!(matches!(
            policy.into_relay_mode(false, false, Some("has space")),
            Err(SovereignError::InvalidAdmissionToken)
        ));
        // Whitespace-only token is ignored cleanly.
        assert!(matches!(
            policy.into_relay_mode(false, false, Some("   ")),
            Ok(RelayMode::Custom(_))
        ));
    }

    #[test]
    fn pq_provider_places_x25519mlkem768_first() {
        let provider = pq_crypto_provider(false);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(provider.kx_groups.len() > 1);

        let pq_only = pq_crypto_provider(true);
        assert_eq!(pq_only.kx_groups.len(), 1);
        assert_eq!(
            pq_only.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn endpoint_spec_redacts_secrets_in_debug() {
        let spec = EndpointSpec {
            secret_key: SecretKey::from_bytes(&[7u8; 32]),
            relay: RelayPolicy::Disabled,
            admission_token: Some("super-secret-token".into()),
            bind_addrs: vec![SocketAddr::from(([127, 0, 0, 1], 0))],
            max_bidi_streams: 64,
            keep_alive: Some(Duration::from_secs(15)),
            require_pq_only: false,
            allow_public_n0: false,
            allow_insecure_loopback: false,
            alpns: Vec::new(),
        };
        let dbg = format!("{spec:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn load_or_create_secret_key_round_trips_and_sets_private_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("iroh.key");
        let created = load_or_create_secret_key(&path).unwrap();
        let loaded = load_or_create_secret_key(&path).unwrap();
        assert_eq!(created.to_bytes(), loaded.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let bad_path = dir.path().join("bad.key");
        std::fs::write(&bad_path, b"short").unwrap();
        assert!(matches!(
            load_or_create_secret_key(&bad_path),
            Err(SovereignError::InvalidSecretKeyLength { len: 5, .. })
        ));
    }
}
