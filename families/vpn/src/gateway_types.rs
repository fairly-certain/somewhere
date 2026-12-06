//! Wire and controller types for the optional Tailscale Split-Tunnel Gateway
//! (`vpn.gateway.reconcile.v1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;
use sw_verb::schemars::JsonSchema;

/// Where the optional Tailscale Split-Tunnel Gateway runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "kebab-case")]
pub enum GatewayPlacement {
    /// Disabled (default — 100% opt-in).
    #[default]
    #[serde(alias = "none")]
    Off,
    /// Local Linux host (`sw-vpn-gw` netns + host `tsnet` dial bridge).
    #[serde(alias = "local_linux")]
    LocalLinux,
    /// Local macOS host (`utun`/userspace + host `tsnet`).
    #[serde(alias = "local_macos", alias = "native")]
    LocalMacos,
    /// Remote host or cloud VM.
    Remote,
}

impl GatewayPlacement {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::LocalLinux => "local-linux",
            Self::LocalMacos => "local-macos",
            Self::Remote => "remote",
        }
    }
}

/// One typed Split-DNS or route-isolation drift finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsFinding {
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub message: String,
}

/// Result of auditing local Tailscale peer status and Split DNS routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitDnsAudit {
    pub healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_gateway_ip: Option<String>,
    pub active_gateway_online: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<SplitDnsFinding>,
}

/// Live status of the local `sw-vpnd multi` `tsnet` Split-Tunnel Gateway bridge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayBridgeStatus {
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet_ip: Option<String>,
    /// Never serialized into SQLite operations, Views, or MCP output (P0a).
    #[serde(default, skip_serializing)]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Result of testing the configured Tailscale OAuth secret binding against the Tailscale API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTestStatus {
    pub ok: bool,
    pub binding: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_dns_domains: Option<usize>,
}

/// Result of one capability probe returned by `vpn.gateway.verify.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct GatewayCapabilityCheck {
    pub capability: String,
    /// `ok`, `warn`, `fail`, or `skipped`.
    pub state: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// Overall verification report returned by `vpn.gateway.verify.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct GatewayVerifyReport {
    pub ok: bool,
    #[serde(default)]
    pub vantage_point: String,
    #[serde(default)]
    pub checked_at: String,
    /// Control-plane/setup verdict: `ok`, `warn`, or `fail`.
    #[serde(default)]
    pub setup_verdict: String,
    /// Local host OS-resolver & data-plane reachability verdict: `ok`, `degraded`, `fail`, or `unverified`.
    #[serde(default)]
    pub local_reachability: String,
    /// Remote tailnet peer reachability verdict: `ok`, `degraded`, `fail`, or `unverified`.
    #[serde(default)]
    pub peer_reachability: String,
    pub helper_protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<GatewayCapabilityCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

/// Optional probe targets and configured split-DNS domains passed to
/// [`VpnGatewayController::verify_gateway_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayVerifyOptions {
    pub canary_host: Option<String>,
    pub public_control_host: Option<String>,
    pub profile_domains: Vec<String>,
}

/// Optional options when starting or re-authenticating the local `tsgateway` bridge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeSyncOptions {
    pub domains: Vec<String>,
    /// Ephemeral single-use pre-authorized `tag:sw-vpn-gw` auth key (never persisted).
    pub auth_key: Option<String>,
    /// When true, reset tsnet node state before starting so a user-owned node converts to `tag:sw-vpn-gw`.
    pub reauth: bool,
    /// Optional synthetic IPv4 prefix (defaults to `198.18.0.0/20`).
    pub synthetic_prefix: Option<String>,
    /// Optional hostname (defaults to `sw-vpn-gw` or `sw-vpn-gw-<host>`).
    pub hostname: Option<String>,
}

/// Snapshot of host-level Tailscale and gateway state read by the composition root.
#[derive(Debug, Clone, Default)]
pub struct GatewayHostSnapshot {
    pub placement: GatewayPlacement,
    pub active_gateway_ip: Option<String>,
    pub advertised_prefix: Option<String>,
    pub tailscale_status_json: String,
    pub dns_status_text: String,
    pub has_full_tunnel_shadow: bool,
    pub bridge: GatewayBridgeStatus,
    pub owned_domains: BTreeSet<String>,
    pub ledger_seeded: bool,
}

/// Composition-root adapter for reading local Tailscale state, persisting gateway
/// placement, toggling the local `tsgateway` bridge, and managing Tailscale Split DNS
/// with secret-brokered OAuth credentials.
pub trait VpnGatewayController: Send + Sync + fmt::Debug {
    fn read_snapshot(&self) -> EffectFuture<'_, Result<GatewayHostSnapshot, String>>;

    fn persist_placement(
        &self,
        placement: GatewayPlacement,
        target_ip: Option<String>,
    ) -> EffectFuture<'_, Result<(), String>>;

    /// Persists the updated Split-DNS ownership ledger in `gateway.json`.
    fn persist_owned_domains(
        &self,
        _owned: BTreeSet<String>,
        _seeded: bool,
    ) -> EffectFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    /// Reads the authoritative Split-DNS map from the Tailscale v2 API.
    fn read_split_dns_api(
        &self,
        _oauth_client_id: String,
        _oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<BTreeMap<String, Vec<String>>, String>> {
        Box::pin(async { Ok(BTreeMap::new()) })
    }

    /// Briefly polls local `tailscale dns status` after a Split-DNS withdrawal so
    /// the bridge isn't shut down before the tailnet drops the old nameserver routes.
    fn wait_split_dns_withdrawn(&self, _domains: Vec<String>) -> EffectFuture<'_, ()> {
        Box::pin(async {})
    }

    fn patch_split_dns(
        &self,
        oauth_client_id: String,
        oauth_client_secret: String,
        patch: BTreeMap<String, Vec<String>>,
    ) -> EffectFuture<'_, Result<(), String>>;

    /// Starts or stops the local `sw-vpnd multi` `tsnet` gateway bridge for `placement`.
    fn sync_bridge(
        &self,
        _placement: GatewayPlacement,
        _domains: Vec<String>,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        Box::pin(async { Ok(GatewayBridgeStatus::default()) })
    }

    /// Starts or stops the local `tsgateway` bridge with optional ephemeral auth key,
    /// synthetic prefix, hostname, or tagged re-authentication. Defaults to `sync_bridge`.
    fn sync_bridge_with_options(
        &self,
        placement: GatewayPlacement,
        opts: BridgeSyncOptions,
    ) -> EffectFuture<'_, Result<GatewayBridgeStatus, String>> {
        self.sync_bridge(placement, opts.domains)
    }

    /// Mints a short-lived single-use pre-authorized tagged Tailscale auth key (never persisted).
    fn mint_tagged_auth_key(
        &self,
        _oauth_client_id: String,
        _oauth_client_secret: String,
        _tag: String,
    ) -> EffectFuture<'_, Result<String, String>> {
        Box::pin(async { Err("mint_tagged_auth_key not configured on this controller".into()) })
    }

    /// Attempts to auto-approve `prefix` on the gateway device via Tailscale API when the
    /// OAuth client holds `devices:routes` write scope. Returns `Ok(true)` if approved.
    fn try_approve_device_route(
        &self,
        _oauth_client_id: String,
        _oauth_client_secret: String,
        _gateway_ip: String,
        _prefix: String,
    ) -> EffectFuture<'_, Result<bool, String>> {
        Box::pin(async { Ok(false) })
    }

    /// Runs live read-only capability probes (OAuth token, DNS read/write, auth_keys,
    /// devices, route approval, and local helper v2 status) for `vpn.gateway.verify.v1`.
    fn verify_gateway(
        &self,
        _oauth: Option<(String, String)>,
        _tag: String,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        Box::pin(async { Ok(GatewayVerifyReport::default()) })
    }

    /// Runs live read-only capability and OS/data-plane reachability probes for
    /// `vpn.gateway.verify.v1`. Defaults to [`Self::verify_gateway`].
    fn verify_gateway_with_options(
        &self,
        oauth: Option<(String, String)>,
        tag: String,
        _options: GatewayVerifyOptions,
    ) -> EffectFuture<'_, Result<GatewayVerifyReport, String>> {
        self.verify_gateway(oauth, tag)
    }

    /// Exchanges OAuth credentials and reads Split DNS (read-only) to confirm API access.
    /// Returns the number of configured Split DNS domain entries on the tailnet.
    fn test_oauth(
        &self,
        _oauth_client_id: String,
        _oauth_client_secret: String,
    ) -> EffectFuture<'_, Result<usize, String>> {
        Box::pin(async { Ok(0) })
    }
}
