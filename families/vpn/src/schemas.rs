//! Local `JsonSchema` mirror types for shared `sw_vpn_types` vocabulary so
//! `sw-vpn-types` stays free of `sw-verb`/`schemars` while verb schemas remain byte-identical.

use serde::{Deserialize, Serialize};
use sw_verb::schemars::JsonSchema;

/// Where the optional Tailscale Split-Tunnel Gateway runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "kebab-case")]
pub(crate) enum GatewayPlacementSchema {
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

/// Result of one capability probe returned by `vpn.gateway.verify.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct GatewayCapabilityCheckSchema {
    pub(crate) capability: String,
    /// `ok`, `warn`, `fail`, or `skipped`.
    pub(crate) state: String,
    pub(crate) detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fix: Option<String>,
}

/// Overall verification report returned by `vpn.gateway.verify.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct GatewayVerifyReportSchema {
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) vantage_point: String,
    #[serde(default)]
    pub(crate) checked_at: String,
    /// Control-plane/setup verdict: `ok`, `warn`, or `fail`.
    #[serde(default)]
    pub(crate) setup_verdict: String,
    /// Local host OS-resolver & data-plane reachability verdict: `ok`, `degraded`, `fail`, or `unverified`.
    #[serde(default)]
    pub(crate) local_reachability: String,
    /// Remote tailnet peer reachability verdict: `ok`, `degraded`, `fail`, or `unverified`.
    #[serde(default)]
    pub(crate) peer_reachability: String,
    pub(crate) helper_protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) helper_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) gateway_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) advertised_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) capabilities: Vec<GatewayCapabilityCheckSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next_action: Option<String>,
}

/// Schema mirror of [`sw_vpn_types::VpnDriver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "lowercase")]
pub(crate) enum VpnDriverSchema {
    #[default]
    OpenVpn,
    WireGuard,
    Tailscale,
    OpenConnect,
    #[serde(rename = "host-interface")]
    HostInterface,
}

/// How a VPN profile handles two-factor / multi-factor authentication on connect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum VpnMfaModeSchema {
    /// Detect automatically from server challenge or `.ovpn` directives.
    #[default]
    Auto,
    /// No 2FA prompt expected.
    None,
    /// Prompt for an OTP code and append/submit with password.
    OtpPrompt,
    /// OpenVPN static-challenge (`SCRV1`) or dynamic `CRV1` challenge-response.
    StaticChallenge,
}

/// How a VPN profile handles host vs. split-tunnel routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub(crate) enum VpnRoutingModeSchema {
    /// Strip `redirect-gateway` / IPv6 default routes so host routing and Tailscale stay intact.
    #[default]
    #[serde(alias = "split-gateway")]
    SplitGateway,
    /// Add `route-nopull` so zero kernel routes are modified; traffic routes via local proxies/gateway.
    #[serde(alias = "proxy-only")]
    ProxyOnly,
    /// Explicit opt-in preserving server-pushed full-tunnel `redirect-gateway` routes.
    #[serde(alias = "full-tunnel")]
    FullTunnel,
}
