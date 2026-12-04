//! Wire and controller types for the optional Tailscale Split-Tunnel Gateway
//! (`vpn.gateway.reconcile.v1`).

use std::collections::BTreeMap;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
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
