//! Multi-VPN configuration (`vpns:` in `forge.yaml`) with 100% backwards-compatibility
//! for the legacy single-VPN `vpn.placement` key.
//!
//! Each named profile selects a driver (`openvpn`, `wireguard`, `tailscale`, `openconnect`),
//! placement (`userspace`, `native`, `remote`, `local`), domains, CIDRs, and optional
//! per-VPN proxy listeners. Multiple profiles may share overlapping private CIDRs (such as
//! two `10.0.0.0/8` corporate networks) because userspace stacks isolate each tunnel.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ConfigError;

/// Where the optional Tailscale Split-Tunnel Gateway runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VpnGatewayPlacement {
    /// No Tailscale Split-Tunnel Gateway active (default — 100% opt-in).
    #[default]
    #[serde(alias = "none")]
    Off,
    /// Run the split-tunnel gateway locally on Linux (isolated `netns` + host `tsnet`).
    #[serde(alias = "local_linux")]
    LocalLinux,
    /// Run the split-tunnel gateway locally on macOS (`utun`/userspace + host `tsnet`).
    #[serde(alias = "local_macos", alias = "native")]
    LocalMacos,
    /// Run the split-tunnel gateway on a remote host or cloud VM.
    Remote,
}

impl VpnGatewayPlacement {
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

/// Optional Tailscale Split-Tunnel Gateway configuration under `vpn.gateway`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnGatewayConfig {
    /// Where the split-tunnel gateway runs (`off` default, `local-linux`, `local-macos`, or `remote`).
    #[serde(default)]
    pub placement: VpnGatewayPlacement,
    /// Optional tailnet hostname for the gateway node (default `sw-vpn-gw`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Optional VPN profile ID backing the gateway (empty = route across all active profiles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional named secret binding for Tailscale OAuth DNS reconciliation (e.g. `tailscale-dns-oauth`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_oauth_binding: Option<String>,
    /// Local Linux isolation preference (`netns` default, `fwmark`, or `host`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<String>,
}

/// Synthetic address pool tuning under `vpn.pool`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPool {
    /// `lru` (default) or `none`.
    #[serde(default)]
    pub eviction: String,
    /// Pool utilization warning threshold in percent (1..=100; default 80).
    #[serde(default)]
    pub warn_percent: Option<u8>,
}

/// The CLI's `vpn` section: mode, placement, remote gateway target, guard scope,
/// synthetic prefix, pool tuning, tailnet sharing and external probe targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vpn {
    /// `none`, `external`, or `managed`. Omitted implies `managed` when `placement` is set,
    /// and `none` otherwise.
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub placement: Option<String>,
    /// Remote cloud gateway Tailscale DNS name (legacy alias for `remote_target`).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub remote_target: Option<String>,
    #[serde(default)]
    pub synthetic_prefix: Option<String>,
    #[serde(default)]
    pub guards: Option<String>,
    #[serde(default)]
    pub rules_file: Option<String>,
    #[serde(default)]
    pub pool: Option<VpnPool>,
    #[serde(default)]
    pub probe_targets: Vec<String>,
    /// Whether the native gateway joins Tailscale via tsnet (default `true`; `false` enables local-only mode).
    #[serde(default)]
    pub tailnet_share: Option<bool>,
    /// Local loopback DNS listen address when `tailnet_share: false` (default `127.0.0.1:5353`).
    #[serde(default)]
    pub local_dns_addr: Option<String>,
    /// Optional anywhere-deployable Tailscale Split-Tunnel Gateway configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<VpnGatewayConfig>,
}

impl Vpn {
    /// Effective VPN mode: explicit `vpn.mode`, or `managed` when legacy `vpn.placement`
    /// is set, or `none` when neither is configured.
    pub fn effective_mode(&self) -> &str {
        if let Some(mode) = self
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return mode;
        }
        if self
            .placement
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            return "managed";
        }
        "none"
    }

    /// Effective resolver guard scope: `strict-only` (default), `all`, or `off`.
    pub fn effective_guards(&self) -> &str {
        self.guards
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("strict-only")
    }

    /// Effective tailnet sharing setting for native mode (`true` by default).
    pub fn effective_tailnet_share(&self) -> bool {
        self.tailnet_share.unwrap_or(true)
    }
}

/// Whether `raw` is a canonical IPv4 network of /16 to /24 inside 198.18.0.0/15, the range
/// the synthetic pool draws from. The CLI holds the same rule (`validSyntheticPrefix` in
/// `clients/cli/pkg/config/validate.go`), so both readers of the file agree.
fn valid_synthetic_prefix(raw: &str) -> bool {
    let Some(cidr) = parse_cidr(raw) else {
        return false;
    };
    let pool = Cidr {
        addr: u128::from(u32::from(Ipv4Addr::new(198, 18, 0, 0))),
        len: 15,
        width: 32,
    };
    cidr.width == 32
        && (16..=24).contains(&cidr.len)
        && cidr.addr.trailing_zeros() >= u32::from(32 - cidr.len)
        && cidrs_overlap(cidr, pool)
}

fn valid_host_port(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some((host, port)) = trimmed.rsplit_once(':') else {
        return false;
    };
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return false;
    }
    port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Validates the single-VPN `vpn:` configuration section.
pub(crate) fn validate_vpn(vpn: &Vpn) -> Result<(), ConfigError> {
    if let Some(mode) = vpn.mode.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && !matches!(mode, "none" | "external" | "managed")
    {
        return Err(ConfigError::validation(format!(
            "vpn.mode: unknown mode {mode:?} (use none, external, or managed)"
        )));
    }
    if let Some(guards) = vpn
        .guards
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !matches!(guards, "strict-only" | "all" | "off")
    {
        return Err(ConfigError::validation(format!(
            "vpn.guards: unknown scope {guards:?} (use strict-only, all, or off)"
        )));
    }
    if let Some(prefix) = vpn
        .synthetic_prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !valid_synthetic_prefix(prefix)
    {
        return Err(ConfigError::validation(format!(
            "vpn.synthetic_prefix: {prefix:?} must be a canonical /16 to /24 inside 198.18.0.0/15"
        )));
    }
    if let Some(pool) = &vpn.pool {
        let eviction = pool.eviction.trim();
        if !eviction.is_empty() && !matches!(eviction, "lru" | "none") {
            return Err(ConfigError::validation(format!(
                "vpn.pool.eviction: unknown policy {eviction:?} (use lru or none)"
            )));
        }
        if let Some(pct) = pool.warn_percent
            && !(1..=100).contains(&pct)
        {
            return Err(ConfigError::validation(format!(
                "vpn.pool.warn_percent: {pct} must be between 1 and 100"
            )));
        }
    }
    for target in &vpn.probe_targets {
        if !valid_host_port(target) {
            return Err(ConfigError::validation(format!(
                "vpn.probe_targets: invalid host:port target {target:?}"
            )));
        }
    }
    if let Some(gw) = &vpn.gateway {
        if let Some(binding) = gw
            .tailscale_oauth_binding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !crate::secrets::valid_secret_binding_name(binding)
        {
            return Err(ConfigError::validation(format!(
                "vpn.gateway.tailscale_oauth_binding: invalid secret binding name {binding:?}"
            )));
        }
        if let Some(iso) = gw
            .isolation
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !matches!(iso, "netns" | "fwmark" | "host")
        {
            return Err(ConfigError::validation(format!(
                "vpn.gateway.isolation: unknown mode {iso:?} (use netns, fwmark, or host)"
            )));
        }
    }
    Ok(())
}

/// Supported VPN tunnel drivers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnDriver {
    #[default]
    OpenVpn,
    WireGuard,
    Tailscale,
    OpenConnect,
    #[serde(rename = "host-interface")]
    HostInterface,
}

impl VpnDriver {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenVpn => "openvpn",
            Self::WireGuard => "wireguard",
            Self::Tailscale => "tailscale",
            Self::OpenConnect => "openconnect",
            Self::HostInterface => "host-interface",
        }
    }

    /// Default placement for a driver when `placement` is omitted in `forge.yaml`.
    pub fn default_placement(self) -> &'static str {
        match self {
            Self::OpenVpn => "remote",
            Self::WireGuard | Self::Tailscale | Self::OpenConnect | Self::HostInterface => {
                "userspace"
            }
        }
    }
}

/// How a VPN profile manages host vs. isolated routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnRoutingMode {
    /// Strip server-pushed `redirect-gateway` / IPv6 default routes so host routing and
    /// Tailscale are never hijacked; route only split domains and CIDRs.
    #[default]
    #[serde(alias = "split-gateway")]
    SplitGateway,
    /// Ignore all server-pushed routes (`route-nopull`) and expose access through local
    /// proxy or isolated gateway listeners only.
    #[serde(alias = "proxy-only")]
    ProxyOnly,
    /// Explicit opt-in preserving server-pushed `redirect-gateway` full-tunnel routes.
    #[serde(alias = "full-tunnel")]
    FullTunnel,
}

impl VpnRoutingMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SplitGateway => "split_gateway",
            Self::ProxyOnly => "proxy_only",
            Self::FullTunnel => "full_tunnel",
        }
    }
}

fn default_enabled() -> bool {
    true
}

/// One named VPN profile in `forge.yaml`'s `vpns:` mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnProfile {
    #[serde(default)]
    pub driver: VpnDriver,
    /// `remote`, `native`, `local`, or `userspace`. Defaults by driver when omitted.
    #[serde(default)]
    pub placement: Option<String>,
    /// Remote gateway host, Tailscale hostname, or OpenConnect server/proxy endpoint.
    #[serde(default)]
    pub target: Option<String>,
    /// Path to a driver config file (e.g. `wg0.conf`, `client.ovpn`, `settings.json`).
    #[serde(default)]
    pub config_file: Option<String>,
    /// OpenConnect protocol (`anyconnect`, `gp`, `nc`, `fortinet`, `pulse`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Host vs. split routing mode (`split_gateway` default, `proxy_only`, or `full_tunnel`).
    #[serde(default)]
    pub routing_mode: VpnRoutingMode,
    /// Optional named secret binding (`kind = "otp"`) resolved automatically on 2FA challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_binding: Option<String>,
    /// Optional named secret binding resolved dynamically for VPN password auth (never persisted in `auth.json`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_binding: Option<String>,
    /// Optional explicit path override for the `openvpn` / `sw-openvpn` executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn_binary: Option<String>,
    /// Private domain suffixes routed through this VPN (simultaneously with other VPNs).
    #[serde(default)]
    pub domains: Vec<String>,
    /// CIDR prefixes routed through this VPN (may overlap other isolated userspace VPNs).
    #[serde(default)]
    pub routes: Vec<String>,
    /// Tunnel DNS server IPs.
    #[serde(default)]
    pub dns: Vec<String>,
    /// Optional synthetic IPv4/IPv6 prefix assigned to this VPN (must be unique per VPN).
    #[serde(default)]
    pub synthetic_prefix: Option<String>,
    /// Optional dedicated loopback SOCKS5 listen address pinned to this VPN.
    #[serde(default)]
    pub socks_listen: Option<String>,
    /// Optional dedicated loopback HTTP CONNECT listen address pinned to this VPN.
    #[serde(default)]
    pub http_listen: Option<String>,
    /// Routing tie-break priority when two active VPNs match equally specific CIDRs/domains.
    #[serde(default)]
    pub priority: i32,
    /// Whether this profile starts automatically with the multi-VPN manager.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl Default for VpnProfile {
    fn default() -> Self {
        Self {
            driver: VpnDriver::OpenVpn,
            placement: None,
            target: None,
            config_file: None,
            protocol: None,
            routing_mode: VpnRoutingMode::SplitGateway,
            otp_binding: None,
            password_binding: None,
            openvpn_binary: None,
            domains: Vec::new(),
            routes: Vec::new(),
            dns: Vec::new(),
            synthetic_prefix: None,
            socks_listen: None,
            http_listen: None,
            priority: 0,
            enabled: true,
        }
    }
}

impl VpnProfile {
    /// Effective placement string for this profile.
    pub fn effective_placement(&self) -> &str {
        self.placement
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.driver.default_placement())
    }
}

/// Default profile ID synthesized when only legacy `vpn.placement` is configured.
pub const DEFAULT_VPN_ID: &str = "work";

fn valid_vpn_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=32).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Parses the top-level `vpns:` mapping from `forge.yaml` (if present).
pub(crate) fn parse_vpns(
    path: &Path,
    document: &Value,
) -> Result<BTreeMap<String, VpnProfile>, ConfigError> {
    let Some(section) = document.get("vpns").filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: vpns must be a mapping of profile name to settings",
            path.display()
        )));
    };
    let mut out = BTreeMap::new();
    for (name, value) in members {
        if !valid_vpn_id(name) {
            return Err(ConfigError::validation(format!(
                "{}: vpns.{name}: invalid VPN name (must match [a-z0-9][a-z0-9-]{{0,31}})",
                path.display()
            )));
        }
        let profile: VpnProfile = serde_json::from_value(value.clone()).map_err(|e| {
            ConfigError::validation(format!("{}: vpns.{name}: {e}", path.display()))
        })?;
        out.insert(name.clone(), profile);
    }
    Ok(out)
}

/// An IPv4 or IPv6 CIDR: the address as written, its prefix length and the family's width.
#[derive(Clone, Copy)]
struct Cidr {
    addr: u128,
    len: u8,
    width: u8,
}

fn parse_cidr(raw: &str) -> Option<Cidr> {
    let (addr, bits) = raw.trim().split_once('/')?;
    let (addr, width) = match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32),
        IpAddr::V6(ip) => (u128::from(ip), 128),
    };
    // Digits alone: `u8`'s parser would also take a sign.
    if !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len: u8 = bits.parse().ok()?;
    (len <= width).then_some(Cidr { addr, len, width })
}

/// Whether two CIDRs of one family share an address. An IPv4 and an IPv6 CIDR never do.
fn cidrs_overlap(a: Cidr, b: Cidr) -> bool {
    let host_bits = u32::from(a.width - a.len.min(b.len));
    a.width == b.width && (a.addr ^ b.addr).checked_shr(host_bits).unwrap_or(0) == 0
}

struct OwnedPrefix {
    id: String,
    raw: String,
    cidr: Cidr,
}

/// Validates every configured VPN profile (placements, non-overlapping synthetic
/// prefixes, disjoint domains, and unique proxy listen addresses).
pub(crate) fn validate_vpns(vpns: &BTreeMap<String, VpnProfile>) -> Result<(), ConfigError> {
    let mut prefixes: Vec<OwnedPrefix> = Vec::new();
    let mut domains: BTreeMap<String, String> = BTreeMap::new();
    let mut socks = BTreeSet::new();
    let mut http = BTreeSet::new();
    for (id, p) in vpns {
        if !valid_vpn_id(id) {
            return Err(ConfigError::validation(format!(
                "vpns.{id}: invalid VPN name"
            )));
        }
        let placement = p.effective_placement();
        if !matches!(placement, "remote" | "native" | "local" | "userspace") {
            return Err(ConfigError::validation(format!(
                "vpns.{id}.placement: unknown placement {placement:?} (use remote, native, local, or userspace)"
            )));
        }
        if let Some(pref) = p
            .synthetic_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(parsed) = parse_cidr(pref) else {
                return Err(ConfigError::validation(format!(
                    "vpns.{id}.synthetic_prefix: invalid CIDR {pref:?}"
                )));
            };
            for other in &prefixes {
                if cidrs_overlap(parsed, other.cidr) {
                    return Err(ConfigError::validation(format!(
                        "vpns.{id}.synthetic_prefix {pref:?} overlaps vpns.{} ({:?})",
                        other.id, other.raw
                    )));
                }
            }
            prefixes.push(OwnedPrefix {
                id: id.clone(),
                raw: pref.to_owned(),
                cidr: parsed,
            });
        }
        for raw_domain in &p.domains {
            let d = raw_domain.trim().trim_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                continue;
            }
            if let Some(other_id) = domains.insert(d.clone(), id.clone()) {
                return Err(ConfigError::validation(format!(
                    "vpns.{id}.domains entry {d:?} collides with vpns.{other_id}"
                )));
            }
        }
        if let Some(addr) = p.socks_listen.as_deref().filter(|s| !s.is_empty())
            && !socks.insert(addr.to_owned())
        {
            return Err(ConfigError::validation(format!(
                "vpns.{id}.socks_listen {addr:?} collides with another VPN profile"
            )));
        }
        if let Some(addr) = p.http_listen.as_deref().filter(|s| !s.is_empty())
            && !http.insert(addr.to_owned())
        {
            return Err(ConfigError::validation(format!(
                "vpns.{id}.http_listen {addr:?} collides with another VPN profile"
            )));
        }
        for (field, binding) in [
            ("otp_binding", p.otp_binding.as_deref()),
            ("password_binding", p.password_binding.as_deref()),
        ] {
            if let Some(name) = binding.map(str::trim).filter(|s| !s.is_empty())
                && !crate::secrets::valid_secret_binding_name(name)
            {
                return Err(ConfigError::validation(format!(
                    "vpns.{id}.{field}: invalid secret binding name {name:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Returns the resolved map of named VPN profiles, synthesizing a backwards-compatible
/// `work` profile from legacy `vpn.placement` when `vpns:` is empty.
pub(crate) fn resolved_vpns(
    legacy: &Vpn,
    vpns: &BTreeMap<String, VpnProfile>,
) -> BTreeMap<String, VpnProfile> {
    if !vpns.is_empty() {
        return vpns.clone();
    }
    let mut map = BTreeMap::new();
    map.insert(
        DEFAULT_VPN_ID.into(),
        VpnProfile {
            driver: VpnDriver::OpenVpn,
            placement: legacy.placement.clone(),
            target: legacy.target.clone(),
            ..VpnProfile::default()
        },
    );
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_simultaneous_vpns_with_overlapping_routes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            r#"
vpns:
  work:
    driver: openvpn
    placement: native
    domains: [corp-a.internal]
    routes: [10.0.0.0/8]
    synthetic_prefix: 198.19.1.0/24
    socks_listen: 127.0.0.1:1081
  client-b:
    driver: wireguard
    config_file: /tmp/client-b.conf
    domains: [corp-b.internal]
    routes: [10.0.0.0/8]
    synthetic_prefix: 198.19.2.0/24
    socks_listen: 127.0.0.1:1082
  lab-ts:
    driver: tailscale
    target: forge-lab
    domains: [lab.ts.net]
"#,
        )
        .expect("write");
        let cfg = crate::load(&path).expect("load");
        cfg.validate().expect("valid");
        let resolved = cfg.resolved_vpns();
        assert_eq!(resolved.len(), 3);
        assert_eq!(resolved["work"].driver, VpnDriver::OpenVpn);
        assert_eq!(resolved["client-b"].driver, VpnDriver::WireGuard);
        assert_eq!(resolved["client-b"].effective_placement(), "userspace");
        assert_eq!(resolved["lab-ts"].driver, VpnDriver::Tailscale);
    }

    #[test]
    fn rejects_colliding_synthetic_prefixes_or_socks_ports() {
        let mut vpns = BTreeMap::new();
        vpns.insert(
            "a".into(),
            VpnProfile {
                driver: VpnDriver::WireGuard,
                synthetic_prefix: Some("198.19.1.0/24".into()),
                ..VpnProfile::default()
            },
        );
        vpns.insert(
            "b".into(),
            VpnProfile {
                driver: VpnDriver::WireGuard,
                synthetic_prefix: Some("198.19.1.0/24".into()),
                ..VpnProfile::default()
            },
        );
        assert!(validate_vpns(&vpns).is_err());
    }

    #[test]
    fn vpn_mode_defaults_to_none_or_managed_for_legacy_placement() {
        let dir = tempfile::tempdir().expect("tempdir");

        let empty_path = dir.path().join("empty.yaml");
        std::fs::write(&empty_path, "backend: apple\n").expect("write");
        let empty_cfg = crate::load(&empty_path).expect("load");
        empty_cfg.validate().expect("valid");
        assert_eq!(empty_cfg.vpn.effective_mode(), "none");
        assert_eq!(empty_cfg.vpn.effective_guards(), "strict-only");

        let legacy_path = dir.path().join("legacy.yaml");
        std::fs::write(&legacy_path, "vpn:\n  placement: native\n").expect("write");
        let legacy_cfg = crate::load(&legacy_path).expect("load");
        legacy_cfg.validate().expect("valid");
        assert_eq!(legacy_cfg.vpn.effective_mode(), "managed");

        let ext_path = dir.path().join("external.yaml");
        std::fs::write(
            &ext_path,
            r#"
vpn:
  mode: external
  guards: off
  synthetic_prefix: 198.19.0.0/16
  remote_target: gw.example.ts.net
  rules_file: /tmp/rules.yaml
  pool:
    eviction: lru
    warn_percent: 85
  probe_targets:
    - db.internal:5432
    - git.internal:443
"#,
        )
        .expect("write");
        let ext_cfg = crate::load(&ext_path).expect("load");
        ext_cfg.validate().expect("valid");
        assert_eq!(ext_cfg.vpn.effective_mode(), "external");
        assert_eq!(ext_cfg.vpn.effective_guards(), "off");
        assert_eq!(
            ext_cfg.vpn.remote_target.as_deref(),
            Some("gw.example.ts.net")
        );
        assert_eq!(
            ext_cfg.vpn.synthetic_prefix.as_deref(),
            Some("198.19.0.0/16")
        );
        assert_eq!(ext_cfg.vpn.rules_file.as_deref(), Some("/tmp/rules.yaml"));
        assert_eq!(
            ext_cfg.vpn.pool.as_ref().and_then(|p| p.warn_percent),
            Some(85)
        );
        assert_eq!(
            ext_cfg.vpn.probe_targets,
            vec!["db.internal:5432", "git.internal:443"]
        );
    }

    #[test]
    fn rejects_invalid_vpn_mode_guards_prefix_pool_and_probe_targets() {
        let cases = [
            Vpn {
                mode: Some("magic".into()),
                ..Vpn::default()
            },
            Vpn {
                guards: Some("always".into()),
                ..Vpn::default()
            },
            Vpn {
                synthetic_prefix: Some("198.19.0.0/32".into()),
                ..Vpn::default()
            },
            Vpn {
                pool: Some(crate::VpnPool {
                    eviction: "random".into(),
                    warn_percent: Some(80),
                }),
                ..Vpn::default()
            },
            // `error` was never a policy the CLI or the runtime knew.
            Vpn {
                pool: Some(crate::VpnPool {
                    eviction: "error".into(),
                    warn_percent: None,
                }),
                ..Vpn::default()
            },
            Vpn {
                pool: Some(crate::VpnPool {
                    eviction: "lru".into(),
                    warn_percent: Some(0),
                }),
                ..Vpn::default()
            },
            Vpn {
                probe_targets: vec!["missing-port".into()],
                ..Vpn::default()
            },
        ];
        for bad in &cases {
            assert!(validate_vpn(bad).is_err(), "expected error for {bad:?}");
        }
    }

    /// The CLI refuses each of these (`validSyntheticPrefix`); the daemon's reader took any
    /// IPv4 CIDR of /8 to /30, host bits and all.
    #[test]
    fn synthetic_prefix_is_a_canonical_16_to_24_inside_the_benchmarking_range() {
        let with = |prefix: &str| Vpn {
            synthetic_prefix: Some(prefix.into()),
            ..Vpn::default()
        };
        for good in [
            "198.18.0.0/16",
            "198.19.0.0/16",
            "198.19.255.0/24",
            "198.18.128.0/17",
        ] {
            validate_vpn(&with(good)).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        for bad in [
            "10.0.0.0/16",    // outside 198.18.0.0/15
            "198.20.0.0/16",  // just past it
            "198.18.0.0/15",  // too wide
            "198.18.0.0/25",  // too narrow
            "198.19.1.1/24",  // host bits set
            "198.19.0.0/+16", // not a prefix length
            "198.19.0.0",     // no length
            "2001:db8::/32",  // not IPv4
            "::/0",
        ] {
            assert!(validate_vpn(&with(bad)).is_err(), "accepted {bad}");
        }
        let none = Vpn {
            pool: Some(crate::VpnPool {
                eviction: "none".into(),
                warn_percent: None,
            }),
            ..Vpn::default()
        };
        validate_vpn(&none).expect("`none` is the CLI's other eviction policy");
    }

    /// A prefix that did not parse as IPv4 was kept as text and compared by string, so a
    /// malformed one passed and two overlapping IPv6 prefixes were never seen to overlap.
    #[test]
    fn profile_prefixes_must_parse_and_ipv6_overlaps_are_refused() {
        let profiles = |prefixes: &[&str]| -> BTreeMap<String, VpnProfile> {
            prefixes
                .iter()
                .enumerate()
                .map(|(i, prefix)| {
                    let profile = VpnProfile {
                        driver: VpnDriver::WireGuard,
                        synthetic_prefix: Some((*prefix).into()),
                        ..VpnProfile::default()
                    };
                    (format!("vpn-{i}"), profile)
                })
                .collect()
        };
        for malformed in [
            "not-a-cidr",
            "198.19.1.0",
            "198.19.1.0/33",
            "fd00::/129",
            "fd00::/x",
        ] {
            let err = validate_vpns(&profiles(&[malformed])).expect_err(malformed);
            assert!(
                err.to_string().contains("invalid CIDR"),
                "{malformed}: {err}"
            );
        }
        for overlapping in [
            ["fd00:1::/32", "fd00:1:2::/48"],
            ["fd00:1:2::/48", "fd00:1::/32"],
            ["fd00::/64", "fd00::/64"],
            ["::/0", "fd00::/8"],
            ["198.19.0.0/16", "198.19.1.0/24"],
        ] {
            let err = validate_vpns(&profiles(&overlapping)).expect_err("overlap");
            assert!(
                err.to_string().contains("overlaps"),
                "{overlapping:?}: {err}"
            );
        }
        for disjoint in [
            ["fd00:1::/48", "fd00:2::/48"],
            // One family never overlaps the other, whatever the bits.
            ["0.0.0.0/8", "::/8"],
            ["198.19.1.0/24", "198.19.2.0/24"],
        ] {
            validate_vpns(&profiles(&disjoint)).unwrap_or_else(|e| panic!("{disjoint:?}: {e}"));
        }
    }

    #[test]
    fn parses_host_interface_driver_and_rejects_overlapping_cidrs_or_domains() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            r#"
vpns:
  corp-gui:
    driver: host-interface
    target: utun4
    domains: [corp.internal]
    synthetic_prefix: 198.19.1.0/24
  client-b:
    driver: wireguard
    domains: [partner.internal]
    synthetic_prefix: 198.19.2.0/24
"#,
        )
        .expect("write");
        let cfg = crate::load(&path).expect("load");
        cfg.validate().expect("valid");
        assert_eq!(cfg.vpns["corp-gui"].driver, VpnDriver::HostInterface);
        assert_eq!(cfg.vpns["corp-gui"].effective_placement(), "userspace");

        let mut overlap = BTreeMap::new();
        overlap.insert(
            "a".into(),
            VpnProfile {
                synthetic_prefix: Some("198.19.0.0/16".into()),
                ..VpnProfile::default()
            },
        );
        overlap.insert(
            "b".into(),
            VpnProfile {
                synthetic_prefix: Some("198.19.1.0/24".into()),
                ..VpnProfile::default()
            },
        );
        assert!(validate_vpns(&overlap).is_err());

        let mut dup_domain = BTreeMap::new();
        dup_domain.insert(
            "a".into(),
            VpnProfile {
                domains: vec!["shared.internal".into()],
                ..VpnProfile::default()
            },
        );
        dup_domain.insert(
            "b".into(),
            VpnProfile {
                domains: vec!["SHARED.INTERNAL.".into()],
                ..VpnProfile::default()
            },
        );
        assert!(validate_vpns(&dup_domain).is_err());
    }

    #[test]
    fn parses_routing_mode_and_validates_secret_bindings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
[vpns.work]
driver = "openvpn"
routing_mode = "proxy_only"
otp_binding = "work-vpn-otp"
password_binding = "work-vpn-pw"
openvpn_binary = "/usr/local/libexec/sw-vpn/sw-openvpn"
"#,
        )
        .expect("write");
        let cfg = crate::load(&path).expect("load");
        cfg.validate().expect("valid");
        let work = &cfg.vpns["work"];
        assert_eq!(work.routing_mode, VpnRoutingMode::ProxyOnly);
        assert_eq!(work.otp_binding.as_deref(), Some("work-vpn-otp"));
        assert_eq!(work.password_binding.as_deref(), Some("work-vpn-pw"));

        let mut bad = BTreeMap::new();
        bad.insert(
            "work".into(),
            VpnProfile {
                otp_binding: Some("../escape".into()),
                ..VpnProfile::default()
            },
        );
        assert!(validate_vpns(&bad).is_err());
    }
}
