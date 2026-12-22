//! Pure domain types, `.ovpn` / WireGuard `.conf` config parsers, and composition-root
//! [`VpnProfileStore`] trait for user-managed multi-VPN profiles (OpenVPN, WireGuard,
//! OpenConnect, Tailscale, and host-interface).
//!
//! Secrets (passwords, private keys, passphrases, and raw `.ovpn`/`.conf` payloads) are
//! passed straight to the composition root's `0600` store and NEVER echoed in Views,
//! journal metadata, or debug formatting.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel_types::EffectFuture;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;

use crate::profiles::{LiveProfileStatus, VpnDriver};

pub use crate::cidr::{
    CidrPrefix, normalize_cidr_or_host_route, validate_routes, validate_synthetic_prefix,
};

/// How a VPN profile handles two-factor / multi-factor authentication on connect.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum VpnMfaMode {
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

impl VpnMfaMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::OtpPrompt => "otp_prompt",
            Self::StaticChallenge => "static_challenge",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Self::None,
            "otp_prompt" | "otp" => Self::OtpPrompt,
            "static_challenge" | "challenge" | "crv1" => Self::StaticChallenge,
            _ => Self::Auto,
        }
    }
}

/// How a VPN profile handles host vs. split-tunnel routing.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    sw_verb::schemars::JsonSchema,
)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum VpnRoutingMode {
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

impl VpnRoutingMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SplitGateway => "split_gateway",
            Self::ProxyOnly => "proxy_only",
            Self::FullTunnel => "full_tunnel",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proxy_only" | "proxy-only" => Self::ProxyOnly,
            "full_tunnel" | "full-tunnel" => Self::FullTunnel,
            _ => Self::SplitGateway,
        }
    }
}

/// Non-secret metadata extracted from a `.ovpn` or WireGuard `.conf` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedVpnConfig {
    pub remote: Option<String>,
    pub protocol: Option<String>,
    pub domains: Vec<String>,
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub has_auth_user_pass: bool,
    pub has_static_challenge: bool,
    pub has_inline_certs: bool,
}

/// Parses an OpenVPN `.ovpn` configuration for display metadata and 2FA hints without
/// storing or returning any embedded private key or certificate bytes.
#[must_use]
pub fn parse_ovpn_config(content: &str) -> ParsedVpnConfig {
    let mut out = ParsedVpnConfig::default();
    let mut in_block = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('<') && !line.starts_with("</") {
            let lower = line.to_ascii_lowercase();
            if lower == "<ca>"
                || lower == "<cert>"
                || lower == "<key>"
                || lower == "<tls-auth>"
                || lower == "<tls-crypt>"
                || lower == "<tls-crypt-v2>"
            {
                out.has_inline_certs = true;
            }
            in_block = true;
            continue;
        }
        if line.starts_with("</") {
            in_block = false;
            continue;
        }
        if in_block {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(first) = tokens.first() else {
            continue;
        };
        match first.to_ascii_lowercase().as_str() {
            "remote" if tokens.len() >= 2 && out.remote.is_none() => {
                let host = tokens[1];
                let remote = if let Some(port) = tokens.get(2) {
                    format!("{host}:{port}")
                } else {
                    host.to_owned()
                };
                out.remote = Some(remote);
                if let Some(proto) = tokens.get(3)
                    && out.protocol.is_none()
                {
                    out.protocol = Some((*proto).to_ascii_lowercase());
                }
            }
            "proto" if tokens.len() >= 2 && out.protocol.is_none() => {
                out.protocol = Some(tokens[1].to_ascii_lowercase());
            }
            "auth-user-pass" => {
                out.has_auth_user_pass = true;
            }
            "static-challenge" => {
                out.has_static_challenge = true;
            }
            "dhcp-option" if tokens.len() >= 3 => match tokens[1].to_ascii_uppercase().as_str() {
                "DNS" => push_unique(&mut out.dns, tokens[2]),
                "DOMAIN" | "DOMAIN-SEARCH" => {
                    push_unique(&mut out.domains, tokens[2].trim_matches('"'));
                }
                _ => {}
            },
            "tun-mtu" if tokens.len() >= 2 => {
                if let Ok(m) = tokens[1].parse::<u16>() {
                    out.mtu = Some(m);
                }
            }
            "route" if tokens.len() >= 2 => {
                if let Some(cidr) = ovpn_route_to_cidr(tokens[1], tokens.get(2).copied()) {
                    push_unique(&mut out.routes, &cidr);
                }
            }
            _ => {}
        }
    }
    out
}

/// Parses a WireGuard `.conf` file for endpoint, allowed CIDRs, DNS, search domains, and MTU hints.
#[must_use]
pub fn parse_wireguard_config(content: &str) -> ParsedVpnConfig {
    let mut out = ParsedVpnConfig::default();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "endpoint" if !val.is_empty() && out.remote.is_none() => {
                out.remote = Some(val.to_owned());
            }
            "dns" => {
                for item in val.split(',') {
                    let cleaned = item.trim();
                    if cleaned.is_empty() {
                        continue;
                    }
                    if cleaned.parse::<std::net::IpAddr>().is_ok() {
                        push_unique(&mut out.dns, cleaned);
                    } else {
                        let domain = cleaned.trim_start_matches('~').trim_end_matches('.');
                        if !domain.is_empty() {
                            push_unique(&mut out.domains, domain);
                        }
                    }
                }
            }
            "allowedips" => {
                for item in val.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() && trimmed != "0.0.0.0/0" && trimmed != "::/0" {
                        let normalized = normalize_cidr_or_host_route(trimmed)
                            .unwrap_or_else(|_| trimmed.to_owned());
                        push_unique(&mut out.routes, &normalized);
                    }
                }
            }
            "mtu" => {
                if let Ok(m) = val.parse::<u16>() {
                    out.mtu = Some(m);
                }
            }
            _ => {}
        }
    }
    out
}

fn push_unique(dst: &mut Vec<String>, raw: &str) {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return;
    }
    if !dst
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(cleaned))
    {
        dst.push(cleaned.to_owned());
    }
}

fn ovpn_route_to_cidr(network: &str, mask: Option<&str>) -> Option<String> {
    if network.contains('/') {
        return Some(network.to_owned());
    }
    let ip: std::net::Ipv4Addr = network.parse().ok()?;
    let prefix = match mask {
        Some(m) => {
            let mask_ip: std::net::Ipv4Addr = m.parse().ok()?;
            u32::from(mask_ip).count_ones()
        }
        None => 32,
    };
    Some(format!("{ip}/{prefix}"))
}

/// Validates a VPN profile ID against `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn validate_profile_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.is_empty() || id.len() > 32 {
        return Err("VPN profile id must be 1..=32 lowercase letters, digits, or hyphens".into());
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid VPN profile id {id:?}: must start with a lowercase letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(format!(
            "invalid VPN profile id {id:?}: use only lowercase letters, digits, and hyphens"
        ));
    }
    Ok(id)
}

/// Validates a named secret binding reference (`^[a-z0-9][a-z0-9._-]{0,63}$`).
pub fn validate_binding_name(raw: &str) -> Result<String, String> {
    let name = raw.trim().to_owned();
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || name.contains("..") {
        return Err(format!(
            "invalid secret binding name {name:?}: use 1..=64 lowercase letters, digits, '-', '_' or '.'"
        ));
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_' | b'.')
        })
    {
        return Err(format!(
            "invalid secret binding name {name:?}: must start with lowercase letter or digit and use only [a-z0-9._-]"
        ));
    }
    Ok(name)
}

/// Wire-safe summary of one managed VPN profile folded into `sw://views/vpn`.
///
/// Never carries raw passwords, private keys, or `.ovpn`/`.conf` bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProfileRow {
    pub id: String,
    pub driver: VpnDriver,
    pub placement: String,
    pub default: bool,
    pub state: String,
    pub switched_off: bool,
    pub enabled: bool,
    #[serde(default)]
    pub routing_mode: VpnRoutingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_addr: Option<String>,
    #[serde(default)]
    pub mfa_mode: VpnMfaMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_binding: Option<String>,
    #[serde(default)]
    pub has_config_file: bool,
    #[serde(default)]
    pub has_credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_routing_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_routing_problem: Option<String>,
    /// What an unfinished connection attempt is doing now: one of [`phase`]'s names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    /// When it started doing that (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_since: Option<String>,
    /// Machine-readable cause behind `problem`, when the VPN engine named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem_code: Option<String>,
    /// What to do about `problem`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

/// The steps a connection attempt reports in [`StoredProfileRow::phase`]. The VPN engine reports the
/// network steps; `swd` adds the ones it performs itself, which the engine cannot see.
pub mod phase {
    /// Reading the saved password from the password manager.
    pub const GETTING_PASSWORD: &str = "getting_password";
    /// Reading the one-time code from the password manager.
    pub const GETTING_CODE: &str = "getting_code";
    /// The current code was already used, so waiting for the next one.
    pub const WAITING_FOR_NEW_CODE: &str = "waiting_for_new_code";
    /// Handing the attempt to the VPN engine.
    pub const STARTING: &str = "starting";
}

impl StoredProfileRow {
    /// Wraps this profile as a `sw://views/vpn` fold row keyed by `kind: "profile:<id>"`.
    #[must_use]
    pub fn to_view_row(&self) -> Value {
        json!({
            "kind": format!("profile:{}", self.id),
            "profile": self,
        })
    }
}

/// Request passed to [`VpnProfileStore::upsert`]. Redacts secrets in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileUpsertRequest {
    pub id: String,
    pub driver: Option<VpnDriver>,
    pub config_content: Option<String>,
    pub config_file: Option<String>,
    pub target: Option<String>,
    pub protocol: Option<String>,
    pub routing_mode: Option<VpnRoutingMode>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub passphrase: Option<String>,
    pub clear_credentials: bool,
    pub mfa_mode: Option<VpnMfaMode>,
    pub otp_binding: Option<String>,
    pub clear_otp_binding: bool,
    pub password_binding: Option<String>,
    pub clear_password_binding: bool,
    pub domains: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub dns: Option<Vec<String>>,
    pub synthetic_prefix: Option<String>,
    pub socks_listen: Option<String>,
    pub http_listen: Option<String>,
    pub mtu: Option<u16>,
    pub priority: Option<i32>,
    pub enabled: Option<bool>,
    pub make_default: bool,
}

impl fmt::Debug for ProfileUpsertRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileUpsertRequest")
            .field("id", &self.id)
            .field("driver", &self.driver)
            .field("has_config_content", &self.config_content.is_some())
            .field("config_file", &self.config_file)
            .field("target", &self.target)
            .field("protocol", &self.protocol)
            .field("routing_mode", &self.routing_mode)
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("has_passphrase", &self.passphrase.is_some())
            .field("mfa_mode", &self.mfa_mode)
            .field("otp_binding", &self.otp_binding)
            .field("password_binding", &self.password_binding)
            .field("domains", &self.domains)
            .field("routes", &self.routes)
            .field("dns", &self.dns)
            .field("make_default", &self.make_default)
            .finish_non_exhaustive()
    }
}

/// Request passed to [`VpnProfileStore::connect`]. Redacts the one-shot 2FA code and
/// ephemeral password override in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileConnectRequest {
    pub id: String,
    pub attempt_id: Option<String>,
    pub code: Option<String>,
    /// Transient in-memory password resolved from `password_binding` (never written to disk).
    pub password_override: Option<String>,
}

impl fmt::Debug for ProfileConnectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileConnectRequest")
            .field("id", &self.id)
            .field("attempt_id", &self.attempt_id)
            .field("has_code", &self.code.is_some())
            .field("has_password_override", &self.password_override.is_some())
            .finish()
    }
}

/// Result tuple returned by [`VpnProfileStore::discover`]: `(discovered_rows, scanned_locations)`.
pub type DiscoverProfilesResult = (
    Vec<crate::profile_discover::DiscoveredProfileRow>,
    Vec<String>,
);

/// Host composition-root store managing `~/.config/somewhere/vpns.yaml`, `0600` imported
/// `.ovpn`/`.conf`/auth files, and live `sw-vpnd multi` lifecycle.
pub trait VpnProfileStore: 'static + Send + Sync + fmt::Debug {
    fn list(&self) -> EffectFuture<'_, Result<Vec<StoredProfileRow>, String>>;

    fn upsert(
        &self,
        req: ProfileUpsertRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>;

    fn delete(&self, id: &str) -> EffectFuture<'_, Result<(bool, Vec<StoredProfileRow>), String>>;

    fn connect(
        &self,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>;

    /// Associate helper work with its operation across retries and code prompts.
    fn connect_for(
        self: std::sync::Arc<Self>,
        _operation: sw_kernel_types::OperationId,
        req: ProfileConnectRequest,
    ) -> EffectFuture<'static, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>> {
        Box::pin(async move { self.connect(req).await })
    }

    /// Called on the driver's settlement path. Implementations must not block the driver.
    fn connect_settled(
        self: std::sync::Arc<Self>,
        _operation: sw_kernel_types::OperationId,
        _state: sw_kernel_types::TerminalKind,
    ) {
    }

    fn poll_profile(&self, id: &str) -> EffectFuture<'_, Result<StoredProfileRow, String>>;

    fn disconnect(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(StoredProfileRow, Vec<StoredProfileRow>), String>>;

    fn switch_default(
        &self,
        id: &str,
    ) -> EffectFuture<'_, Result<(String, Vec<StoredProfileRow>), String>>;

    /// Scans common local VPN client directories (Viscosity, Tunnelblick, OpenVPN, WireGuard)
    /// for importable configs. Never returns private keys, certificates, or credentials.
    fn discover(&self) -> EffectFuture<'_, Result<DiscoverProfilesResult, String>> {
        Box::pin(async { Ok((Vec::new(), Vec::new())) })
    }

    /// Notes a step `swd` itself is performing for `id`, or clears it with `None`, so a person
    /// watching the profile sees it before the VPN engine has anything to report.
    fn note_phase(&self, _id: &str, _phase: Option<&'static str>) {}

    /// Notes that a person asked for `id` to connect, which ends an earlier wish to have it off.
    fn note_wanted(&self, _id: &str) {}

    /// Whether a person turned `id` off since they last asked for it to connect.
    fn was_turned_off(&self, _id: &str) -> bool {
        false
    }

    /// Whether `code` was already sent for `id` recently. A one-time code works once, and servers
    /// answer a repeat exactly as they answer a wrong password.
    fn code_was_used(&self, _id: &str, _code: &str) -> bool {
        false
    }

    /// The VPN engine's recent log for `id`, oldest first. Empty when the engine keeps none.
    fn connection_log(
        &self,
        _id: &str,
    ) -> EffectFuture<'_, Result<Vec<crate::ConnectionLogLine>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Optional live status snapshot (including `challenge_kind` and `challenge_url`) for `id`.
    fn live_profile(&self, _id: &str) -> EffectFuture<'_, Option<LiveProfileStatus>> {
        Box::pin(async { None })
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileIdArguments {
    /// Target VPN profile ID.
    #[schemars(length(min = 1))]
    pub(crate) id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfilesObserved {
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileUpserted {
    #[schemars(schema_with = "object")]
    pub(crate) profile: StoredProfileRow,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileDeleted {
    #[schemars(schema_with = "string")]
    pub(crate) id: String,
    pub(crate) deleted: bool,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileStateResult {
    #[schemars(schema_with = "object")]
    pub(crate) profile: StoredProfileRow,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfileSwitched {
    #[schemars(schema_with = "string")]
    pub(crate) default_vpn: String,
    #[schemars(schema_with = "array")]
    pub(crate) profiles: Vec<StoredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ovpn_remote_proto_2fa_dns_and_routes() {
        let sample = r#"
client
dev tun
proto udp
remote vpn.example.com 1194
auth-user-pass
static-challenge "Enter Google Authenticator Code" 1
dhcp-option DNS 10.20.0.2
dhcp-option DOMAIN corp.example.com
route 10.20.0.0 255.255.0.0
tun-mtu 1400
<ca>
-----BEGIN CERTIFICATE-----
FAKE
-----END CERTIFICATE-----
</ca>
"#;
        let parsed = parse_ovpn_config(sample);
        assert_eq!(parsed.remote.as_deref(), Some("vpn.example.com:1194"));
        assert_eq!(parsed.protocol.as_deref(), Some("udp"));
        assert!(parsed.has_auth_user_pass);
        assert!(parsed.has_static_challenge);
        assert!(parsed.has_inline_certs);
        assert_eq!(parsed.dns, vec!["10.20.0.2"]);
        assert_eq!(parsed.domains, vec!["corp.example.com"]);
        assert_eq!(parsed.routes, vec!["10.20.0.0/16"]);
        assert_eq!(parsed.mtu, Some(1400));
    }

    #[test]
    fn parses_wireguard_endpoint_allowed_ips_and_dns() {
        let sample = r#"
[Interface]
PrivateKey = REDACTED
Address = 10.66.66.2/32
DNS = 10.66.66.1, 1.1.1.1
MTU = 1420

[Peer]
PublicKey = PUB
Endpoint = wg.example.net:51820
AllowedIPs = 10.66.0.0/16, 172.16.0.0/12, 0.0.0.0/0
"#;
        let parsed = parse_wireguard_config(sample);
        assert_eq!(parsed.remote.as_deref(), Some("wg.example.net:51820"));
        assert_eq!(parsed.dns, vec!["10.66.66.1", "1.1.1.1"]);
        assert_eq!(parsed.routes, vec!["10.66.0.0/16", "172.16.0.0/12"]);
        assert_eq!(parsed.mtu, Some(1420));
    }

    #[test]
    fn parses_wireguard_dns_separating_ips_from_search_domains_and_normalizes_host_routes() {
        let sample = r#"
[Interface]
PrivateKey = REDACTED
Address = 10.1.0.2/24
DNS = 10.1.0.53, corp.example, ~internal.example., fd00::53

[Peer]
PublicKey = PUB
Endpoint = wg.corp.example:51820
AllowedIPs = 10.0.0.1, fd00::1, 10.1.0.0/16
"#;
        let parsed = parse_wireguard_config(sample);
        assert_eq!(parsed.dns, vec!["10.1.0.53", "fd00::53"]);
        assert_eq!(parsed.domains, vec!["corp.example", "internal.example"]);
        assert_eq!(
            parsed.routes,
            vec!["10.0.0.1/32", "fd00::1/128", "10.1.0.0/16"]
        );
    }

    #[test]
    fn validates_profile_ids() {
        assert_eq!(validate_profile_id("Work-VPN").as_deref(), Ok("work-vpn"));
        assert!(validate_profile_id("").is_err());
        assert!(validate_profile_id("-bad").is_err());
        assert!(validate_profile_id("bad/name").is_err());
    }
}
