//! Declarative VPN pack role (`vpn_pack_role`) for Bundle Protocol 2 org packs.
//!
//! Keeps Somewhere core 100% organisation-neutral: organisation-specific split-tunnel
//! domains, VPN profile templates, local client discovery matchers, and recommended
//! secret-binding names live in external BP2 packs scoped strictly to the Context in
//! which the pack is enrolled. Packs NEVER carry raw secrets, passwords, or private keys.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::role::RoleError;

/// Routing action declared for one domain rule inside a VPN pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnPackRuleAction {
    /// Route strictly fail-closed through the VPN gateway proxy.
    Proxy,
    /// Route through the VPN when connected; fall back to direct when disconnected.
    Prefer,
    /// Always bypass the VPN and resolve publicly.
    Direct,
}

impl VpnPackRuleAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Prefer => "prefer",
            Self::Direct => "direct",
        }
    }
}

/// One domain routing rule supplied by a VPN pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackRule {
    pub domain: String,
    pub action: VpnPackRuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Heuristic matchers used by `sw vpn discover` and Desktop onboarding to associate a
/// discovered local Viscosity / Tunnelblick / OpenVPN / WireGuard config with a pack template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackDiscoverMatchers {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub viscosity_name_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_host_suffixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_filename_contains: Vec<String>,
}

impl VpnPackDiscoverMatchers {
    /// Returns true if a discovered local VPN config matches any configured matcher.
    #[must_use]
    pub fn matches(
        &self,
        display_name: &str,
        remote: Option<&str>,
        config_path: Option<&str>,
    ) -> bool {
        let name_lower = display_name.to_ascii_lowercase();
        if self
            .viscosity_name_contains
            .iter()
            .any(|needle| !needle.is_empty() && name_lower.contains(&needle.to_ascii_lowercase()))
        {
            return true;
        }
        if let Some(remote_raw) = remote {
            let host = remote_raw
                .split(':')
                .next()
                .unwrap_or(remote_raw)
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if self.remote_host_suffixes.iter().any(|suffix| {
                let s = suffix.trim().trim_start_matches('.').to_ascii_lowercase();
                !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
            }) {
                return true;
            }
        }
        if let Some(path) = config_path {
            let path_lower = path.to_ascii_lowercase();
            if self.config_filename_contains.iter().any(|needle| {
                !needle.is_empty() && path_lower.contains(&needle.to_ascii_lowercase())
            }) {
                return true;
            }
        }
        false
    }
}

/// Declarative VPN profile template shipped by a BP2 org pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackProfileTemplate {
    pub id: String,
    pub label: String,
    pub driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default)]
    pub discover_matchers: VpnPackDiscoverMatchers,
}

/// Non-secret recommendation for a named secret binding consumed by this pack's VPN workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackRecommendedBinding {
    pub name: String,
    pub kind: String,
    pub purpose: String,
}

/// Checked `vpn_pack_role` manifest member for a BP2 pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPackRole {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<VpnPackRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<VpnPackProfileTemplate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_bindings: Vec<VpnPackRecommendedBinding>,
}

fn valid_slug(raw: &str, max_len: usize, allow_dot_underscore: bool) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len || raw.contains("..") {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || *b == b'-'
                || (allow_dot_underscore && (*b == b'_' || *b == b'.'))
        })
}

fn valid_domain(raw: &str) -> bool {
    let cleaned = raw.trim().trim_matches('.');
    !cleaned.is_empty()
        && cleaned.len() <= 253
        && !cleaned.contains("..")
        && cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

impl VpnPackRole {
    /// Reads and validates a `BundleManifest.vpn_pack_role` JSON object, ignoring unknown
    /// optional fields for forward compatibility.
    pub fn read(bundle: &str, member: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            rules: Vec<VpnPackRule>,
            #[serde(default)]
            profiles: Vec<VpnPackProfileTemplate>,
            #[serde(default)]
            recommended_bindings: Vec<VpnPackRecommendedBinding>,
        }
        let mut parsed: Raw =
            serde_json::from_value(member.clone()).map_err(|e| RoleError(e.to_string()))?;
        if parsed.rules.is_empty()
            && parsed.profiles.is_empty()
            && parsed.recommended_bindings.is_empty()
        {
            return Err(RoleError(
                "vpn_pack_role must declare at least one rule, profile template, or recommended binding".into(),
            ));
        }

        let mut seen_domains = BTreeSet::new();
        for rule in &mut parsed.rules {
            let domain = rule.domain.trim().trim_matches('.').to_ascii_lowercase();
            if !valid_domain(&domain) {
                return Err(RoleError(format!("invalid rule domain {:?}", rule.domain)));
            }
            if !seen_domains.insert(domain.clone()) {
                return Err(RoleError(format!("duplicate rule domain {domain:?}")));
            }
            rule.domain = domain;
        }

        let mut seen_profiles = BTreeSet::new();
        for prof in &mut parsed.profiles {
            let id = prof.id.trim().to_ascii_lowercase();
            if !valid_slug(&id, 32, false) {
                return Err(RoleError(format!("invalid profile id {:?}", prof.id)));
            }
            if !seen_profiles.insert(id.clone()) {
                return Err(RoleError(format!("duplicate profile id {id:?}")));
            }
            prof.id = id;
            if prof.label.trim().is_empty() {
                return Err(RoleError(format!(
                    "profile {:?} has an empty label",
                    prof.id
                )));
            }
            let driver = prof.driver.trim().to_ascii_lowercase();
            if !matches!(
                driver.as_str(),
                "openvpn" | "wireguard" | "openconnect" | "tailscale" | "host-interface"
            ) {
                return Err(RoleError(format!(
                    "profile {:?}: unsupported driver {:?}",
                    prof.id, prof.driver
                )));
            }
            prof.driver = driver;
            if let Some(mode) = prof.routing_mode.as_deref().map(str::trim)
                && !mode.is_empty()
                && !matches!(
                    mode,
                    "split_gateway"
                        | "split-gateway"
                        | "proxy_only"
                        | "proxy-only"
                        | "full_tunnel"
                        | "full-tunnel"
                )
            {
                return Err(RoleError(format!(
                    "profile {:?}: unsupported routing_mode {mode:?}",
                    prof.id
                )));
            }
            for (field, binding) in [
                ("otp_binding", prof.otp_binding.as_deref()),
                ("password_binding", prof.password_binding.as_deref()),
            ] {
                if let Some(name) = binding.map(str::trim).filter(|s| !s.is_empty())
                    && !valid_slug(name, 64, true)
                {
                    return Err(RoleError(format!(
                        "profile {:?}: invalid {field} {name:?}",
                        prof.id
                    )));
                }
            }
        }

        let mut seen_bindings = BTreeSet::new();
        for rec in &mut parsed.recommended_bindings {
            let name = rec.name.trim().to_owned();
            if !valid_slug(&name, 64, true) {
                return Err(RoleError(format!(
                    "invalid recommended_binding name {:?}",
                    rec.name
                )));
            }
            if !seen_bindings.insert(name.clone()) {
                return Err(RoleError(format!("duplicate recommended_binding {name:?}")));
            }
            rec.name = name;
            let kind = rec.kind.trim().to_ascii_lowercase();
            if !matches!(
                kind.as_str(),
                "secret" | "otp" | "username_password" | "ssh_key" | "cert_bundle"
            ) {
                return Err(RoleError(format!(
                    "recommended_binding {:?}: unsupported kind {:?}",
                    rec.name, rec.kind
                )));
            }
            rec.kind = kind;
            if rec.purpose.trim().is_empty() {
                return Err(RoleError(format!(
                    "recommended_binding {:?} must explain its purpose",
                    rec.name
                )));
            }
        }

        Ok(Self {
            bundle: bundle.to_owned(),
            rules: parsed.rules,
            profiles: parsed.profiles,
            recommended_bindings: parsed.recommended_bindings,
        })
    }

    /// Finds the first profile template matching a discovered local VPN configuration.
    #[must_use]
    pub fn match_discovered(
        &self,
        display_name: &str,
        remote: Option<&str>,
        config_path: Option<&str>,
    ) -> Option<&VpnPackProfileTemplate> {
        self.profiles.iter().find(|p| {
            p.discover_matchers
                .matches(display_name, remote, config_path)
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_valid_vpn_pack_role_ignores_unknown_fields_and_matches_discovered() {
        let member = json!({
            "rules": [
                {"domain": "Corp.Example.", "action": "proxy", "reason": "Internal portals", "future_flag": true},
                {"domain": "www.corp.example", "action": "direct", "reason": "Public site"}
            ],
            "profiles": [
                {
                    "id": "corp-vpn",
                    "label": "Corp Remote Access",
                    "driver": "openvpn",
                    "routing_mode": "split-gateway",
                    "mfa_mode": "auto",
                    "otp_binding": "work-vpn-otp",
                    "discover_matchers": {
                        "viscosity_name_contains": ["remote_access"],
                        "remote_host_suffixes": [".tools.corp.example"]
                    }
                }
            ],
            "recommended_bindings": [
                {"name": "work-vpn-otp", "kind": "otp", "purpose": "2FA code for corporate VPN"},
                {"name": "tailscale-dns-oauth", "kind": "username_password", "purpose": "Tailscale OAuth client"}
            ],
            "future_top_level": 42
        });
        let role = VpnPackRole::read("acme-pack", &member).expect("valid vpn_pack_role");
        assert_eq!(role.bundle, "acme-pack");
        assert_eq!(role.rules[0].domain, "corp.example");
        assert_eq!(role.rules[1].action, VpnPackRuleAction::Direct);
        assert_eq!(role.profiles.len(), 1);
        assert_eq!(role.recommended_bindings.len(), 2);

        let matched = role
            .match_discovered(
                "IE Tools Remote Access",
                Some("gw.tools.corp.example:1194"),
                None,
            )
            .expect("matches remote host suffix");
        assert_eq!(matched.id, "corp-vpn");
        assert!(
            role.match_discovered("Personal WG", Some("home.example.net:51820"), None)
                .is_none()
        );
    }

    #[test]
    fn rejects_empty_invalid_binding_and_duplicate_domains() {
        assert!(VpnPackRole::read("empty", &json!({})).is_err());
        assert!(
            VpnPackRole::read(
                "dup",
                &json!({
                    "rules": [
                        {"domain": "corp.example", "action": "proxy"},
                        {"domain": "CORP.EXAMPLE", "action": "direct"}
                    ]
                })
            )
            .is_err()
        );
        assert!(
            VpnPackRole::read(
                "bad-binding",
                &json!({
                    "recommended_bindings": [
                        {"name": "../escape", "kind": "otp", "purpose": "bad"}
                    ]
                })
            )
            .is_err()
        );
    }
}
