//! Zero-disk secret separation helpers for `sw.net.v1` (`sw-netd`).
//!
//! `somewhere-net` strictly forbids inline private keys, shared secrets, and credential paths in
//! persistable `ProfileMeta` (`SW_NET_SECRET_IN_CONFIG`) and accepts them exclusively as ephemeral
//! in-memory `ConnectRequest.secrets`. These helpers split user-supplied `.ovpn` and WireGuard
//! `.conf` documents into secret-free public configuration plus an ephemeral secret map.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::cidr::CidrPrefix;
use crate::ovpn_sanitize::sanitize_ovpn_for_v2_helper;

const OVPN_SECRET_TAGS: &[(&str, &str)] = &[
    ("key", "ovpn_key"),
    ("pkcs12", "ovpn_pkcs12"),
    ("tls-auth", "ovpn_tls_auth"),
    ("tls-crypt", "ovpn_tls_crypt"),
    ("tls-crypt-v2", "ovpn_tls_crypt_v2"),
    ("secret", "ovpn_secret"),
];

const WG_FORBIDDEN_HOOKS: &[&str] = &["preup", "postup", "predown", "postdown", "saveconfig"];

/// Secret-free public WireGuard configuration extracted from a `.conf` INI document.
///
/// Private keys (`wg_private_key`) and preshared keys (`wg_preshared_key`) are never stored here;
/// they are returned separately in the ephemeral secrets map by [`split_wireguard_for_netd`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetdWireGuardConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
}

impl NetdWireGuardConfig {
    /// Builds the `ProfileMeta.config` map expected by `somewhere-net`'s `wireguard` driver.
    #[must_use]
    pub fn to_config_map(
        &self,
        extra_routes: &[String],
        extra_dns: &[String],
    ) -> Map<String, Value> {
        let mut map = Map::new();
        if !self.local_addresses.is_empty() {
            map.insert("local_addresses".into(), json!(self.local_addresses));
            map.insert("address".into(), json!(self.local_addresses.join(",")));
        }
        if let Some(peer_key) = self.peer_public_key.as_deref().filter(|s| !s.is_empty()) {
            map.insert("peer_public_key".into(), json!(peer_key));
        }

        let mut allowed = Vec::new();
        for item in self.allowed_ips.iter().chain(extra_routes.iter()) {
            push_unique_trimmed(&mut allowed, item);
        }
        if !allowed.is_empty() {
            map.insert("allowed_ips".into(), json!(allowed));
        }

        let mut dns = Vec::new();
        for item in self.dns_servers.iter().chain(extra_dns.iter()) {
            push_unique_trimmed(&mut dns, item);
        }
        if !dns.is_empty() {
            map.insert("dns_servers".into(), json!(dns));
        }

        if let Some(mtu) = self.mtu.filter(|&m| m > 0) {
            map.insert("mtu".into(), json!(mtu));
        }
        if let Some(ka) = self.persistent_keepalive.filter(|&k| k > 0) {
            map.insert("persistent_keepalive".into(), json!(ka));
        }
        if let Some(lp) = self.listen_port.filter(|&p| p > 0) {
            map.insert("listen_port".into(), json!(lp));
        }
        map
    }
}

/// Sanitizes an OpenVPN `.ovpn` document and separates inline secret blocks from public config.
///
/// Runs [`sanitize_ovpn_for_v2_helper`] first to strip desktop hooks and inline companion files
/// relative to `base_dir`, then strips the six secret blocks (`<key>`, `<pkcs12>`, `<tls-auth>`,
/// `<tls-crypt>`, `<tls-crypt-v2>`, `<secret>`) into the returned secret map while keeping public
/// blocks (`<ca>`, `<cert>`, etc.) intact. Fails closed on unclosed inline secret blocks or
/// standalone `auth-user-pass <path>` file arguments.
pub fn split_ovpn_for_netd(
    raw: &str,
    base_dir: Option<&Path>,
) -> Result<(String, BTreeMap<String, String>), String> {
    let sanitized = sanitize_ovpn_for_v2_helper(raw, base_dir);
    let mut public_lines = Vec::new();
    let mut secrets = BTreeMap::new();
    let mut active_secret: Option<(&'static str, &'static str, Vec<String>)> = None;
    let mut active_public_block: Option<String> = None;

    for raw_line in sanitized.content.replace("\r\n", "\n").split('\n') {
        let trimmed = raw_line.trim();
        if let Some((tag, secret_key, ref mut buf)) = active_secret {
            if is_closing_tag(trimmed, tag) {
                let value = buf.join("\n").trim().to_owned();
                if !value.is_empty() {
                    secrets.insert(secret_key.to_owned(), value);
                }
                active_secret = None;
            } else {
                buf.push(raw_line.to_owned());
            }
            continue;
        }

        if let Some(ref block) = active_public_block {
            if is_closing_tag(trimmed, block) {
                public_lines.push(format!("</{block}>"));
                active_public_block = None;
                continue;
            }
            if block != "connection" {
                public_lines.push(raw_line.to_owned());
                continue;
            }
        }

        if trimmed.is_empty() {
            continue;
        }

        if let Some(tag) = parse_open_tag(trimmed) {
            if let Some(&(secret_tag, secret_key)) =
                OVPN_SECRET_TAGS.iter().find(|&&(t, _)| t == tag)
            {
                active_secret = Some((secret_tag, secret_key, Vec::new()));
                continue;
            }
            active_public_block = Some(tag.clone());
            public_lines.push(format!("<{tag}>"));
            continue;
        }

        if !trimmed.starts_with('#') && !trimmed.starts_with(';') {
            let tokens = split_ovpn_tokens(trimmed);
            if let Some(first) = tokens.first()
                && first.eq_ignore_ascii_case("auth-user-pass")
                && tokens.len() > 1
            {
                return Err(
                    "SW_NET_SECRET_IN_CONFIG: auth-user-pass file argument is prohibited in OpenVPN config"
                        .into(),
                );
            }
        }

        public_lines.push(raw_line.to_owned());
    }

    if let Some((tag, _, _)) = active_secret {
        return Err(format!(
            "SW_NET_INVALID_ARGUMENT: unclosed inline <{tag}> block in OpenVPN config"
        ));
    }

    let mut public = public_lines.join("\n");
    if !public.is_empty() && !public.ends_with('\n') {
        public.push('\n');
    }
    Ok((public, secrets))
}

/// Parses a WireGuard INI configuration into secret-free [`NetdWireGuardConfig`] and ephemeral
/// secrets (`wg_private_key`, `wg_preshared_key`).
///
/// Rejects lifecycle shell hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`, `SaveConfig`) with
/// `SW_NET_POLICY_DENIED` and multiple `[Peer]` sections with `SW_NET_INVALID_ARGUMENT`.
pub fn split_wireguard_for_netd(
    raw: &str,
) -> Result<(NetdWireGuardConfig, BTreeMap<String, String>), String> {
    let mut cfg = NetdWireGuardConfig::default();
    let mut secrets = BTreeMap::new();
    let mut section = String::new();
    let mut peer_sections = 0usize;

    for (idx, raw_line) in raw.replace("\r\n", "\n").split('\n').enumerate() {
        let stripped = strip_wg_comment(raw_line);
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if section == "peer" {
                peer_sections += 1;
                if peer_sections > 1 {
                    return Err(
                        "SW_NET_INVALID_ARGUMENT: WireGuard config contains multiple [Peer] sections; only a single [Peer] is supported"
                            .into(),
                    );
                }
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "SW_NET_INVALID_ARGUMENT: invalid WireGuard config line {}",
                idx + 1
            ));
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if key.is_empty() {
            return Err(format!(
                "SW_NET_INVALID_ARGUMENT: empty key on WireGuard config line {}",
                idx + 1
            ));
        }

        if WG_FORBIDDEN_HOOKS.contains(&key.as_str()) {
            return Err(format!(
                "SW_NET_POLICY_DENIED: WireGuard lifecycle hook/option `{key}` is prohibited"
            ));
        }

        match section.as_str() {
            "interface" => parse_wg_interface_field(&mut cfg, &mut secrets, &key, val)?,
            "peer" => parse_wg_peer_field(&mut cfg, &mut secrets, &key, val)?,
            _ => {}
        }
    }

    Ok((cfg, secrets))
}

fn parse_wg_interface_field(
    cfg: &mut NetdWireGuardConfig,
    secrets: &mut BTreeMap<String, String>,
    key: &str,
    val: &str,
) -> Result<(), String> {
    match key {
        "privatekey" => {
            if !val.is_empty() {
                secrets.insert("wg_private_key".into(), val.to_owned());
            }
        }
        "address" => {
            for part in split_comma_list(val) {
                validate_wg_addr_or_cidr(part)?;
                cfg.local_addresses.push(part.to_owned());
            }
        }
        "dns" => {
            for part in split_comma_list(val) {
                if part.parse::<IpAddr>().is_ok() {
                    cfg.dns_servers.push(part.to_owned());
                } else {
                    cfg.dns_domains.push(part.to_owned());
                }
            }
        }
        "mtu" => {
            let mtu = val
                .parse::<u32>()
                .map_err(|_| format!("SW_NET_INVALID_ARGUMENT: invalid WireGuard MTU `{val}`"))?;
            if mtu == 0 {
                return Err(format!(
                    "SW_NET_INVALID_ARGUMENT: invalid WireGuard MTU `{val}`"
                ));
            }
            cfg.mtu = Some(mtu);
        }
        "listenport" => {
            let port = val.parse::<u16>().map_err(|_| {
                format!("SW_NET_INVALID_ARGUMENT: invalid WireGuard ListenPort `{val}`")
            })?;
            cfg.listen_port = Some(port);
        }
        _ => {}
    }
    Ok(())
}

fn parse_wg_peer_field(
    cfg: &mut NetdWireGuardConfig,
    secrets: &mut BTreeMap<String, String>,
    key: &str,
    val: &str,
) -> Result<(), String> {
    match key {
        "publickey" => {
            if !val.is_empty() {
                cfg.peer_public_key = Some(val.to_owned());
            }
        }
        "presharedkey" => {
            if !val.is_empty() {
                secrets.insert("wg_preshared_key".into(), val.to_owned());
            }
        }
        "allowedips" => {
            for part in split_comma_list(val) {
                CidrPrefix::parse(part).map_err(|e| {
                    format!("SW_NET_INVALID_ARGUMENT: invalid WireGuard AllowedIPs `{part}`: {e}")
                })?;
                cfg.allowed_ips.push(part.to_owned());
            }
        }
        "endpoint" => {
            if !val.is_empty() {
                cfg.endpoint = Some(val.to_owned());
            }
        }
        "persistentkeepalive" => {
            if val.eq_ignore_ascii_case("off") {
                cfg.persistent_keepalive = None;
                return Ok(());
            }
            let ka = val.parse::<u16>().map_err(|_| {
                format!("SW_NET_INVALID_ARGUMENT: invalid WireGuard PersistentKeepalive `{val}`")
            })?;
            cfg.persistent_keepalive = (ka > 0).then_some(ka);
        }
        _ => {}
    }
    Ok(())
}

fn validate_wg_addr_or_cidr(raw: &str) -> Result<(), String> {
    if raw.parse::<IpAddr>().is_ok() || CidrPrefix::parse(raw).is_ok() {
        return Ok(());
    }
    Err(format!(
        "SW_NET_INVALID_ARGUMENT: invalid WireGuard Address `{raw}`"
    ))
}

fn strip_wg_comment(line: &str) -> &str {
    match line.find(['#', ';']) {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn split_comma_list(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn push_unique_trimmed(dst: &mut Vec<String>, item: &str) {
    let trimmed = item.trim();
    if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

fn parse_open_tag(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('<')
        && trimmed.ends_with('>')
        && !trimmed.starts_with("</")
        && trimmed.len() > 2
    {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        if !inner.is_empty() && !inner.contains(['<', '>', ' ', '\t']) {
            return Some(inner.to_ascii_lowercase());
        }
    }
    None
}

fn is_closing_tag(trimmed: &str, tag: &str) -> bool {
    if trimmed.starts_with("</") && trimmed.ends_with('>') && trimmed.len() > 3 {
        let inner = trimmed[2..trimmed.len() - 1].trim();
        return inner.eq_ignore_ascii_case(tag);
    }
    false
}

fn split_ovpn_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                ' ' | '\t' => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                '#' | ';' => break,
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}
