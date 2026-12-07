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
use crate::ovpn_sanitize::{
    is_closing_tag, parse_open_tag, sanitize_ovpn_for_v2_helper, split_tokens,
    strip_ovpn_trailing_comment,
};

pub use crate::cidr::normalize_cidr_or_host_route;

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
            let normalized =
                normalize_cidr_or_host_route(item).unwrap_or_else(|_| item.trim().to_owned());
            push_unique_trimmed(&mut allowed, &normalized);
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

enum ActiveInlineBlock {
    Secret(&'static str, &'static str, Vec<String>),
    AuthUserPass(Vec<String>),
    Drop(&'static str),
}

/// Sanitizes an OpenVPN `.ovpn` document and separates inline secret blocks from public config.
///
/// Runs [`sanitize_ovpn_for_v2_helper`] first to strip desktop hooks, unquoted trailing comments,
/// and inline companion files relative to `base_dir`, then strips the six secret blocks (`<key>`,
/// `<pkcs12>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`, `<secret>`) and inline
/// `<auth-user-pass>` credentials into the returned secret map, extracts readable relative
/// `auth-user-pass <file>` credentials inside `base_dir` while normalizing to bare
/// `auth-user-pass`, strips `<http-proxy-user-pass>` blocks, and keeps public blocks (`<ca>`,
/// `<cert>`, etc.) intact. Fails closed on unclosed tags or external `http-proxy-user-pass <file>`.
pub fn split_ovpn_for_netd(
    raw: &str,
    base_dir: Option<&Path>,
) -> Result<(String, BTreeMap<String, String>), String> {
    let mut secrets = BTreeMap::new();
    extract_ovpn_auth_file_secrets(raw, base_dir, &mut secrets);

    let sanitized = sanitize_ovpn_for_v2_helper(raw, base_dir);
    if sanitized
        .stripped
        .iter()
        .any(|s| s == "http-proxy-user-pass <file>")
    {
        return Err(
            "SW_NET_POLICY_DENIED: http-proxy-user-pass file argument is prohibited in OpenVPN config"
                .into(),
        );
    }

    let mut public_lines = Vec::new();
    let mut active_inline: Option<ActiveInlineBlock> = None;
    let mut active_public_block: Option<String> = None;
    let mut has_bare_auth_user_pass = false;
    let mut saw_inline_auth_user_pass = false;

    for raw_line in sanitized.content.replace("\r\n", "\n").split('\n') {
        let trimmed = raw_line.trim();
        if let Some(ref mut active) = active_inline {
            match active {
                ActiveInlineBlock::Secret(tag, secret_key, buf) => {
                    if is_closing_tag(trimmed, tag) {
                        let value = buf.join("\n").trim().to_owned();
                        if !value.is_empty() {
                            secrets.insert((*secret_key).to_owned(), value);
                        }
                        active_inline = None;
                    } else {
                        buf.push(raw_line.to_owned());
                    }
                }
                ActiveInlineBlock::AuthUserPass(buf) => {
                    if is_closing_tag(trimmed, "auth-user-pass") {
                        saw_inline_auth_user_pass = true;
                        if let Some(user) = buf.first().map(|s| s.trim()).filter(|s| !s.is_empty())
                        {
                            secrets.insert("username".into(), user.to_owned());
                        }
                        if let Some(pass) = buf.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            secrets.insert("password".into(), pass.to_owned());
                        }
                        active_inline = None;
                    } else {
                        buf.push(raw_line.to_owned());
                    }
                }
                ActiveInlineBlock::Drop(tag) => {
                    if is_closing_tag(trimmed, tag) {
                        active_inline = None;
                    }
                }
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

        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if let Some(tag) = parse_open_tag(trimmed) {
            if let Some(&(secret_tag, secret_key)) =
                OVPN_SECRET_TAGS.iter().find(|&&(t, _)| t == tag)
            {
                active_inline = Some(ActiveInlineBlock::Secret(
                    secret_tag,
                    secret_key,
                    Vec::new(),
                ));
                continue;
            }
            if tag == "auth-user-pass" {
                active_inline = Some(ActiveInlineBlock::AuthUserPass(Vec::new()));
                continue;
            }
            if tag == "http-proxy-user-pass" {
                active_inline = Some(ActiveInlineBlock::Drop("http-proxy-user-pass"));
                continue;
            }
            active_public_block = Some(tag.clone());
            public_lines.push(format!("<{tag}>"));
            continue;
        }

        let cleaned = strip_ovpn_trailing_comment(raw_line);
        let cleaned_trimmed = cleaned.trim();
        if cleaned_trimmed.is_empty() {
            continue;
        }

        let tokens = split_tokens(cleaned_trimmed);
        if let Some(first) = tokens.first() {
            if first.eq_ignore_ascii_case("auth-user-pass") {
                if tokens.len() == 1 {
                    has_bare_auth_user_pass = true;
                } else if tokens[1].eq_ignore_ascii_case("[[INLINE]]") {
                    saw_inline_auth_user_pass = true;
                    continue;
                } else {
                    if !has_bare_auth_user_pass {
                        has_bare_auth_user_pass = true;
                        public_lines.push("auth-user-pass".into());
                    }
                    continue;
                }
            } else if first.eq_ignore_ascii_case("http-proxy-user-pass") {
                if tokens.len() > 1 && tokens[1].eq_ignore_ascii_case("[[INLINE]]") {
                    continue;
                }
                if tokens.len() > 1 {
                    return Err(
                        "SW_NET_POLICY_DENIED: http-proxy-user-pass file argument is prohibited in OpenVPN config"
                            .into(),
                    );
                }
            }
        }

        public_lines.push(cleaned.to_owned());
    }

    if let Some(active) = active_inline {
        let tag = match active {
            ActiveInlineBlock::Secret(t, _, _) | ActiveInlineBlock::Drop(t) => t,
            ActiveInlineBlock::AuthUserPass(_) => "auth-user-pass",
        };
        return Err(format!(
            "SW_NET_INVALID_ARGUMENT: unclosed inline <{tag}> block in OpenVPN config"
        ));
    }
    if let Some(tag) = active_public_block {
        return Err(format!(
            "SW_NET_INVALID_ARGUMENT: unclosed inline <{tag}> block in OpenVPN config"
        ));
    }
    if saw_inline_auth_user_pass && !has_bare_auth_user_pass {
        public_lines.push("auth-user-pass".into());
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
                    let domain = part
                        .trim()
                        .trim_start_matches('~')
                        .trim_matches('.')
                        .to_ascii_lowercase();
                    if !domain.is_empty() {
                        push_unique_trimmed(&mut cfg.dns_domains, &domain);
                    }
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
                let normalized = normalize_cidr_or_host_route(part).map_err(|e| {
                    format!("SW_NET_INVALID_ARGUMENT: invalid WireGuard AllowedIPs `{part}`: {e}")
                })?;
                cfg.allowed_ips.push(normalized);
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

fn extract_ovpn_auth_file_secrets(
    raw: &str,
    base_dir: Option<&Path>,
    secrets: &mut BTreeMap<String, String>,
) {
    let Some(base_dir) = base_dir else {
        return;
    };
    let Ok(canonical_base) = std::fs::canonicalize(base_dir) else {
        return;
    };
    let mut active_block: Option<String> = None;
    for raw_line in raw.replace("\r\n", "\n").split('\n') {
        let trimmed = raw_line.trim();
        if let Some(ref block) = active_block {
            if is_closing_tag(trimmed, block) {
                active_block = None;
                continue;
            }
            if block != "connection" {
                continue;
            }
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(tag) = parse_open_tag(trimmed) {
            active_block = Some(tag);
            continue;
        }
        let tokens = split_tokens(trimmed);
        if tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("auth-user-pass")
            && !tokens[1].eq_ignore_ascii_case("[[INLINE]]")
        {
            read_auth_user_pass_file(&canonical_base, Path::new(&tokens[1]), secrets);
        }
    }
}

fn read_auth_user_pass_file(
    canonical_base: &Path,
    candidate: &Path,
    secrets: &mut BTreeMap<String, String>,
) {
    if candidate.is_absolute()
        || candidate.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return;
    }
    let Ok(canonical_target) = std::fs::canonicalize(canonical_base.join(candidate)) else {
        return;
    };
    if !canonical_target.starts_with(canonical_base) || !canonical_target.is_file() {
        return;
    }
    let Ok(content) = std::fs::read_to_string(&canonical_target) else {
        return;
    };
    let normalized = content.replace("\r\n", "\n");
    let mut lines = normalized.split('\n');
    if let Some(user) = lines.next().map(str::trim).filter(|s| !s.is_empty()) {
        secrets.insert("username".into(), user.to_owned());
    }
    if let Some(pass) = lines.next().map(str::trim).filter(|s| !s.is_empty()) {
        secrets.insert("password".into(), pass.to_owned());
    }
}

fn push_unique_trimmed(dst: &mut Vec<String>, item: &str) {
    let trimmed = item.trim();
    if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
        dst.push(trimmed.to_owned());
    }
}
