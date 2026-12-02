//! Discovery of existing VPN configurations on the local host (Viscosity, Tunnelblick,
//! OpenVPN Connect, OpenVPN, WireGuard, Downloads) and self-contained `.ovpn` bundle inlining.
//!
//! `vpn.profiles.discover.v1` is a read-only capability that returns ONLY wire-safe metadata
//! (paths, display names, remotes, protocol, 2FA hints, domains/routes) and NEVER echoes
//! private keys, certificates, or passwords.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::EffectCall;
use sw_verb::schema::{array, open};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::profile_store::VpnMfaMode;
use crate::profiles::VpnDriver;
use crate::{ADAPTER, Family, RegisterError};

/// Wire-safe summary of one discovered VPN config found on the host.
///
/// Never contains private key material, certificate bytes, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredProfileRow {
    /// Client/source category (e.g. `viscosity`, `tunnelblick`, `openvpn-connect`, `openvpn`, `wireguard`, `downloads`).
    pub source: String,
    /// Human-readable display name (e.g. from `#viscosity name`, `.tblk` folder, or filename).
    pub display_name: String,
    /// Validated lowercase slug (`[a-z0-9-]{1,32}`) suggested as the Somewhere profile ID.
    pub suggested_id: String,
    /// Tunnel driver detected for this config.
    pub driver: VpnDriver,
    /// Absolute path to the discovered config file on the host.
    pub config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default)]
    pub mfa_mode: VpnMfaMode,
    #[serde(default)]
    pub needs_auth: bool,
    /// True when the config references external `ca`/`cert`/`key`/`tls-auth`/`tls-crypt`
    /// sibling files (as in Viscosity or Tunnelblick bundles) that will be inlined on import.
    #[serde(default)]
    pub has_external_files: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    /// True when a profile with a matching ID or remote is already configured in Somewhere.
    #[serde(default)]
    pub already_imported: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ProfilesDiscovered {
    #[schemars(schema_with = "array")]
    pub(crate) discovered: Vec<DiscoveredProfileRow>,
    #[schemars(schema_with = "array")]
    pub(crate) scanned_locations: Vec<String>,
}

/// Converts any display name or filename into a valid Somewhere profile ID (`^[a-z0-9][a-z0-9-]{0,31}$`).
#[must_use]
pub fn slugify_profile_id(raw: &str) -> String {
    let mut out = String::with_capacity(32);
    let mut prev_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "vpn".to_owned()
    } else {
        trimmed
    }
}

/// Extracts `#viscosity name <label>` from a Viscosity `config.conf`, if present.
#[must_use]
pub fn parse_viscosity_name(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("#viscosity ") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(name) = rest.strip_prefix("name ") {
            let cleaned = name.trim().trim_matches('"');
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

/// Returns true if `content` looks like a WireGuard `.conf` (has both `[Interface]` and `[Peer]`).
#[must_use]
pub fn is_wireguard_config(content: &str) -> bool {
    let mut has_iface = false;
    let mut has_peer = false;
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.eq_ignore_ascii_case("[Interface]") {
            has_iface = true;
        } else if line.eq_ignore_ascii_case("[Peer]") {
            has_peer = true;
        }
    }
    has_iface && has_peer
}

/// Returns true if an OpenVPN config references external sibling cert/key files
/// (`ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`, `extra-certs`).
#[must_use]
pub fn has_ovpn_external_files(content: &str) -> bool {
    let mut in_block = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with("</") {
            in_block = false;
            continue;
        }
        if line.starts_with('<') {
            in_block = true;
            continue;
        }
        if in_block {
            continue;
        }
        if parse_external_file_directive(line).is_some() {
            return true;
        }
    }
    false
}

struct ExternalDirective<'a> {
    tag: &'static str,
    file: &'a str,
    direction: Option<&'a str>,
}

fn parse_external_file_directive(line: &str) -> Option<ExternalDirective<'_>> {
    let (head, rest) = split_first_token(line)?;
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    let tag = match head.to_ascii_lowercase().as_str() {
        "ca" => "ca",
        "cert" => "cert",
        "key" => "key",
        "tls-auth" => "tls-auth",
        "tls-crypt" => "tls-crypt",
        "tls-crypt-v2" => "tls-crypt-v2",
        "extra-certs" => "extra-certs",
        _ => return None,
    };
    let (file, trailing) = parse_quoted_or_bare(rest)?;
    if file.is_empty() || file.eq_ignore_ascii_case("[inline]") {
        return None;
    }
    let direction = if tag == "tls-auth" {
        trailing.split_whitespace().next()
    } else {
        None
    };
    Some(ExternalDirective {
        tag,
        file,
        direction,
    })
}

fn split_first_token(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], trimmed[idx..].trim_start())),
        None => Some((trimmed, "")),
    }
}

fn parse_quoted_or_bare(rest: &str) -> Option<(&str, &str)> {
    let trimmed = rest.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return Some((&after_quote[..end], after_quote[end + 1..].trim_start()));
    }
    split_first_token(trimmed)
}

fn resolve_safe_sibling(base_dir: &Path, file_ref: &str) -> Option<PathBuf> {
    let p = Path::new(file_ref);
    if p.is_absolute() {
        return Some(p.to_path_buf());
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::Prefix(_)) {
            return None;
        }
    }
    Some(base_dir.join(p))
}

/// Resolves external file directives (`ca`, `cert`, `key`, `tls-auth`, `tls-crypt`,
/// `tls-crypt-v2`, `extra-certs`) relative to `base_dir` and inlines them as `<tag>...</tag>`
/// blocks so imported Viscosity/Tunnelblick profiles are 100% self-contained.
///
/// Relative paths containing `..` are rejected to prevent path traversal outside `base_dir`.
#[must_use]
pub fn inline_ovpn_external_files<F>(content: &str, base_dir: &Path, read_file: F) -> String
where
    F: Fn(&Path) -> Option<String>,
{
    let mut out = String::with_capacity(content.len());
    let mut in_block = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("</") {
            in_block = false;
            out.push_str(raw_line);
            out.push('\n');
            continue;
        }
        if trimmed.starts_with('<') && !trimmed.starts_with("</") {
            in_block = true;
            out.push_str(raw_line);
            out.push('\n');
            continue;
        }
        if !in_block
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some(dir) = parse_external_file_directive(trimmed)
            && let Some(resolved) = resolve_safe_sibling(base_dir, dir.file)
            && let Some(body) = read_file(&resolved)
        {
            if let Some(key_dir) = dir.direction {
                out.push_str("key-direction ");
                out.push_str(key_dir);
                out.push('\n');
            }
            out.push('<');
            out.push_str(dir.tag);
            out.push_str(">\n");
            out.push_str(body.trim_end());
            out.push_str("\n</");
            out.push_str(dir.tag);
            out.push_str(">\n");
            continue;
        }
        out.push_str(raw_line);
        out.push('\n');
    }
    out
}

/// `vpn.profiles.discover.v1`: scans common local VPN client directories (Viscosity,
/// Tunnelblick, OpenVPN Connect, OpenVPN, WireGuard, Downloads) for importable VPN configs.
pub(crate) struct DiscoverProfiles {
    pub(crate) family: Arc<Family>,
}

impl Verb for DiscoverProfiles {
    const NAME: &'static str = "vpn.profiles.discover.v1";
    type Input = NoArguments;
    type Output = ProfilesDiscovered;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Scan common local VPN client locations (Viscosity, Tunnelblick, OpenVPN, WireGuard) for importable configs.",
            "Discover existing VPN profiles on this host before importing them via vpn.profile.upsert.v1.",
        )
        .prerequisite("host VPN client config directories are readable", None)
        .example(json!({}))
    }

    async fn run(
        &self,
        _input: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<ProfilesDiscovered>, VpnFailure> {
        let store = self.family.reach.profile_store.as_ref().ok_or_else(|| {
            VpnFailure::Control("multi-VPN profile store is not configured".into())
        })?;
        let (discovered, scanned_locations) =
            store.discover().await.map_err(VpnFailure::Control)?;
        let summary = format!(
            "Found {} importable VPN config(s) across {} location(s)",
            discovered.len(),
            scanned_locations.len()
        );
        let native = json!({
            "count": discovered.len(),
            "scanned": scanned_locations.len(),
        });
        Ok(Ran::new(
            ProfilesDiscovered {
                discovered,
                scanned_locations,
            },
            native,
            summary,
        ))
    }
}

pub(crate) fn register_discover(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            DiscoverProfiles {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(20);
            o.publishes = vec!["operation".into()];
        }),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugifies_viscosity_and_file_names_safely() {
        assert_eq!(
            slugify_profile_id("ie_tools_remote_access-micheal.reilly_vpn"),
            "ie-tools-remote-access-micheal-r"
        );
        assert_eq!(
            slugify_profile_id("  My Work VPN (Prod)! "),
            "my-work-vpn-prod"
        );
        assert_eq!(slugify_profile_id("___"), "vpn");
    }

    #[test]
    fn extracts_viscosity_display_name() {
        let conf =
            "#viscosity name Work Prod VPN\n#viscosity protocol openvpn\nremote vpn.example 1194\n";
        assert_eq!(parse_viscosity_name(conf).as_deref(), Some("Work Prod VPN"));
    }

    #[test]
    fn inlines_viscosity_external_files_and_rejects_parent_traversal() {
        let conf = "\
#viscosity name Work VPN
client
remote vpn.example 1194
ca ca.crt
cert \"cert.crt\"
key key.key
tls-auth ta.key 1
extra-certs ../secret.pem
";
        let base = Path::new("/tmp/viscosity/1");
        let inlined =
            inline_ovpn_external_files(conf, base, |p| match p.file_name()?.to_str()? {
                "ca.crt" => Some("MOCK-CA-DATA".into()),
                "cert.crt" => Some("MOCK-CERT-DATA".into()),
                "key.key" => Some("MOCK-KEY-DATA".into()),
                "ta.key" => Some("MOCK-TA-DATA".into()),
                "secret.pem" => Some("SHOULD_NOT_INLINE".into()),
                _ => None,
            });
        assert!(inlined.contains("<ca>\nMOCK-CA-DATA\n</ca>"));
        assert!(inlined.contains("<cert>\nMOCK-CERT-DATA\n</cert>"));
        assert!(inlined.contains("<key>\nMOCK-KEY-DATA\n</key>"));
        assert!(inlined.contains("key-direction 1\n<tls-auth>\nMOCK-TA-DATA\n</tls-auth>"));
        assert!(!inlined.contains("SHOULD_NOT_INLINE"));
        assert!(has_ovpn_external_files(conf));
        assert!(!has_ovpn_external_files(
            &inlined.replace("extra-certs ../secret.pem\n", "")
        ));
    }
}
