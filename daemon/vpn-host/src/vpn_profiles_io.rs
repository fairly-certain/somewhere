//! On-disk config and private auth models for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_vpn_types::VpnDriver;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct MultiConfigFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) default: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) http_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) socks_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) control_sock: String,
    #[serde(default)]
    pub(crate) profiles: Vec<StoredConfigProfile>,
    #[serde(default, flatten)]
    pub(crate) extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredConfigProfile {
    pub id: String,
    pub(crate) driver: VpnDriver,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) routing_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) control_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) synthetic_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) socks_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mfa_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) otp_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) password_binding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) openvpn_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mtu: Option<u16>,
    #[serde(default)]
    pub(crate) priority: i32,
    #[serde(default = "default_true")]
    pub(crate) enabled: bool,
    #[serde(default, flatten)]
    pub(crate) extra: BTreeMap<String, Value>,
}

fn default_true() -> bool {
    true
}

fn convert_config_driver(driver: sw_config::VpnDriver) -> VpnDriver {
    match driver {
        sw_config::VpnDriver::OpenVpn => VpnDriver::OpenVpn,
        sw_config::VpnDriver::WireGuard => VpnDriver::WireGuard,
        sw_config::VpnDriver::Tailscale => VpnDriver::Tailscale,
        sw_config::VpnDriver::OpenConnect => VpnDriver::OpenConnect,
        sw_config::VpnDriver::HostInterface => VpnDriver::HostInterface,
    }
}

impl StoredConfigProfile {
    /// Converts a declarative `[vpns.<id>]` profile from `config.toml` / `forge.yaml` into
    /// a [`StoredConfigProfile`] so `vpn.observe.v1` and `vpn.profiles.observe.v1` include
    /// declarative profiles alongside `vpns.yaml`.
    #[must_use]
    pub fn from_config_profile(id: String, prof: &sw_config::VpnProfile) -> Self {
        Self {
            id,
            driver: convert_config_driver(prof.driver),
            config_file: prof.config_file.clone(),
            target: prof.target.clone(),
            protocol: prof.protocol.clone(),
            routing_mode: Some(prof.routing_mode.as_str().to_owned()),
            state_dir: None,
            control_socket: None,
            domains: prof.domains.clone(),
            routes: prof.routes.clone(),
            dns: prof.dns.clone(),
            synthetic_prefix: prof.synthetic_prefix.clone(),
            socks_listen: prof.socks_listen.clone(),
            http_listen: prof.http_listen.clone(),
            auth_file: None,
            mfa_mode: None,
            otp_binding: prof.otp_binding.clone(),
            password_binding: prof.password_binding.clone(),
            openvpn_binary: prof.openvpn_binary.clone(),
            remote: None,
            mtu: None,
            priority: prof.priority,
            enabled: prof.enabled,
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct AuthFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) passphrase: String,
}

pub(crate) fn load_multi_config(path: &Path) -> Result<MultiConfigFile, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MultiConfigFile::default());
        }
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(MultiConfigFile::default());
    }
    sw_config::format::parse_document(path, &text)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
        .map(Ok)
        .unwrap_or_else(|| serde_json::from_str(&text))
        .map_err(|err| format!("parse {}: {err}", path.display()))
}

pub(crate) fn save_multi_config(path: &Path, cfg: &MultiConfigFile) -> Result<(), String> {
    let body =
        serde_json::to_string_pretty(cfg).map_err(|err| format!("serialize vpns.yaml: {err}"))?;
    crate::io::replace_private(path, format!("{body}\n").as_bytes())
        .map_err(|err| format!("write {}: {err}", path.display()))
}

pub(crate) fn read_auth_file(path: Option<&str>) -> Option<AuthFile> {
    let p = path.filter(|s| !s.is_empty())?;
    let text = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&text).ok()
}
