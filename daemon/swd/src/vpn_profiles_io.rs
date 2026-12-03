//! On-disk config and private auth models for [`crate::vpn_profiles::HostVpnProfileStore`].

use std::path::Path;

use serde::{Deserialize, Serialize};
use sw_family_vpn::VpnDriver;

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredConfigProfile {
    pub(crate) id: String,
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
}

fn default_true() -> bool {
    true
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
    serde_saphyr::from_str(&text)
        .or_else(|_| serde_json::from_str(&text))
        .map_err(|err| format!("parse {}: {err}", path.display()))
}

pub(crate) fn save_multi_config(path: &Path, cfg: &MultiConfigFile) -> Result<(), String> {
    let body =
        serde_json::to_string_pretty(cfg).map_err(|err| format!("serialize vpns.yaml: {err}"))?;
    crate::approvals::replace_private(path, format!("{body}\n").as_bytes())
        .map_err(|err| format!("write {}: {err}", path.display()))
}

pub(crate) fn read_auth_file(path: Option<&str>) -> Option<AuthFile> {
    let p = path.filter(|s| !s.is_empty())?;
    let text = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(&text).ok()
}
