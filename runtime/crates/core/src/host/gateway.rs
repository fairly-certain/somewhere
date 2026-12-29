//! Gateway configuration, probe requirements, and validation (`runtime/internal/gateway`).

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{CoreError, CoreResult};

/// Effective gateway routing modes.
pub const MODE_DIRECT: &str = "direct";
pub const MODE_FORWARD: &str = "forward";
pub const MODE_DOWN: &str = "down";

/// Non-secret gateway configuration (`gateway.Config`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfig {
    #[serde(rename = "MacSSHTarget")]
    pub mac_ssh_target: String,
    #[serde(rename = "BridgeAddress")]
    pub bridge_address: String,
    #[serde(rename = "SocksPort")]
    pub socks_port: u16,
    #[serde(rename = "DatabaseHost", default)]
    pub database_host: String,
    #[serde(rename = "DatabasePort", default)]
    pub database_port: u16,
    #[serde(rename = "RegistryProbeURL", default)]
    pub registry_probe_url: String,
    #[serde(rename = "GitSSHHost", default)]
    pub git_ssh_host: String,
    #[serde(rename = "GitSSHPort", default)]
    pub git_ssh_port: u16,
    #[serde(rename = "StateDir")]
    pub state_dir: String,
}

impl GatewayConfig {
    /// Validates bridge IP, ports, and optional registry probe URL scheme.
    pub fn validate(&self) -> CoreResult<()> {
        if self.bridge_address.parse::<IpAddr>().is_err() {
            return Err(CoreError::invalid(
                "SW_GATEWAY_CONFIG_INVALID",
                format!("invalid bridge address {:?}", self.bridge_address),
            ));
        }
        if self.socks_port == 0 {
            return Err(CoreError::invalid(
                "SW_GATEWAY_CONFIG_INVALID",
                "socks_port must be greater than 0",
            ));
        }
        if !self.registry_probe_url.is_empty() {
            let parsed = Url::parse(&self.registry_probe_url).map_err(|err| {
                CoreError::invalid(
                    "SW_GATEWAY_CONFIG_INVALID",
                    format!("invalid registry probe URL: {err}"),
                )
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(CoreError::invalid(
                    "SW_GATEWAY_CONFIG_INVALID",
                    format!(
                        "registry probe URL must use http/https, got {}",
                        parsed.scheme()
                    ),
                ));
            }
        }
        if self.state_dir.is_empty() {
            return Err(CoreError::invalid(
                "SW_GATEWAY_CONFIG_INVALID",
                "gateway state_dir must not be empty",
            ));
        }
        Ok(())
    }

    pub fn socks_address(&self) -> String {
        format!("{}:{}", self.bridge_address, self.socks_port)
    }

    pub fn socks_url(&self) -> String {
        format!("socks5://{}", self.socks_address())
    }

    pub fn database_forward_address(&self) -> Option<String> {
        (!self.bridge_address.is_empty() && self.database_port > 0)
            .then(|| format!("{}:{}", self.bridge_address, self.database_port))
    }

    pub fn socket_path(&self) -> PathBuf {
        PathBuf::from(&self.state_dir).join("gateway.sock")
    }

    pub fn state_file_path(&self) -> PathBuf {
        PathBuf::from(&self.state_dir).join("gateway.json")
    }

    pub fn default_requirements(&self) -> ProbeRequirements {
        ProbeRequirements {
            database: !self.database_host.is_empty() && self.database_port > 0,
            registry: true,
            git: true,
        }
    }
}

/// Reachability of each private endpoint along one route (`gateway.Probes`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probes {
    pub database: bool,
    pub registry: bool,
    pub git: bool,
}

/// Private services required before running a command (`gateway.Requirements`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRequirements {
    pub database: bool,
    pub registry: bool,
    pub git: bool,
}

impl ProbeRequirements {
    pub fn satisfied_by(self, probes: Probes) -> bool {
        (!self.database || probes.database)
            && (!self.registry || probes.registry)
            && (!self.git || probes.git)
    }
}

/// Reported gateway status (`gateway.Status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStatus {
    pub mode: String,
    pub direct: Probes,
    pub forward: Probes,
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_address: Option<String>,
    #[serde(default)]
    pub socks_external: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_address: Option<String>,
}
