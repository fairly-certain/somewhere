//! Configuration data structures matching `clients/cli/pkg/config/schema.go`.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::types_ext::{
    BundleDesiredConfig, BundleRegistryConfig, ContextConfig, DestinationOverride,
    parse_go_duration,
};
use crate::error::{CliError, CliResult};

/// Non-secret Somewhere configuration covering every key in `default-config.yaml` plus
/// dynamic daemon-owned sections.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Machine provider (`"apple"`, `"firecracker"`, or empty for host default).
    pub backend: String,
    /// Stack and env file paths.
    pub paths: Paths,
    /// Default editor command.
    pub editor: String,
    /// Default action for `sw open` (`"editor"` or `"terminal"`).
    pub open_action: String,
    /// Guest GitLab configuration.
    pub gitlab: GitLab,
    /// Guest port configuration.
    pub ports: Ports,
    /// Concurrency settings.
    pub concurrency: Concurrency,
    /// Database settings.
    pub database: Database,
    /// Guest and shared toolchain versions.
    pub toolchain: Toolchain,
    /// SSH fallback gateway settings for Linux hosts.
    pub gateway: Gateway,
    /// AWS session sync configuration.
    pub aws: AWS,
    /// Work VPN configuration.
    pub vpn: VPN,
    /// External credential store selection.
    pub accounts: Accounts,
    /// Corporate network probe and proxy settings.
    pub network: Network,
    /// Machine lifecycle and memory policy.
    pub machines: Machines,
    /// Firecracker runtime configuration.
    pub firecracker: Firecracker,
    /// Apple container configuration.
    pub apple: Apple,
    /// Fleet host label and peer port.
    pub fleet: Fleet,
    /// Local dashboard configuration.
    pub dashboard: Dashboard,
    /// Extension bundle ceilings.
    pub extensions: Extensions,
    /// Host updater release channel and convergence toggles.
    pub updates: Updates,
    /// Named bundle registries (daemon-owned dynamic section).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub bundle_registries: BTreeMap<String, BundleRegistryConfig>,
    /// Desired extension bundles (daemon-owned dynamic section).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, BundleDesiredConfig>,
    /// Named broker destination HTTPS base overrides (daemon-owned dynamic section).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub destinations: BTreeMap<String, DestinationOverride>,
    /// Default workspace context name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub default_context: String,
    /// Named multi-context workspace configurations.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, ContextConfig>,
    /// Daemon-owned compute provider instances (preserved verbatim when present).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<Value>,
    /// Daemon-owned VPN profile map (preserved verbatim when present).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vpns: BTreeMap<String, Value>,
}

/// Host updater release channel and convergence settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    /// `stable`, `beta`, `canary`, or `local`; empty means `stable`.
    pub channel: String,
    /// Release mirror or manifest URL (`https://` or `file:///`).
    pub manifest_url: String,
    /// Update check interval as a Go duration (`0` disables, empty defaults to `15m`).
    pub check_interval: String,
    /// Apply staged release automatically once daemon is idle.
    pub idle_auto_apply: bool,
    /// Enable experimental fleet convergence verbs.
    pub experimental_convergence: bool,
    /// Use live five-wave convergence executor when `experimental_convergence` is true.
    pub live_convergence: bool,
    /// Permitted OpenSSH SHA-256 dev signer fingerprints.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_dev_signers: Vec<String>,
}

impl Updates {
    /// Parses `check_interval`: `15m` when empty, `0` when off, error if `< 1m` or invalid.
    pub fn check_interval_duration(&self) -> CliResult<Duration> {
        let value = self.check_interval.trim();
        match value {
            "" => Ok(Duration::from_secs(15 * 60)),
            "0" => Ok(Duration::ZERO),
            _ => {
                let d = parse_go_duration(value).map_err(|_| {
                    CliError::new(
                        "SW_CONFIG_VALIDATION_FAILED",
                        "updates.check_interval must be 0 or a duration of at least a minute such as 15m",
                    )
                })?;
                if d.is_negative() || d.to_duration() < Duration::from_secs(60) {
                    return Err(CliError::new(
                        "SW_CONFIG_VALIDATION_FAILED",
                        "updates.check_interval must be 0 or a duration of at least a minute such as 15m",
                    ));
                }
                Ok(d.to_duration())
            }
        }
    }
}

/// Extension bundle resource ceilings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Extensions {
    /// Ceilings for untrusted bundles.
    pub untrusted: UntrustedCeilings,
}

/// Maximum resource requests allowed for untrusted bundles (`0` = daemon default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UntrustedCeilings {
    /// Memory ceiling in MiB (`0` or `16..=4096`).
    pub memory_mib: i64,
    /// CPU ceiling as percent of one CPU (`0` or `10..=400`).
    pub cpu_percent: i64,
    /// Task/process ceiling (`0` or `4..=256`).
    pub tasks: i64,
}

/// Firecracker runtime configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Firecracker {
    /// Admitted seed disk generation IDs.
    pub imported_base_generations: Vec<String>,
    /// Imported runtime machine IDs.
    pub imported_machine_ids: Vec<String>,
    /// Base refresh and artifact pinning settings.
    pub base: FirecrackerBase,
    /// Local `sw-machined` administration socket path.
    pub socket: String,
    /// CPU limit for cloned Firecracker machines.
    pub cpus: i64,
    /// Memory limit in MiB for cloned Firecracker machines.
    pub memory_mib: i64,
    /// Host gateway IPv4 address.
    pub host_address: String,
}

/// Firecracker base image artifact pins and volume sizes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirecrackerBase {
    /// Maximum age of cached base observation (`1h` when empty).
    pub freshness_expiry: String,
    /// Lowercase SHA-256 digest of imported bootstrap image manifest.
    pub image_sha256: String,
    /// Lowercase SHA-256 digest of imported kernel manifest.
    pub kernel_sha256: String,
    /// Lowercase SHA-256 digest of approved Firecracker VMM manifest.
    pub vmm_sha256: String,
    /// Root volume GiB (`1..=65536`).
    pub root_gib: i64,
    /// Database volume GiB (`1..=65536`).
    pub database_gib: i64,
    /// Containers volume GiB (`1..=65536`).
    pub containers_gib: i64,
    /// Optional companion executable path.
    pub companion: String,
    /// Optional provisioning archive path.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub provision_archive: String,
    /// Optional private database credential file path.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub credential_file: String,
}

impl FirecrackerBase {
    /// Parses `freshness_expiry`: `1h` when empty, error if non-positive or invalid.
    pub fn freshness_duration(&self) -> CliResult<Duration> {
        if self.freshness_expiry.is_empty() {
            return Ok(Duration::from_secs(3600));
        }
        let d = parse_go_duration(&self.freshness_expiry).map_err(|_| {
            CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "firecracker.base.freshness_expiry must be a positive Go duration",
            )
        })?;
        if d.is_negative() || d.to_duration().is_zero() {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "firecracker.base.freshness_expiry must be a positive Go duration",
            ));
        }
        Ok(d.to_duration())
    }
}

/// Apple container runtime configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Apple {
    /// Pinned OCI image reference (tag or digest, never `latest`).
    pub image: String,
    /// CPU count for new Apple container machines.
    pub cpus: i64,
}

/// Fleet host identity and peer listener port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fleet {
    /// Label of this host (empty = short hostname).
    pub local_name: String,
    /// Port for `swd --tailnet` peer routes.
    pub port: i64,
}

/// Local dashboard configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dashboard {
    /// Listen `host:port`.
    pub listen: String,
    /// Browser poll and snapshot cache interval as a Go duration.
    pub refresh: String,
    /// Open browser automatically when display is available.
    pub open: bool,
    /// Also listen on Tailscale via tsnet.
    pub tailnet: bool,
    /// Tailnet hostname when `tailnet` is true.
    pub tailnet_hostname: String,
}

impl Dashboard {
    /// Parses `refresh`; zero when empty.
    pub fn refresh_duration(&self) -> CliResult<Duration> {
        let value = self.refresh.trim();
        if value.is_empty() {
            return Ok(Duration::ZERO);
        }
        let d = parse_go_duration(value).map_err(|_| {
            CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "dashboard.refresh must be a positive duration such as 10s",
            )
        })?;
        if d.is_negative() || d.to_duration().is_zero() {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "dashboard.refresh must be a positive duration such as 10s",
            ));
        }
        Ok(d.to_duration())
    }
}

/// Machine lifecycle policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Machines {
    /// Idle sweep timeout (`"0"` or `"off"` disables).
    pub idle_timeout: String,
    /// Ticket memory cap in MiB on Apple container (`0` uncapped).
    pub memory_mib: i64,
    /// Host Git mirror refresh cadence (`"0"` disables).
    pub mirror_refresh: String,
}

impl Machines {
    /// Parses `mirror_refresh`: `0` when empty or `"0"`, else at least `1m`.
    pub fn mirror_refresh_duration(&self) -> CliResult<Duration> {
        let value = self.mirror_refresh.trim();
        if value.is_empty() || value == "0" {
            return Ok(Duration::ZERO);
        }
        let d = parse_go_duration(value).map_err(|_| {
            CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "machines.mirror_refresh must be a duration of at least 1m such as 15m, or 0 to turn the schedule off",
            )
        })?;
        if d.is_negative() || d.to_duration() < Duration::from_secs(60) {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "machines.mirror_refresh must be a duration of at least 1m such as 15m, or 0 to turn the schedule off",
            ));
        }
        Ok(d.to_duration())
    }

    /// Parses `idle_timeout`: `0` when empty, `"0"`, or `"off"`.
    pub fn idle_duration(&self) -> CliResult<Duration> {
        let value = self.idle_timeout.trim();
        if value.is_empty() || value == "0" || value == "off" {
            return Ok(Duration::ZERO);
        }
        let d = parse_go_duration(value).map_err(|_| {
            CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "machines.idle_timeout must be a duration such as 30m, or 0 to disable",
            )
        })?;
        if d.is_negative() {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "machines.idle_timeout must be a duration such as 30m, or 0 to disable",
            ));
        }
        Ok(d.to_duration())
    }
}

/// SSH fallback gateway settings for Linux hosts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gateway {
    /// SSH destination of the Mac gateway.
    pub mac_ssh_target: String,
    /// Local SOCKS proxy port.
    pub socks_port: i64,
}

/// Synthetic address pool configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VPNPool {
    /// `"lru"` or `"none"`.
    pub eviction: String,
    /// Utilisation warning threshold (`1..=100`).
    pub warn_percent: i64,
}

/// Work VPN configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VPN {
    /// `""`, `"none"`, `"external"`, or `"managed"`.
    pub mode: String,
    /// `"remote"`, `"local"`, or `"native"`.
    pub placement: String,
    /// Remote gateway Tailscale DNS name.
    pub remote_target: String,
    /// Synthetic IPv4 CIDR (`/16` to `/24` inside `198.18.0.0/15`).
    pub synthetic_prefix: String,
    /// Resolver guard scope (`"strict-only"`, `"all"`, or `"off"`).
    pub guards: String,
    /// Path to YAML hostname rules file.
    pub rules_file: String,
    /// Synthetic address pool tuning.
    pub pool: VPNPool,
    /// Reachability probe `host:port` targets.
    pub probe_targets: Vec<String>,
    /// Share native gateway over Tailscale via tsnet.
    pub tailnet_share: bool,
    /// Loopback UDP/TCP DNS listen address when `tailnet_share` is false.
    pub local_dns_addr: String,
}

impl VPN {
    /// Resolves `vpn.mode`, inferring `"managed"` when legacy config only sets `placement`.
    pub fn effective_mode(&self) -> &str {
        if !self.mode.is_empty() {
            return &self.mode;
        }
        if !self.placement.is_empty() {
            return "managed";
        }
        "none"
    }
}

/// External credential store selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Accounts {
    /// `"keychain"` or `"1password"`.
    pub store: String,
    /// 1Password vault name when `store == "1password"`.
    pub op_vault: String,
}

/// AWS session sync configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AWS {
    /// Temporary AWS profile name.
    pub profile: String,
    /// Optional base IAM profile.
    pub source_profile: String,
    /// AWS region.
    pub region: String,
    /// Optional SSH destination for AWS login/reads.
    pub source_ssh: String,
    /// Path to AWS credentials file on source host.
    pub credentials_file: String,
    /// Optional custom login command argv.
    pub login_command: Vec<String>,
    /// Sync configured profile during ticket provisioning.
    pub sync_on_provision: bool,
}

/// Corporate network probe and proxy configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    /// ProGet probe URL.
    pub proget_probe_url: String,
    /// GitLab SSH host.
    pub gitlab_ssh_host: String,
    /// GitLab SSH port.
    pub gitlab_ssh_port: i64,
    /// Optional PEM CA bundle path.
    pub ca_bundle_path: String,
    /// Propagate host HTTP(S)_PROXY/NO_PROXY into Linux guests.
    pub propagate_proxy: bool,
}

/// Stack and private env file paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Paths {
    /// Stack directory.
    pub stack_dir: String,
    /// Host copy of private `.env` file.
    pub env_file: String,
}

/// Guest GitLab configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitLab {
    /// SSH base URL for guest clones.
    pub ssh_base_url: String,
    /// Host read-only Git mirror URL (empty = default, `"off"` = disabled).
    pub mirror_url: String,
}

/// Guest port configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ports {
    /// Frontend dev server port.
    pub frontend: i64,
}

/// Concurrency limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Concurrency {
    /// Maximum concurrent repository inspections (`1..=64`).
    pub repositories: i64,
}

/// Remote and local PostgreSQL settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Database {
    /// Optional remote PostgreSQL host.
    pub host: String,
    /// Remote PostgreSQL port.
    pub port: i64,
    /// Optional remote database name.
    pub name: String,
    /// Optional remote database user.
    pub user: String,
    /// Guest local PostgreSQL host.
    pub local_host: String,
    /// Guest local PostgreSQL port.
    pub local_port: i64,
    /// Guest local database name.
    pub local_name: String,
    /// Guest local database owner role.
    pub local_user: String,
    /// Sensitive local database password (never printed).
    pub local_password: String,
    /// Default database schema.
    pub schema: String,
}

/// Toolchain versions installed in guests and shared with host agents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Toolchain {
    /// Default SDKMAN JDK identifier.
    pub java_services: String,
    /// Extra SDKMAN JDK identifiers.
    pub java_services_extra: Vec<String>,
    /// Maven version.
    pub maven: String,
    /// Default Node.js major version.
    pub node_default: String,
    /// Additional Node.js versions.
    pub node_extra: Vec<String>,
    /// pnpm version.
    pub pnpm: String,
    /// Yarn version.
    pub yarn: String,
    /// Exact Corepack semver (`x.y.z`).
    pub corepack: String,
    /// agent-browser version.
    pub agent_browser: String,
    /// Exact Chrome DevTools MCP semver (`x.y.z`).
    pub chrome_devtools_mcp: String,
    /// Guest build memory headroom in MiB (`0` = automatic).
    pub build_headroom_mib: i64,
    /// Maximum build duration inside a guest.
    pub build_timeout: String,
}

impl Toolchain {
    /// Parses `build_timeout`; zero when empty.
    pub fn build_timeout_duration(&self) -> CliResult<Duration> {
        let value = self.build_timeout.trim();
        if value.is_empty() {
            return Ok(Duration::ZERO);
        }
        let d = parse_go_duration(value).map_err(|_| {
            CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "toolchain.build_timeout must be a positive duration such as 30m",
            )
        })?;
        if d.is_negative() || d.to_duration().is_zero() {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                "toolchain.build_timeout must be a positive duration such as 30m",
            ));
        }
        Ok(d.to_duration())
    }
}
