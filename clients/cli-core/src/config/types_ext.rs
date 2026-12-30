//! Dynamic daemon-section config types and Go-style duration parser.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Per-context VPN settings (`contexts.<name>.vpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextVpnConfig {
    /// `"none"`, `"external"`, or `"managed"`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    /// Optional VPN profile name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub profile: String,
}

impl ContextVpnConfig {
    /// Normalized VPN mode, defaulting empty to `"none"`.
    pub fn effective_mode(&self) -> &str {
        let trimmed = self.mode.trim();
        if trimmed.is_empty() { "none" } else { trimmed }
    }
}

/// Per-context external integration overrides (`contexts.<name>.integrations`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextIntegrationsConfig {
    /// GitLab SSH base URL override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gitlab_ssh_base_url: String,
    /// GitLab HTTP(S) URL override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gitlab_url: String,
    /// YouTrack base URL override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub youtrack_base_url: String,
    /// YouTrack server override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub youtrack_server: String,
    /// Jenkins URL override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub jenkins_url: String,
    /// Package registry URL override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub registry_url: String,
    /// AWS session profile override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub aws_profile: String,
    /// AWS source profile override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub aws_source_profile: String,
    /// AWS region override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub aws_region: String,
    /// GCP account email override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gcp_account: String,
    /// GCP configuration directory override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gcp_config_dir: String,
    /// Context URL domain override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url_domain: String,
    /// Context private env file override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub env_file: String,
    /// Context guest username override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub guest_user: String,
}

/// Named workspace context under `contexts:` in config.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextConfig {
    /// Optional legacy blueprint path (retired).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub blueprint: String,
    /// Primary workspace directory.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub directory: String,
    /// Additional workspace directories.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<String>,
    /// Context VPN settings.
    pub vpn: ContextVpnConfig,
    /// Provider instance IDs bound to this context.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    /// Path to `bundles.lock`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bundles_lock: String,
    /// Context-scoped desired bundles.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, BundleDesiredConfig>,
    /// Namespace for accounts in this context.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub accounts_namespace: String,
    /// Allowed broker destination names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// Optional external integration overrides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrations: Option<ContextIntegrationsConfig>,
    /// Workspace directory override.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub workspace_dir: String,
    /// Idle probe ports.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub idle_probe_ports: Vec<u16>,
}

impl ContextConfig {
    /// Returns `accounts_namespace`, defaulting to `context_name`.
    pub fn effective_accounts_namespace<'a>(&'a self, context_name: &'a str) -> &'a str {
        let ns = self.accounts_namespace.trim();
        if ns.is_empty() { context_name } else { ns }
    }

    /// Returns the effective `bundles.lock` path for this context.
    pub fn effective_bundles_lock(&self, context_name: &str, config_dir: &Path) -> PathBuf {
        let explicit = self.bundles_lock.trim();
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
        let bp = self.blueprint.trim();
        if !bp.is_empty() {
            let parent = Path::new(bp).parent().unwrap_or_else(|| Path::new("."));
            if parent != Path::new("")
                && (parent != Path::new(".") || bp.starts_with("./") || bp.starts_with(".\\"))
            {
                return parent.join("bundles.lock");
            }
        }
        let dir = self.directory.trim();
        if !dir.is_empty() {
            return Path::new(dir).join("bundles.lock");
        }
        config_dir
            .join("contexts")
            .join(context_name)
            .join("bundles.lock")
    }
}

/// Entry under `bundle_registries`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BundleRegistryConfig {
    /// `"oci"`, `"https"`, `"proget"`, or `"local"`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Registry URL (`https://` or `file:///`).
    pub url: String,
    /// Optional broker destination name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub broker_destination: String,
    /// Optional trusted signer keys.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_signers: Vec<String>,
}

impl BundleRegistryConfig {
    /// Effective registry kind, defaulting empty to `"oci"`.
    pub fn effective_kind(&self) -> &str {
        let trimmed = self.kind.trim();
        if trimmed.is_empty() { "oci" } else { trimmed }
    }
}

/// Entry under `bundles` or `contexts.<name>.bundles`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BundleDesiredConfig {
    /// Source registry name.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub registry: String,
    /// Bundle reference.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reference: String,
    /// Pinned version.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// `"trusted"` or `"untrusted"`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trust: String,
    /// Whether to auto-update.
    pub auto_update: bool,
    /// Free-form bundle settings.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, Value>,
}

impl BundleDesiredConfig {
    /// Effective bundle trust tier, defaulting empty to `"untrusted"`.
    pub fn effective_trust(&self) -> &str {
        let trimmed = self.trust.trim();
        if trimmed.is_empty() {
            "untrusted"
        } else {
            trimmed
        }
    }
}

/// Entry under `destinations.<name>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationOverride {
    /// HTTPS base URL override.
    pub base: String,
}

/// Signed Go-style duration (`"0"`, `"30m"`, `"1h15m"`, `"500ms"`, `"-5s"`, `"1.5h"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedDuration {
    negative: bool,
    nanos: u128,
}

impl ParsedDuration {
    pub(crate) fn is_negative(self) -> bool {
        self.negative && self.nanos > 0
    }

    pub(crate) fn to_duration(self) -> Duration {
        let secs = (self.nanos / 1_000_000_000) as u64;
        let sub = (self.nanos % 1_000_000_000) as u32;
        Duration::new(secs, sub)
    }
}

/// Parses a Go `time.ParseDuration` string into signed nanoseconds.
pub(crate) fn parse_go_duration(raw: &str) -> Result<ParsedDuration, ()> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err(());
    }
    let negative = if let Some(rest) = s.strip_prefix('-') {
        s = rest;
        true
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
        false
    } else {
        false
    };
    if s == "0" {
        return Ok(ParsedDuration {
            negative: false,
            nanos: 0,
        });
    }
    let mut total: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or(())?;
        if num_end == 0 {
            return Err(());
        }
        let num_str = &s[..num_end];
        if num_str == "." {
            return Err(());
        }
        s = &s[num_end..];
        let unit_end = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit = &s[..unit_end];
        s = &s[unit_end..];
        let scale: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return Err(()),
        };
        let (int_part, frac_part) = num_str.split_once('.').unwrap_or((num_str, ""));
        let int_val: u128 = if int_part.is_empty() {
            0
        } else {
            int_part.parse().map_err(|_| ())?
        };
        let mut part = int_val.checked_mul(scale).ok_or(())?;
        if !frac_part.is_empty() {
            let mut denom: u128 = 1;
            let mut frac_val: u128 = 0;
            for b in frac_part.bytes() {
                if !b.is_ascii_digit() {
                    return Err(());
                }
                if denom < 1_000_000_000_000 {
                    frac_val = frac_val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((b - b'0') as u128))
                        .ok_or(())?;
                    denom *= 10;
                }
            }
            let frac_nanos = frac_val.checked_mul(scale).ok_or(())? / denom;
            part = part.checked_add(frac_nanos).ok_or(())?;
        }
        total = total.checked_add(part).ok_or(())?;
    }
    Ok(ParsedDuration {
        negative,
        nanos: total,
    })
}
