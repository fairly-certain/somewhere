//! First-class pluggable secret providers and named bindings (`secrets:` in `config.toml` /
//! `forge.yaml`, plus per-context `contexts.<name>.secrets`).
//!
//! Configuration stores **non-secret metadata pointers only** (provider kind, vault/path,
//! item/field reference, expected secret kind, and approval policy). Secret material never
//! appears in host configuration files.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ConfigError;

/// Supported built-in secret provider kinds (Tier 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretProviderKind {
    /// 1Password CLI (`op`).
    #[serde(rename = "1password")]
    OnePassword,
    /// Bitwarden CLI (`bw`).
    Bitwarden,
    /// macOS login Keychain (`/usr/bin/security`).
    #[default]
    Keychain,
    /// Linux Freedesktop Secret Service (`secret-tool` / GNOME Keyring / KWallet).
    SecretService,
    /// Host `secrets.env` dotenv file (`0600`).
    EnvFile,
}

impl SecretProviderKind {
    /// Canonical config/wire name of the provider kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnePassword => "1password",
            Self::Bitwarden => "bitwarden",
            Self::Keychain => "keychain",
            Self::SecretService => "secret-service",
            Self::EnvFile => "env-file",
        }
    }
}

/// Kind of secret a named binding resolves to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretBindingKind {
    /// Arbitrary static secret (API token, password, database credential).
    #[default]
    Secret,
    /// Short-lived time-based one-time password (TOTP / 2FA code).
    Otp,
    /// Username + password pair.
    UsernamePassword,
    /// Private SSH key material.
    SshKey,
    /// TLS certificate/key bundle.
    CertBundle,
}

impl SecretBindingKind {
    /// Canonical config/wire name of the secret kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Otp => "otp",
            Self::UsernamePassword => "username_password",
            Self::SshKey => "ssh_key",
            Self::CertBundle => "cert_bundle",
        }
    }
}

/// Approval policy for consuming a named secret binding. Defaults to `ask` (safe by default).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretBindingPolicy {
    /// Prompt via `swd`'s Decision engine unless covered by a saved approval.
    #[default]
    Ask,
    /// Permit non-interactive resolution within the binding's Context and delegation ceiling.
    Allow,
    /// Refuse resolution unconditionally.
    Deny,
}

impl SecretBindingPolicy {
    /// Canonical config/wire name of the approval policy.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Configuration for one named secret provider instance (`secrets.providers.<id>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretProviderConfig {
    pub kind: SecretProviderKind,
    /// Optional vault name (for example a 1Password vault).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Optional authentication mode hint (`desktop-biometric`, `service-account`, `cli-session`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
    /// Optional account/server hint (for example 1Password `--account`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Optional file path for `env-file` providers (defaults to `~/.config/somewhere/secrets.env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional service prefix for OS keyring providers (`keychain`, `secret-service`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_prefix: Option<String>,
}

/// Non-secret pointer binding a logical name (`work-vpn-otp`) to an item in a secret provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBindingConfig {
    /// Provider ID declared in `[secrets.providers.<id>]`.
    pub provider: String,
    /// Item title, ID, keychain service/account, or env variable name inside `provider`.
    pub item: String,
    /// Optional specific field label/ID within `item` (defaults by kind/provider).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Optional named sub-fields (for example `{ username = "username", password = "password" }`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Optional vault override for providers that hold multiple vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Expected secret kind (`secret`, `otp`, `username_password`, `ssh_key`, `cert_bundle`).
    #[serde(default)]
    pub kind: SecretBindingKind,
    /// Approval policy (`ask` by default, `allow`, or `deny`).
    #[serde(default)]
    pub policy: SecretBindingPolicy,
    /// Optional descriptive tags (for example `["vpn", "work"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Top-level or per-context `secrets` configuration section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<String, SecretProviderConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bindings: BTreeMap<String, SecretBindingConfig>,
}

impl SecretsConfig {
    /// Returns `true` when neither providers nor bindings are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty() && self.bindings.is_empty()
    }
}

/// Validates a secret provider ID (`^[a-z0-9][a-z0-9_-]{0,31}$`).
#[must_use]
pub fn valid_secret_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Validates a secret binding name (`^[a-z0-9][a-z0-9._-]{0,63}$`).
#[must_use]
pub fn valid_secret_binding_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && !name.contains("..")
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_' | b'.')
        })
}

/// Parses and validates top-level `secrets` plus every context's `secrets` section.
pub(crate) fn parse_all_secrets(
    path: &Path,
    document: &Value,
    contexts: &BTreeMap<String, crate::ContextConfig>,
) -> Result<SecretsConfig, ConfigError> {
    let parsed = parse_secrets(path, document)?;
    for (ctx_name, ctx_cfg) in contexts {
        validate_secrets(
            path,
            &format!("contexts.{ctx_name}.secrets"),
            &ctx_cfg.secrets,
            Some(&parsed.providers),
        )?;
    }
    Ok(parsed)
}

/// Parses and validates the top-level `secrets` section from host configuration.
pub(crate) fn parse_secrets(path: &Path, document: &Value) -> Result<SecretsConfig, ConfigError> {
    let Some(raw) = document.get("secrets").filter(|v| !v.is_null()) else {
        return Ok(SecretsConfig::default());
    };
    let parsed: SecretsConfig = serde_json::from_value(raw.clone())
        .map_err(|e| ConfigError::validation(format!("{}: secrets: {e}", path.display())))?;
    validate_secrets(path, "secrets", &parsed, None)?;
    Ok(parsed)
}

/// Validates a [`SecretsConfig`], optionally allowing bindings to reference host-level providers.
pub fn validate_secrets(
    path: &Path,
    prefix: &str,
    cfg: &SecretsConfig,
    parent_providers: Option<&BTreeMap<String, SecretProviderConfig>>,
) -> Result<(), ConfigError> {
    for (id, provider) in &cfg.providers {
        if !valid_secret_provider_id(id) {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.providers.{id}: invalid provider ID (use 1-32 lowercase letters, digits, '-' or '_')",
                path.display()
            )));
        }
        if let Some(auth_mode) = provider
            .auth_mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !matches!(
                auth_mode,
                "desktop-biometric" | "service-account" | "cli-session"
            )
        {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.providers.{id}.auth_mode: unknown mode {auth_mode:?} (use desktop-biometric, service-account, or cli-session)",
                path.display()
            )));
        }
    }

    for (name, binding) in &cfg.bindings {
        if !valid_secret_binding_name(name) {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.bindings.{name}: invalid binding name (use 1-64 lowercase letters, digits, '-', '_' or '.')",
                path.display()
            )));
        }
        let provider_id = binding.provider.trim();
        if provider_id.is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.bindings.{name}.provider must not be empty",
                path.display()
            )));
        }
        let known_provider = cfg.providers.contains_key(provider_id)
            || parent_providers.is_some_and(|p| p.contains_key(provider_id));
        if !known_provider {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.bindings.{name}.provider references unknown provider {provider_id:?}",
                path.display()
            )));
        }
        if binding.item.trim().is_empty() {
            return Err(ConfigError::validation(format!(
                "{}: {prefix}.bindings.{name}.item must not be empty",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load;

    #[test]
    fn parses_toml_providers_and_bindings_with_ask_default() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
[secrets.providers.work-op]
kind = "1password"
vault = "Work"
auth_mode = "desktop-biometric"

[secrets.providers.host-keyring]
kind = "keychain"

[secrets.bindings.work-vpn-otp]
provider = "work-op"
item = "Corp OpenVPN"
kind = "otp"
tags = ["vpn", "work"]

[secrets.bindings.api-token]
provider = "host-keyring"
item = "corp-api"
field = "token"
policy = "allow"
"#,
        )
        .unwrap();

        let cfg = load(&cfg_path).unwrap();
        assert_eq!(cfg.secrets.providers.len(), 2);
        assert_eq!(
            cfg.secrets.providers["work-op"].kind,
            SecretProviderKind::OnePassword
        );
        let otp = &cfg.secrets.bindings["work-vpn-otp"];
        assert_eq!(otp.kind, SecretBindingKind::Otp);
        assert_eq!(otp.policy, SecretBindingPolicy::Ask);
        assert_eq!(otp.tags, vec!["vpn", "work"]);
        assert_eq!(
            cfg.secrets.bindings["api-token"].policy,
            SecretBindingPolicy::Allow
        );
    }

    #[test]
    fn rejects_binding_referencing_unknown_provider() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
[secrets.bindings.orphan]
provider = "missing-vault"
item = "Anything"
"#,
        )
        .unwrap();

        let err = load(&cfg_path).unwrap_err();
        assert!(err.to_string().contains("unknown provider"));
    }

    #[test]
    fn context_scoped_bindings_can_reference_context_or_host_providers() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
[secrets.providers.shared-op]
kind = "1password"
vault = "Shared"

[contexts.work.secrets.providers.work-bw]
kind = "bitwarden"

[contexts.work.secrets.bindings.work-vpn-otp]
provider = "work-bw"
item = "Work VPN"
kind = "otp"

[contexts.work.secrets.bindings.shared-token]
provider = "shared-op"
item = "Shared API"
"#,
        )
        .unwrap();

        let cfg = load(&cfg_path).unwrap();
        let work = &cfg.contexts["work"];
        assert_eq!(work.secrets.providers.len(), 1);
        assert_eq!(work.secrets.bindings.len(), 2);
        assert_eq!(
            work.secrets.bindings["work-vpn-otp"].policy,
            SecretBindingPolicy::Ask
        );
    }

    #[test]
    fn rejects_invalid_auth_mode_and_binding_name() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
[secrets.providers.bad]
kind = "1password"
auth_mode = "magic"
"#,
        )
        .unwrap();
        assert!(load(&cfg_path).is_err());

        assert!(valid_secret_binding_name("work-vpn-otp"));
        assert!(valid_secret_binding_name("corp.api_token"));
        assert!(!valid_secret_binding_name("../escape"));
        assert!(!valid_secret_binding_name("UPPER_CASE"));
    }
}
