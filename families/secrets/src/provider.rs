//! Provider-agnostic [`SecretProvider`] trait, capability flags, and health vocabulary.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sw_compute::{Clock, ProcessRunner, ResolvedSecret, SecretKind};
use sw_config::{SecretBindingConfig, SecretBindingKind, SecretProviderConfig, SecretProviderKind};
use sw_kernel_types::EffectFuture;
use sw_verb::schemars::JsonSchema;

use crate::failure::SecretError;
use crate::providers::{
    BitwardenProvider, EnvFileProvider, KeychainProvider, OnePasswordProvider,
    SecretServiceProvider,
};

/// Operational health state of a configured secret provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ProviderState {
    Ready,
    Locked,
    MissingCli,
    Unauthenticated,
    Unsupported,
    Error,
}

impl ProviderState {
    /// Canonical string representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Locked => "locked",
            Self::MissingCli => "missing_cli",
            Self::Unauthenticated => "unauthenticated",
            Self::Unsupported => "unsupported",
            Self::Error => "error",
        }
    }
}

/// Capabilities supported by one secret provider implementation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ProviderCaps {
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    pub supports_otp: bool,
    pub biometric: bool,
    pub list_items: bool,
}

/// Non-secret metadata for one discoverable item inside a secret provider (for Desktop/CLI pickers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct SecretItemMeta {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    pub has_otp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Health observation for one configured secret provider (non-secret metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ProviderHealth {
    pub id: String,
    pub kind: String,
    pub state: ProviderState,
    pub capabilities: ProviderCaps,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Pluggable host-side secret provider (1Password, Bitwarden, Keychain, Secret Service, env-file).
pub trait SecretProvider: Send + Sync + fmt::Debug {
    /// Configured provider instance ID.
    fn id(&self) -> &str;

    /// Canonical kind name (`1password`, `bitwarden`, `keychain`, `secret-service`, `env-file`).
    fn kind(&self) -> &'static str;

    /// Supported provider capabilities.
    fn capabilities(&self) -> ProviderCaps;

    /// Checks whether the provider is installed, authenticated, and unlocked.
    fn health<'a>(&'a self) -> EffectFuture<'a, ProviderHealth>;

    /// Resolves one named binding into zeroize-on-drop [`ResolvedSecret`] bytes.
    fn resolve<'a>(
        &'a self,
        binding: &'a SecretBindingConfig,
    ) -> EffectFuture<'a, Result<ResolvedSecret, SecretError>>;

    /// Lists non-secret item metadata (titles, IDs, whether OTP is present — never values).
    fn list_items<'a>(
        &'a self,
        _query: Option<&'a str>,
    ) -> EffectFuture<'a, Result<Vec<SecretItemMeta>, SecretError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Stores a secret value in this provider without logging or passing secret bytes on argv.
    fn store<'a>(
        &'a self,
        _item: &'a str,
        _account: Option<&'a str>,
        _secret: &'a str,
    ) -> EffectFuture<'a, Result<(), SecretError>> {
        let provider = self.id().to_owned();
        let kind = self.kind();
        Box::pin(async move {
            Err(SecretError::ProviderUnavailable {
                provider,
                message: format!("secret provider kind {kind:?} does not support writing secrets"),
            })
        })
    }
}

/// Maps a configured binding kind onto the compute layer's [`SecretKind`].
pub(crate) fn compute_kind(kind: SecretBindingKind) -> SecretKind {
    match kind {
        SecretBindingKind::Secret => SecretKind::Secret,
        SecretBindingKind::Otp => SecretKind::Otp,
        SecretBindingKind::UsernamePassword => SecretKind::UsernamePassword,
        SecretBindingKind::SshKey => SecretKind::SshKey,
        SecretBindingKind::CertBundle => SecretKind::CertBundle,
    }
}

/// Opens a configured secret provider over `runner`, `clock`, and `home`.
#[must_use]
pub fn open_provider(
    id: String,
    config: SecretProviderConfig,
    home: PathBuf,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
) -> Arc<dyn SecretProvider> {
    match config.kind {
        SecretProviderKind::OnePassword => {
            Arc::new(OnePasswordProvider::new(id, config, runner, clock))
        }
        SecretProviderKind::Bitwarden => {
            Arc::new(BitwardenProvider::new(id, config, runner, clock))
        }
        SecretProviderKind::Keychain => Arc::new(KeychainProvider::new(id, config, runner)),
        SecretProviderKind::SecretService => {
            Arc::new(SecretServiceProvider::new(id, config, runner))
        }
        SecretProviderKind::EnvFile => Arc::new(EnvFileProvider::new(id, config, home)),
    }
}
