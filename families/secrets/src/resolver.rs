//! Live-reloadable [`SecretsRegistry`] implementing [`sw_compute::SecretReader`] with strict
//! Context isolation and policy enforcement, plus persistence and safe host-command seams.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use sw_compute::{
    Clock, ProcessError, ProcessRunner, ResolvedSecret, SecretBindingMeta, SecretBytes, SecretKind,
    SecretPolicy, SecretReader,
};
use sw_config::{
    ContextConfig, SecretBindingConfig, SecretBindingPolicy, SecretProviderConfig, SecretsConfig,
};
use sw_kernel_types::EffectFuture;
use sw_verb::schemars::JsonSchema;

use crate::failure::SecretError;
use crate::provider::{
    ProviderHealth, SecretItemMeta, SecretProvider, compute_kind, open_provider,
};

/// Non-secret row published into the `secrets_bindings` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct BindingRow {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub item: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub kind: String,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Persistence seam implemented by `swd` to save secret provider and binding edits durably
/// without touching user comments in `config.toml`.
pub trait SecretsConfigStore: Send + Sync + fmt::Debug {
    fn upsert_provider(
        &self,
        context: Option<&str>,
        id: &str,
        provider: &SecretProviderConfig,
    ) -> Result<(), String>;

    fn remove_provider(&self, context: Option<&str>, id: &str) -> Result<bool, String>;

    fn upsert_binding(
        &self,
        context: Option<&str>,
        name: &str,
        binding: &SecretBindingConfig,
    ) -> Result<(), String>;

    fn remove_binding(&self, context: Option<&str>, name: &str) -> Result<bool, String>;
}

/// Output of one host command executed via [`SecretCommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretCommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Host command execution seam implemented by `swd` for `secrets.run.v1`.
///
/// Resolved secrets travel strictly in `env` (never argv) and are scrubbed from stdout/stderr
/// before returning to the caller.
pub trait SecretCommandRunner: Send + Sync + fmt::Debug {
    fn run<'a>(
        &'a self,
        argv: &'a [String],
        cwd: Option<&'a str>,
        env: Vec<(String, SecretBytes)>,
        timeout_seconds: u64,
    ) -> EffectFuture<'a, Result<SecretCommandOutput, String>>;
}

#[derive(Debug, Default, Clone)]
struct RegistryState {
    host: SecretsConfig,
    contexts: BTreeMap<String, (SecretsConfig, bool)>,
}

/// Live-reloadable registry of configured secret providers and named bindings across contexts.
pub struct SecretsRegistry {
    state: RwLock<RegistryState>,
    home: PathBuf,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for SecretsRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        f.debug_struct("SecretsRegistry")
            .field("host_providers", &guard.host.providers.len())
            .field("host_bindings", &guard.host.bindings.len())
            .field("contexts", &guard.contexts.len())
            .finish()
    }
}

impl SecretsRegistry {
    /// Builds a registry from host `secrets` config and all configured `contexts`.
    #[must_use]
    pub fn new(
        host: SecretsConfig,
        contexts: &BTreeMap<String, ContextConfig>,
        home: PathBuf,
        runner: Arc<dyn ProcessRunner>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let ctx_map = contexts
            .iter()
            .map(|(name, cfg)| {
                (
                    name.clone(),
                    (cfg.secrets.clone(), cfg.inherit_host_secrets),
                )
            })
            .collect();
        Self {
            state: RwLock::new(RegistryState {
                host,
                contexts: ctx_map,
            }),
            home,
            runner,
            clock,
        }
    }

    /// Checks whether a provider ID exists in `context` (or host providers).
    #[must_use]
    pub fn has_provider(&self, context: Option<&str>, provider_id: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default")
            && let Some((ctx_cfg, _)) = guard.contexts.get(ctx)
            && ctx_cfg.providers.contains_key(provider_id)
        {
            return true;
        }
        guard.host.providers.contains_key(provider_id)
    }

    /// Inserts or updates a provider in memory after durable sidecar write succeeds.
    pub fn apply_provider_upsert(
        &self,
        context: Option<&str>,
        id: String,
        provider: SecretProviderConfig,
    ) {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
            let entry = guard
                .contexts
                .entry(ctx.to_owned())
                .or_insert_with(|| (SecretsConfig::default(), false));
            entry.0.providers.insert(id, provider);
        } else {
            guard.host.providers.insert(id, provider);
        }
    }

    /// Removes a provider in memory after durable sidecar write succeeds.
    pub fn apply_provider_remove(&self, context: Option<&str>, id: &str) -> bool {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
            guard
                .contexts
                .get_mut(ctx)
                .and_then(|(cfg, _)| cfg.providers.remove(id))
                .is_some()
        } else {
            guard.host.providers.remove(id).is_some()
        }
    }

    /// Returns true if any binding in `context` (or host) still references `provider_id`.
    #[must_use]
    pub fn provider_in_use(&self, context: Option<&str>, provider_id: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
            return guard
                .contexts
                .get(ctx)
                .is_some_and(|(cfg, _)| cfg.bindings.values().any(|b| b.provider == provider_id));
        }
        guard
            .host
            .bindings
            .values()
            .any(|b| b.provider == provider_id)
            || guard.contexts.values().any(|(cfg, _)| {
                !cfg.providers.contains_key(provider_id)
                    && cfg.bindings.values().any(|b| b.provider == provider_id)
            })
    }

    /// Lists non-secret item metadata (titles, IDs, `has_otp`) from one configured provider.
    pub async fn list_provider_items(
        &self,
        context: Option<&str>,
        provider_id: &str,
        query: Option<&str>,
    ) -> Result<Vec<SecretItemMeta>, SecretError> {
        let cfg = {
            let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
            if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
                guard
                    .contexts
                    .get(ctx)
                    .and_then(|(c, _)| c.providers.get(provider_id))
                    .or_else(|| guard.host.providers.get(provider_id))
                    .cloned()
            } else {
                guard.host.providers.get(provider_id).cloned()
            }
        }
        .ok_or_else(|| SecretError::ProviderUnavailable {
            provider: provider_id.to_owned(),
            message: "provider is not configured".into(),
        })?;
        let provider = open_provider(
            provider_id.to_owned(),
            cfg,
            self.home.clone(),
            self.runner.clone(),
            self.clock.clone(),
        );
        provider.list_items(query).await
    }

    /// Opens one configured provider by ID in `context` (falling back to host providers).
    pub fn open_provider_by_id(
        &self,
        context: Option<&str>,
        provider_id: &str,
    ) -> Option<Arc<dyn SecretProvider>> {
        let cfg = {
            let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
            if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
                guard
                    .contexts
                    .get(ctx)
                    .and_then(|(c, _)| c.providers.get(provider_id))
                    .or_else(|| guard.host.providers.get(provider_id))
                    .cloned()
            } else {
                guard.host.providers.get(provider_id).cloned()
            }
        }?;
        Some(open_provider(
            provider_id.to_owned(),
            cfg,
            self.home.clone(),
            self.runner.clone(),
            self.clock.clone(),
        ))
    }

    /// Returns all configured providers visible to `context` as `(id, SecretProviderConfig)`.
    #[must_use]
    pub fn configured_providers(
        &self,
        context: Option<&str>,
    ) -> Vec<(String, SecretProviderConfig)> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        let mut merged = guard.host.providers.clone();
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default")
            && let Some((cfg, _)) = guard.contexts.get(ctx)
        {
            for (k, v) in &cfg.providers {
                merged.insert(k.clone(), v.clone());
            }
        }
        merged.into_iter().collect()
    }

    /// Inserts or updates a binding in memory after durable config write succeeds.
    pub fn apply_upsert(&self, context: Option<&str>, name: String, binding: SecretBindingConfig) {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
            let entry = guard
                .contexts
                .entry(ctx.to_owned())
                .or_insert_with(|| (SecretsConfig::default(), false));
            entry.0.bindings.insert(name, binding);
        } else {
            guard.host.bindings.insert(name, binding);
        }
    }

    /// Removes a binding in memory after durable config write succeeds.
    pub fn apply_remove(&self, context: Option<&str>, name: &str) -> bool {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        if let Some(ctx) = context.filter(|c| !c.is_empty() && *c != "default") {
            guard
                .contexts
                .get_mut(ctx)
                .and_then(|(cfg, _)| cfg.bindings.remove(name))
                .is_some()
        } else {
            guard.host.bindings.remove(name).is_some()
        }
    }

    /// Lists all configured bindings (metadata only, never secret values) in deterministic order.
    #[must_use]
    pub fn list_bindings(&self, context_filter: Option<&str>) -> Vec<BindingRow> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        let mut rows = Vec::new();
        let include_host = match context_filter {
            None | Some("") | Some("default") => true,
            Some(ctx) => guard.contexts.get(ctx).is_some_and(|(_, inherit)| *inherit),
        };
        if include_host {
            for (name, b) in &guard.host.bindings {
                rows.push(binding_row(None, name, b));
            }
        }
        for (ctx, (cfg, _)) in &guard.contexts {
            if let Some(wanted) = context_filter.filter(|c| !c.is_empty())
                && wanted != ctx
            {
                continue;
            }
            for (name, b) in &cfg.bindings {
                rows.push(binding_row(Some(ctx), name, b));
            }
        }
        rows
    }

    /// Probes every configured provider's live health in `context` (or across all scopes).
    pub async fn observe_providers(&self, context_filter: Option<&str>) -> Vec<ProviderHealth> {
        let specs: Vec<(String, SecretProviderConfig)> = {
            let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
            let mut merged: BTreeMap<String, SecretProviderConfig> = guard.host.providers.clone();
            for (ctx, (cfg, _)) in &guard.contexts {
                if let Some(wanted) = context_filter.filter(|c| !c.is_empty())
                    && wanted != ctx
                {
                    continue;
                }
                for (id, p) in &cfg.providers {
                    merged.insert(id.clone(), p.clone());
                }
            }
            merged.into_iter().collect()
        };
        let mut out = Vec::with_capacity(specs.len());
        for (id, cfg) in specs {
            let provider = open_provider(
                id,
                cfg,
                self.home.clone(),
                self.runner.clone(),
                self.clock.clone(),
            );
            out.push(provider.health().await);
        }
        out
    }

    /// Looks up a binding and its provider strictly within `context`.
    fn lookup_binding(
        &self,
        context: &str,
        binding_name: &str,
    ) -> Result<(SecretBindingConfig, Arc<dyn SecretProvider>), SecretError> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        let is_default = context.is_empty() || context == "default";
        let (binding, provider_cfg) = if !is_default {
            if let Some((ctx_cfg, inherit)) = guard.contexts.get(context) {
                if let Some(b) = ctx_cfg.bindings.get(binding_name) {
                    let p = ctx_cfg
                        .providers
                        .get(&b.provider)
                        .or_else(|| guard.host.providers.get(&b.provider))
                        .cloned()
                        .ok_or_else(|| SecretError::ProviderUnavailable {
                            provider: b.provider.clone(),
                            message: "provider is not configured".into(),
                        })?;
                    (b.clone(), p)
                } else if *inherit {
                    let b = guard.host.bindings.get(binding_name).ok_or_else(|| {
                        SecretError::BindingNotFound {
                            context: context.to_owned(),
                            binding: binding_name.to_owned(),
                        }
                    })?;
                    let p = guard
                        .host
                        .providers
                        .get(&b.provider)
                        .cloned()
                        .ok_or_else(|| SecretError::ProviderUnavailable {
                            provider: b.provider.clone(),
                            message: "provider is not configured".into(),
                        })?;
                    (b.clone(), p)
                } else if guard.host.bindings.contains_key(binding_name) {
                    return Err(SecretError::ContextViolation {
                        context: context.to_owned(),
                        binding: binding_name.to_owned(),
                    });
                } else {
                    return Err(SecretError::BindingNotFound {
                        context: context.to_owned(),
                        binding: binding_name.to_owned(),
                    });
                }
            } else if guard.host.bindings.contains_key(binding_name) {
                return Err(SecretError::ContextViolation {
                    context: context.to_owned(),
                    binding: binding_name.to_owned(),
                });
            } else {
                return Err(SecretError::BindingNotFound {
                    context: context.to_owned(),
                    binding: binding_name.to_owned(),
                });
            }
        } else {
            let b = guard.host.bindings.get(binding_name).ok_or_else(|| {
                SecretError::BindingNotFound {
                    context: "default".into(),
                    binding: binding_name.to_owned(),
                }
            })?;
            let p = guard
                .host
                .providers
                .get(&b.provider)
                .cloned()
                .ok_or_else(|| SecretError::ProviderUnavailable {
                    provider: b.provider.clone(),
                    message: "provider is not configured".into(),
                })?;
            (b.clone(), p)
        };
        let provider = open_provider(
            binding.provider.clone(),
            provider_cfg,
            self.home.clone(),
            self.runner.clone(),
            self.clock.clone(),
        );
        Ok((binding, provider))
    }

    /// Resolves a named binding in `context`, enforcing policy and optional expected kind.
    pub async fn resolve_named(
        &self,
        context: &str,
        binding_name: &str,
        expected: Option<SecretKind>,
    ) -> Result<ResolvedSecret, SecretError> {
        let (binding, provider) = self.lookup_binding(context, binding_name)?;
        if binding.policy == SecretBindingPolicy::Deny {
            return Err(SecretError::Denied {
                binding: binding_name.to_owned(),
            });
        }
        let actual_kind = compute_kind(binding.kind);
        if let Some(wanted) = expected
            && wanted != actual_kind
        {
            return Err(SecretError::KindMismatch {
                binding: binding_name.to_owned(),
                expected: wanted.as_str(),
                actual: actual_kind.as_str(),
            });
        }
        provider.resolve(&binding).await
    }

    /// Returns non-secret binding metadata if `binding_name` is visible in `context`.
    #[must_use]
    pub fn meta_in_context(&self, context: &str, binding_name: &str) -> Option<SecretBindingMeta> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        let is_default = context.is_empty() || context == "default";
        let (ctx_label, b) = if !is_default {
            let (ctx_cfg, inherit) = guard.contexts.get(context)?;
            if let Some(b) = ctx_cfg.bindings.get(binding_name) {
                (Some(context.to_owned()), b)
            } else if *inherit {
                (None, guard.host.bindings.get(binding_name)?)
            } else {
                return None;
            }
        } else {
            (None, guard.host.bindings.get(binding_name)?)
        };
        Some(SecretBindingMeta {
            name: binding_name.to_owned(),
            provider: b.provider.clone(),
            kind: compute_kind(b.kind),
            policy: config_policy_to_compute(b.policy),
            context: ctx_label,
            tags: b.tags.clone(),
        })
    }
}

impl SecretReader for SecretsRegistry {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        self.secret_in_context("default", name)
    }

    fn secret_in_context<'a>(
        &'a self,
        context: &'a str,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            let clean = name.strip_prefix("binding:").unwrap_or(name);
            let resolved = self
                .resolve_named(context, clean, None)
                .await
                .map_err(|err| ProcessError::Spawn {
                    program: clean.to_owned(),
                    message: err.to_string(),
                })?;
            Ok(resolved.bytes.into_bytes())
        })
    }

    fn resolve_binding<'a>(
        &'a self,
        context: &'a str,
        binding: &'a str,
        expected: Option<SecretKind>,
    ) -> EffectFuture<'a, Result<ResolvedSecret, ProcessError>> {
        Box::pin(async move {
            let clean = binding.strip_prefix("binding:").unwrap_or(binding);
            self.resolve_named(context, clean, expected)
                .await
                .map_err(|err| ProcessError::Spawn {
                    program: clean.to_owned(),
                    message: err.to_string(),
                })
        })
    }

    fn binding_meta(&self, context: &str, binding: &str) -> Option<SecretBindingMeta> {
        let clean = binding.strip_prefix("binding:").unwrap_or(binding);
        self.meta_in_context(context, clean)
    }
}

fn binding_row(context: Option<&str>, name: &str, b: &SecretBindingConfig) -> BindingRow {
    let id = match context {
        Some(ctx) => format!("{ctx}/{name}"),
        None => name.to_owned(),
    };
    BindingRow {
        id,
        name: name.to_owned(),
        provider: b.provider.clone(),
        item: b.item.clone(),
        field: b.field.clone(),
        kind: b.kind.as_str().to_owned(),
        policy: b.policy.as_str().to_owned(),
        context: context.map(str::to_owned),
        tags: b.tags.clone(),
    }
}

fn config_policy_to_compute(policy: SecretBindingPolicy) -> SecretPolicy {
    match policy {
        SecretBindingPolicy::Ask => SecretPolicy::Ask,
        SecretBindingPolicy::Allow => SecretPolicy::Allow,
        SecretBindingPolicy::Deny => SecretPolicy::Deny,
    }
}
