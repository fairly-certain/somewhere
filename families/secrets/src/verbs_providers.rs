//! Provider management and metadata-only item discovery verbs:
//! `secrets.provider.upsert.v1`, `secrets.provider.delete.v1`, and `secrets.provider.items.v1`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_config::{SecretProviderConfig, SecretProviderKind, valid_secret_provider_id};
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::SecretsFailure;
use crate::provider::{ProviderHealth, SecretItemMeta};

fn effective_context<'a>(explicit: Option<&'a str>, call: &'a EffectCall<'a>) -> Option<&'a str> {
    if let Some(ctx) = explicit.map(str::trim).filter(|c| !c.is_empty()) {
        return (ctx != "default").then_some(ctx);
    }
    let c = call.context.as_str();
    (!c.is_empty() && c != "default").then_some(c)
}

fn parse_provider_kind(raw: &str) -> Result<SecretProviderKind, SecretsFailure> {
    match raw.trim() {
        "1password" => Ok(SecretProviderKind::OnePassword),
        "bitwarden" => Ok(SecretProviderKind::Bitwarden),
        "keychain" => Ok(SecretProviderKind::Keychain),
        "secret-service" => Ok(SecretProviderKind::SecretService),
        "env-file" => Ok(SecretProviderKind::EnvFile),
        other => Err(SecretsFailure::InvalidArguments(format!(
            "unknown secret provider kind {other:?} (use 1password, bitwarden, keychain, secret-service, or env-file)"
        ))),
    }
}

fn non_empty_trimmed(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// secrets.provider.upsert.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderUpsertArgs {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub vault: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub service_prefix: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ProviderUpsertOut {
    pub id: String,
    pub kind: String,
    pub providers: Vec<ProviderHealth>,
}

pub(crate) struct UpsertProvider {
    pub(crate) family: Arc<Family>,
}

impl Verb for UpsertProvider {
    const NAME: &'static str = "secrets.provider.upsert.v1";
    type Input = ProviderUpsertArgs;
    type Output = ProviderUpsertOut;
    type Class = IdempotentWrite;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Configure or update a named secret provider in ~/.config/somewhere/secrets.toml.",
            "Never directly: invoked by sw secrets providers add or Desktop Settings (person-configured password-manager setup).",
        )
        .prerequisite("none", None)
        .arguments(&[
            ("id", "Provider ID (1–32 lowercase letters, digits, '-', '_')."),
            ("kind", "Backend kind: 1password, bitwarden, keychain, secret-service, or env-file."),
            ("vault", "Optional default vault or folder name."),
            ("auth_mode", "Optional auth mode: desktop-biometric, service-account, or cli-session."),
            ("account", "Optional provider account shorthand."),
            ("path", "Env-file path when kind is env-file."),
            ("service_prefix", "Optional service prefix for Keychain or Secret Service."),
            ("context", "Optional Context override."),
        ])
        .example(json!({
            "id": "work-op",
            "kind": "1password",
            "vault": "Work",
            "auth_mode": "desktop-biometric"
        }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "providers".into(), "add".into()]),
            positional: vec!["id".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: ProviderUpsertArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<ProviderUpsertOut>, SecretsFailure> {
        let id = args.id.trim().to_owned();
        if !valid_secret_provider_id(&id) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid provider ID {id:?} (use 1-32 lowercase letters, digits, '-' or '_')"
            )));
        }
        let kind = parse_provider_kind(&args.kind)?;
        let auth_mode = non_empty_trimmed(args.auth_mode);
        if let Some(ref mode) = auth_mode
            && !matches!(
                mode.as_str(),
                "desktop-biometric" | "service-account" | "cli-session"
            )
        {
            return Err(SecretsFailure::InvalidArguments(format!(
                "unknown auth_mode {mode:?} (use desktop-biometric, service-account, or cli-session)"
            )));
        }
        let cfg = SecretProviderConfig {
            kind,
            vault: non_empty_trimmed(args.vault),
            auth_mode,
            account: non_empty_trimmed(args.account),
            path: non_empty_trimmed(args.path),
            service_prefix: non_empty_trimmed(args.service_prefix),
        };
        let ctx = effective_context(args.context.as_deref(), &call);
        self.family
            .config_store
            .upsert_provider(ctx, &id, &cfg)
            .map_err(SecretsFailure::Config)?;
        self.family
            .registry
            .apply_provider_upsert(ctx, id.clone(), cfg);
        let providers = self.family.registry.observe_providers(ctx).await;
        let kind_str = kind.as_str().to_owned();
        let summary = match providers.iter().find(|p| p.id == id) {
            Some(p) if p.state != crate::provider::ProviderState::Ready => {
                let why = p
                    .remediation
                    .as_deref()
                    .or(p.detail.as_deref())
                    .unwrap_or("provider is not ready yet");
                format!("Saved secret provider {id:?} ({kind_str}), but it needs attention: {why}")
            }
            _ => format!("Configured secret provider {id:?} ({kind_str})."),
        };
        let native = json!({ "id": id, "kind": kind_str });
        Ok(Ran::new(
            ProviderUpsertOut {
                id,
                kind: kind_str,
                providers,
            },
            native,
            summary,
        ))
    }
}

// ---------------------------------------------------------------------------
// secrets.provider.delete.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderDeleteArgs {
    pub id: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ProviderDeleteOut {
    pub id: String,
    pub removed: bool,
    pub providers: Vec<ProviderHealth>,
}

pub(crate) struct DeleteProvider {
    pub(crate) family: Arc<Family>,
}

impl Verb for DeleteProvider {
    const NAME: &'static str = "secrets.provider.delete.v1";
    type Input = ProviderDeleteArgs;
    type Output = ProviderDeleteOut;
    type Class = IdempotentWrite;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Remove an unused secret provider from ~/.config/somewhere/secrets.toml.",
            "Never directly: invoked by sw secrets providers remove or Desktop Settings.",
        )
        .prerequisite("no active secret binding references this provider", None)
        .arguments(&[
            ("id", "Configured secret provider ID to remove."),
            ("context", "Optional Context override."),
        ])
        .example(json!({ "id": "work-op" }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "providers".into(), "remove".into()]),
            positional: vec!["id".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: ProviderDeleteArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<ProviderDeleteOut>, SecretsFailure> {
        let id = args.id.trim().to_owned();
        if !valid_secret_provider_id(&id) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid provider ID {id:?}"
            )));
        }
        let ctx = effective_context(args.context.as_deref(), &call);
        if self.family.registry.provider_in_use(ctx, &id) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "secret provider {id:?} is still referenced by one or more bindings; unbind them first"
            )));
        }
        let removed_disk = self
            .family
            .config_store
            .remove_provider(ctx, &id)
            .map_err(SecretsFailure::Config)?;
        let removed_mem = self.family.registry.apply_provider_remove(ctx, &id);
        let removed = removed_disk || removed_mem;
        let providers = self.family.registry.observe_providers(ctx).await;
        let summary = if removed {
            format!("Removed secret provider {id:?}.")
        } else {
            format!("Secret provider {id:?} was already absent.")
        };
        let native = json!({ "id": id, "removed": removed });
        Ok(Ran::new(
            ProviderDeleteOut {
                id,
                removed,
                providers,
            },
            native,
            summary,
        ))
    }
}

// ---------------------------------------------------------------------------
// secrets.provider.items.v1
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ProviderItemsArgs {
    pub provider: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ProviderItemsOut {
    pub provider: String,
    pub items: Vec<SecretItemMeta>,
}

pub(crate) struct ListProviderItems {
    pub(crate) family: Arc<Family>,
}

impl Verb for ListProviderItems {
    const NAME: &'static str = "secrets.provider.items.v1";
    type Input = ProviderItemsArgs;
    type Output = ProviderItemsOut;
    type Class = RepeatableRead;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List non-secret item titles, vaults, and OTP presence in a configured secret provider.",
            "Never directly: invoked by sw secrets providers items or Desktop Settings item picker.",
        )
        .prerequisite("the secret provider exists and supports metadata item listing", None)
        .arguments(&[
            ("provider", "Configured secret provider ID."),
            ("query", "Optional case-insensitive title substring filter."),
            ("context", "Optional Context override."),
        ])
        .example(json!({ "provider": "work-op", "query": "vpn" }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "providers".into(), "items".into()]),
            positional: vec!["provider".into()],
            columns: vec!["title".into(), "vault".into(), "has_otp".into()],
        })
    }

    async fn run(
        &self,
        args: ProviderItemsArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<ProviderItemsOut>, SecretsFailure> {
        let provider = args.provider.trim().to_owned();
        if !valid_secret_provider_id(&provider) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid provider ID {provider:?}"
            )));
        }
        let ctx = effective_context(args.context.as_deref(), &call);
        let items = self
            .family
            .registry
            .list_provider_items(ctx, &provider, args.query.as_deref())
            .await?;
        let summary = format!(
            "Found {} item(s) in secret provider {provider:?} (metadata only).",
            items.len()
        );
        let native = json!({ "provider": provider, "count": items.len() });
        Ok(Ran::new(
            ProviderItemsOut { provider, items },
            native,
            summary,
        ))
    }
}
