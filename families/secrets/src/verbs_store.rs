//! `secrets.store.v1`: interactively asks the local person for a secret value once
//! (`code_entry`, `SecretPath::RequestBodyOnce`), stores it directly in a writable secret
//! provider (macOS Keychain, Linux Secret Service, 1Password, or private `0600` env-file),
//! and binds a logical name atomically without ever writing the secret to SQLite, Views,
//! logs, or Operation arguments.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_config::{
    SecretBindingConfig, SecretBindingKind, SecretBindingPolicy, SecretProviderConfig,
    SecretProviderKind, valid_secret_binding_name,
};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    EffectCall, InteractionKind, InteractionReply, InteractionRequest, Place, SecretPath,
};
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, Ran, Verb};

use crate::failure::SecretsFailure;
use crate::provider::{ProviderState, SecretProvider};
use crate::resolver::BindingRow;
use crate::{Family, effective_context};

const STORE_ASK_EXPIRY: SignedDuration = SignedDuration::from_mins(10);
const REDACTED_LITERAL: &str = "[REDACTED]";

/// Parsed single-paste Tailscale OAuth client credential (`tskey-client-<id>-<secret>`).
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedTailscaleOAuth {
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for ParsedTailscaleOAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedTailscaleOAuth")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .finish()
    }
}

/// Parses a single-paste Tailscale OAuth secret (`tskey-client-<id>-<secret>`) or legacy
/// `<client_id>:<tskey-client-...>` pair, giving specific remediation for `tskey-api-` and
/// `tskey-auth-` keys.
pub fn parse_tailscale_oauth_paste(raw: &str) -> Result<ParsedTailscaleOAuth, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Tailscale OAuth credential must not be empty.".into());
    }
    if trimmed == REDACTED_LITERAL {
        return Err("Refusing to store literal '[REDACTED]' placeholder.".into());
    }
    if trimmed.starts_with("tskey-api-") {
        return Err(
            "That looks like a personal Tailscale API key (`tskey-api-`), which expires in 90 days. Create an OAuth client in Tailscale Admin → Settings → Trust credentials instead (starts with `tskey-client-`)."
                .into(),
        );
    }
    if trimmed.starts_with("tskey-auth-") {
        return Err(
            "That looks like a single-use Tailscale auth key (`tskey-auth-`), not an OAuth client secret. Create an OAuth client in Tailscale Admin → Settings → Trust credentials (starts with `tskey-client-`)."
                .into(),
        );
    }
    if let Some((lhs, rhs)) = trimmed.split_once(':') {
        let cid = lhs.trim();
        let csec = rhs.trim();
        if !cid.is_empty() && !csec.is_empty() {
            return Ok(ParsedTailscaleOAuth {
                client_id: cid.to_owned(),
                client_secret: csec.to_owned(),
            });
        }
    }
    if let Some(rest) = trimmed.strip_prefix("tskey-client-")
        && let Some((id_part, secret_part)) = rest.split_once('-')
        && !id_part.is_empty()
        && !secret_part.is_empty()
    {
        return Ok(ParsedTailscaleOAuth {
            client_id: id_part.to_owned(),
            client_secret: trimmed.to_owned(),
        });
    }
    Err(
        "Expected a Tailscale OAuth client secret (`tskey-client-<id>-<secret>`) or `client_id:client_secret`."
            .into(),
    )
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct StoreArgs {
    /// Logical binding name to create or update (e.g. `tailscale-dns-oauth`).
    pub name: String,
    /// Optional target provider ID (auto-selects a writable OS keyring/provider if omitted).
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional item title/key in the provider (defaults to `somewhere-<name>`).
    #[serde(default)]
    pub item: Option<String>,
    /// Optional secret format validator (e.g. `tailscale_oauth`).
    #[serde(default)]
    pub format: Option<String>,
    /// Optional approval policy: `ask` (default), `allow`, or `deny`.
    #[serde(default)]
    pub policy: Option<String>,
    /// Optional non-secret tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional Context override.
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct StoreSecretOut {
    pub binding: BindingRow,
    pub bindings: Vec<BindingRow>,
    pub provider_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_hint: Option<String>,
}

pub(crate) struct StoreSecret {
    pub(crate) family: Arc<Family>,
}

impl Verb for StoreSecret {
    const NAME: &'static str = "secrets.store.v1";
    type Input = StoreArgs;
    type Output = StoreSecretOut;
    type Class = IdempotentWrite;
    type Failure = SecretsFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Interactively ask the person for a secret value once, store it in a configured secret provider, and bind it by name.",
            "Save a Tailscale OAuth client secret or API credential directly into Keychain, Secret Service, 1Password, or env-file without placing secret bytes in Operation arguments or logs.",
        )
        .avoid_when("A delegated agent tries to invoke it — only a direct interactive person session may store secret material.")
        .prerequisite(
            "direct interactive person session and a configured writable secret provider",
            None,
        )
        .arguments(&[
            ("name", "Logical binding name (for example `tailscale-dns-oauth`)."),
            ("provider", "Optional writable secret provider ID (auto-selected if omitted)."),
            ("item", "Optional provider item/service name (defaults to `somewhere-<name>`)."),
            ("format", "Optional format check: `tailscale_oauth` parses `tskey-client-<id>-<secret>`."),
            ("policy", "Approval policy: ask (default), allow, or deny."),
            ("tags", "Optional non-secret tags."),
            ("context", "Optional Context override."),
        ])
        .example(json!({
            "name": "tailscale-dns-oauth",
            "format": "tailscale_oauth",
            "policy": "allow"
        }))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "store".into()]),
            positional: vec!["name".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: StoreArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<StoreSecretOut>, SecretsFailure> {
        self.step(args, call, None)
            .await?
            .done()
            .ok_or(SecretsFailure::InteractiveOnly)
    }
}

impl Interactive for StoreSecret {
    async fn step(
        &self,
        args: StoreArgs,
        call: EffectCall<'_>,
        latest: Option<&InteractionReply>,
    ) -> Result<Answer<StoreSecretOut>, SecretsFailure> {
        // Refuse delegated/agent runs — only a direct person interaction may supply secrets.
        if call.delegation.is_some() {
            return Err(SecretsFailure::InteractiveOnly);
        }

        let name = args.name.trim().to_owned();
        if !valid_secret_binding_name(&name) {
            return Err(SecretsFailure::InvalidArguments(format!(
                "invalid binding name {name:?} (use 1-64 lowercase letters, digits, '-', '_' or '.')"
            )));
        }
        let policy = match args
            .policy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None | Some("ask") => SecretBindingPolicy::Ask,
            Some("allow") => SecretBindingPolicy::Allow,
            Some("deny") => SecretBindingPolicy::Deny,
            Some(other) => {
                return Err(SecretsFailure::InvalidArguments(format!(
                    "unknown secret policy {other:?} (use ask, allow, or deny)"
                )));
            }
        };
        let format = args
            .format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        if let Some(ref f) = format
            && f != "tailscale_oauth"
            && f != "raw"
        {
            return Err(SecretsFailure::InvalidArguments(format!(
                "unsupported format {f:?} (use `tailscale_oauth` or `raw`)"
            )));
        }

        let ctx = effective_context(args.context.as_deref(), call.context.as_str());
        let delivered = match latest {
            None => None,
            Some(reply) if reply.answered => reply.code.as_ref().map(|s| s.expose().to_owned()),
            Some(_) => None,
        };

        let Some(raw_secret) = delivered else {
            let lost = latest.is_some_and(|r| r.answered && r.code.is_none());
            let again = if lost {
                " The earlier answer did not reach the store, so please enter it again."
            } else {
                ""
            };
            let prompt = if format.as_deref() == Some("tailscale_oauth") {
                format!(
                    "Paste your Tailscale OAuth client secret (`tskey-client-...`) for binding '{name}'. It goes straight to your local secret store and is never written to Somewhere's logs.{again}"
                )
            } else {
                format!(
                    "Enter the secret value for binding '{name}'. It goes straight to your local secret store and is never written to Somewhere's logs.{again}"
                )
            };
            return Ok(Answer::Ask(InteractionRequest {
                kind: InteractionKind::CodeEntry,
                subject: format!("secret:{name}"),
                account: None,
                purpose: prompt,
                place: Place::App,
                consumer: Some("secrets".into()),
                secret_path: SecretPath::RequestBodyOnce,
                request: Some(name),
                expiry: STORE_ASK_EXPIRY,
                check: None,
            }));
        };

        let trimmed = raw_secret.trim();
        if trimmed.is_empty() || trimmed == REDACTED_LITERAL {
            return Err(SecretsFailure::InvalidArguments(
                "secret value must not be empty or '[REDACTED]'".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(SecretsFailure::InvalidArguments(
                "secret value must not contain control characters or newlines".into(),
            ));
        }

        let (stored_value, account_hint, client_id_hint, binding_kind) =
            if format.as_deref() == Some("tailscale_oauth") {
                let parsed = parse_tailscale_oauth_paste(trimmed)
                    .map_err(SecretsFailure::InvalidArguments)?;
                let combined = format!("{}:{}", parsed.client_id, parsed.client_secret);
                let masked_id = mask_client_id(&parsed.client_id);
                (
                    combined,
                    Some(parsed.client_id),
                    Some(masked_id),
                    SecretBindingKind::Secret,
                )
            } else {
                (trimmed.to_owned(), None, None, SecretBindingKind::Secret)
            };

        let (provider_id, provider) = self
            .resolve_writable_provider(ctx, args.provider.as_deref())
            .await?;
        let item = args
            .item
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("somewhere-{name}"));
        let field = if provider.kind() == "keychain" || provider.kind() == "secret-service" {
            Some(account_hint.as_deref().unwrap_or("somewhere").to_owned())
        } else {
            None
        };

        provider
            .store(
                &item,
                field.as_deref().or(account_hint.as_deref()),
                &stored_value,
            )
            .await
            .map_err(SecretsFailure::Secret)?;

        let binding_cfg = SecretBindingConfig {
            provider: provider_id.clone(),
            item: item.clone(),
            field: field.clone(),
            fields: BTreeMap::new(),
            vault: None,
            kind: binding_kind,
            policy,
            tags: args.tags,
        };
        self.family
            .config_store
            .upsert_binding(ctx, &name, &binding_cfg)
            .map_err(SecretsFailure::Config)?;
        self.family
            .registry
            .apply_upsert(ctx, name.clone(), binding_cfg.clone());

        let bindings = self.family.registry.list_bindings(ctx);
        let row = BindingRow {
            id: match ctx {
                Some(c) => format!("{c}/{name}"),
                None => name.clone(),
            },
            name: name.clone(),
            provider: provider_id.clone(),
            item: item.clone(),
            field,
            kind: "secret".into(),
            policy: match policy {
                SecretBindingPolicy::Ask => "ask".into(),
                SecretBindingPolicy::Allow => "allow".into(),
                SecretBindingPolicy::Deny => "deny".into(),
            },
            context: ctx.map(str::to_owned),
            tags: binding_cfg.tags,
        };
        let provider_kind = provider.kind().to_owned();
        let summary =
            format!("Stored secret '{name}' in {provider_kind} provider '{provider_id}'.");
        let native = json!({
            "binding": row.name,
            "provider": provider_id,
            "provider_kind": provider_kind,
            "item": item,
        });
        Ok(Answer::Done(Ran::new(
            StoreSecretOut {
                binding: row,
                bindings,
                provider_kind,
                client_id_hint,
            },
            native,
            summary,
        )))
    }
}

impl StoreSecret {
    async fn resolve_writable_provider(
        &self,
        ctx: Option<&str>,
        requested: Option<&str>,
    ) -> Result<(String, Arc<dyn SecretProvider>), SecretsFailure> {
        if let Some(id) = requested.map(str::trim).filter(|s| !s.is_empty()) {
            let provider = self
                .family
                .registry
                .open_provider_by_id(ctx, id)
                .ok_or_else(|| {
                    SecretsFailure::InvalidArguments(format!(
                        "unknown secret provider {id:?}; configure it first or omit `provider` to auto-select"
                    ))
                })?;
            return Ok((id.to_owned(), provider));
        }

        // Prefer an already-configured writable & ready provider:
        // native OS keyring -> 1Password -> env-file.
        let mut candidates: Vec<(u8, String, Arc<dyn SecretProvider>)> = Vec::new();
        for (id, _) in self.family.registry.configured_providers(ctx) {
            let Some(prov) = self.family.registry.open_provider_by_id(ctx, &id) else {
                continue;
            };
            if !prov.capabilities().write {
                continue;
            }
            let rank = match prov.kind() {
                "keychain" | "secret-service" => 0,
                "1password" => 1,
                "env-file" => 2,
                _ => 3,
            };
            candidates.push((rank, id, prov));
        }
        candidates.sort_by_key(|(rank, id, _)| (*rank, id.clone()));
        for (_, id, prov) in &candidates {
            if prov.health().await.state == ProviderState::Ready {
                return Ok((id.clone(), prov.clone()));
            }
        }
        if let Some((_, id, prov)) = candidates.into_iter().next() {
            return Ok((id, prov));
        }

        // Auto-provision the native OS keyring (or private 0600 env-file fallback on headless Linux).
        let (default_id, default_kind) = if cfg!(target_os = "macos") {
            ("keychain".to_owned(), SecretProviderKind::Keychain)
        } else if cfg!(target_os = "linux") {
            (
                "secret-service".to_owned(),
                SecretProviderKind::SecretService,
            )
        } else {
            ("local-env".to_owned(), SecretProviderKind::EnvFile)
        };
        let cfg = SecretProviderConfig {
            kind: default_kind,
            account: None,
            vault: None,
            auth_mode: None,
            service_prefix: Some("somewhere/".into()),
            path: None,
        };
        self.family
            .config_store
            .upsert_provider(ctx, &default_id, &cfg)
            .map_err(SecretsFailure::Config)?;
        self.family
            .registry
            .apply_provider_upsert(ctx, default_id.clone(), cfg);
        let prov = self
            .family
            .registry
            .open_provider_by_id(ctx, &default_id)
            .ok_or_else(|| {
                SecretsFailure::Config("failed to open newly created provider".into())
            })?;
        if prov.health().await.state == ProviderState::Ready
            || default_kind == SecretProviderKind::EnvFile
        {
            return Ok((default_id, prov));
        }
        Err(SecretsFailure::Config(format!(
            "OS keyring provider '{default_id}' is not ready (ensure your login keyring/Secret Service is unlocked, or explicitly choose `--provider <env-file-id>` to store in a private 0600 file)"
        )))
    }
}

fn mask_client_id(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 6 {
        return id.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_paste_tailscale_oauth_and_gives_specific_key_type_errors() {
        let parsed = parse_tailscale_oauth_paste("  tskey-client-kABC1234CNTRL-secretXYZ999  ")
            .expect("valid oauth secret");
        assert_eq!(parsed.client_id, "kABC1234CNTRL");
        assert_eq!(
            parsed.client_secret,
            "tskey-client-kABC1234CNTRL-secretXYZ999"
        );

        let legacy = parse_tailscale_oauth_paste("k12345:tskey-client-k12345-xyz").expect("legacy");
        assert_eq!(legacy.client_id, "k12345");
        assert_eq!(legacy.client_secret, "tskey-client-k12345-xyz");

        let api_err = parse_tailscale_oauth_paste("tskey-api-abc-123").unwrap_err();
        assert!(api_err.contains("personal Tailscale API key"));

        let auth_err = parse_tailscale_oauth_paste("tskey-auth-abc-123").unwrap_err();
        assert!(auth_err.contains("single-use Tailscale auth key"));

        assert!(parse_tailscale_oauth_paste("[REDACTED]").is_err());
    }
}
