//! Read-only metadata observation verbs: `secrets.providers.observe.v1` and
//! `secrets.bindings.observe.v1`. Neither verb ever reads or returns secret material.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use crate::Family;
use crate::failure::SecretsFailure;
use crate::provider::ProviderHealth;
use crate::resolver::BindingRow;

/// Optional context filter for `secrets.providers.observe.v1` and `secrets.bindings.observe.v1`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ObserveArgs {
    #[serde(default)]
    pub context: Option<String>,
}

/// Output of `secrets.providers.observe.v1` (folded into the `secrets_providers` View).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ObserveProvidersOut {
    pub providers: Vec<ProviderHealth>,
}

/// Output of `secrets.bindings.observe.v1` (folded into the `secrets_bindings` View).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub struct ObserveBindingsOut {
    pub bindings: Vec<BindingRow>,
}

/// `secrets.providers.observe.v1`: inspect configured password-manager / secret providers and health.
pub(crate) struct ObserveProviders {
    pub(crate) family: Arc<Family>,
}

/// `secrets.bindings.observe.v1`: list named secret bindings (metadata only, never values).
pub(crate) struct ObserveBindings {
    pub(crate) family: Arc<Family>,
}

impl Verb for ObserveProviders {
    const NAME: &'static str = "secrets.providers.observe.v1";
    type Input = ObserveArgs;
    type Output = ObserveProvidersOut;
    type Class = RepeatableRead;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Inspect configured secret providers (1Password, Bitwarden, Keychain, Secret Service, env-file) and live health.",
            "Check which password managers are configured, unlocked, and capable of OTP or secret resolution.",
        )
        .prerequisite("none", None)
        .arguments(&[("context", "Optional Context name filter.")])
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "providers".into()]),
            positional: Vec::new(),
            columns: vec!["id".into(), "kind".into(), "state".into(), "vault".into()],
        })
    }

    async fn run(
        &self,
        args: ObserveArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<ObserveProvidersOut>, SecretsFailure> {
        let ctx = args
            .context
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| {
                let c = call.context.as_str();
                (!c.is_empty() && c != "default").then_some(c)
            });
        let providers = self.family.registry.observe_providers(ctx).await;
        let ready = providers
            .iter()
            .filter(|p| p.state == crate::provider::ProviderState::Ready)
            .count();
        let summary = format!(
            "{} secret provider(s) configured ({ready} ready).",
            providers.len()
        );
        let native = json!({
            "count": providers.len(),
            "ready": ready,
        });
        Ok(Ran::new(ObserveProvidersOut { providers }, native, summary))
    }
}

impl Verb for ObserveBindings {
    const NAME: &'static str = "secrets.bindings.observe.v1";
    type Input = ObserveArgs;
    type Output = ObserveBindingsOut;
    type Class = RepeatableRead;
    type Failure = SecretsFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List configured named secret bindings (metadata only; never returns secret values).",
            "Discover named secret or OTP bindings before referencing them in VPN, secrets.run.v1, or workspace.run.v1.",
        )
        .prerequisite("none", None)
        .arguments(&[("context", "Optional Context name filter.")])
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["secrets".into(), "bindings".into()]),
            positional: Vec::new(),
            columns: vec![
                "name".into(),
                "provider".into(),
                "kind".into(),
                "policy".into(),
            ],
        })
    }

    async fn run(
        &self,
        args: ObserveArgs,
        call: EffectCall<'_>,
    ) -> Result<Ran<ObserveBindingsOut>, SecretsFailure> {
        let ctx = args
            .context
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| {
                let c = call.context.as_str();
                (!c.is_empty() && c != "default").then_some(c)
            });
        let bindings = self.family.registry.list_bindings(ctx);
        let summary = format!("{} named secret binding(s) configured.", bindings.len());
        let native = json!({ "count": bindings.len() });
        Ok(Ran::new(ObserveBindingsOut { bindings }, native, summary))
    }
}
