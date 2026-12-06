//! `vpn.gateway.verify.v1`: read-only live capability probe for the Split-Tunnel Gateway.
//!
//! Checks helper protocol v2 posture, Tailscale OAuth token exchange, DNS read/write scope,
//! `auth_keys` tag scope, `devices:core` / `devices:routes` visibility, and synthetic subnet
//! route approval, returning an actionable checklist for Desktop and CLI setup flows.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::open;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::failure::VpnFailure;
use crate::gateway_ledger::LOCAL_GATEWAY_TAG;
use crate::gateway_reconcile_support::parse_oauth_credentials;
use crate::gateway_types::GatewayVerifyReport;
use crate::profile_store::validate_binding_name;
use crate::{ADAPTER, Family, RegisterError};

/// Canonical capability name for Split-Tunnel Gateway live verification.
pub const GATEWAY_VERIFY: &str = VerifyGateway::NAME;

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyGatewayArguments {
    /// Named secret binding carrying Tailscale OAuth credentials (defaults to `tailscale-dns-oauth`).
    #[serde(default)]
    pub(crate) oauth_binding: Option<String>,
    /// Tailscale ACL tag to verify (defaults to `tag:sw-vpn-gw`).
    #[serde(default)]
    pub(crate) tag: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct VerifyGatewayOutput {
    pub(crate) binding: String,
    pub(crate) tag: String,
    #[serde(flatten)]
    pub(crate) report: GatewayVerifyReport,
}

pub(crate) struct VerifyGateway {
    pub(crate) family: Arc<Family>,
}

impl Verb for VerifyGateway {
    const NAME: &'static str = "vpn.gateway.verify.v1";
    type Input = VerifyGatewayArguments;
    type Output = VerifyGatewayOutput;
    type Class = RepeatableRead;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify Tailscale OAuth scopes, ACL tag readiness, synthetic route approval, and local VPN helper v2 posture.",
            "Run live read-only capability checks before or after enabling Split-Tunnel Gateway sharing.",
        )
        .example(json!({}))
        .arguments(&[
            ("oauth_binding", "Optional secret binding name (defaults to `tailscale-dns-oauth`)."),
            ("tag", "Optional Tailscale ACL tag to verify (defaults to `tag:sw-vpn-gw`)."),
        ])
        .cli(CliHint {
            path: Some(vec!["vpn".into(), "gateway".into(), "verify".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: VerifyGatewayArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<VerifyGatewayOutput>, VpnFailure> {
        let controller = self
            .family
            .reach
            .gateway_controller
            .as_ref()
            .ok_or_else(|| {
                VpnFailure::Control(
                    "gateway verification controller is not enabled on this daemon".into(),
                )
            })?;
        let binding = match args
            .oauth_binding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => validate_binding_name(name).map_err(VpnFailure::RuleArguments)?,
            None => "tailscale-dns-oauth".to_owned(),
        };
        let tag = args
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(LOCAL_GATEWAY_TAG)
            .to_owned();

        let oauth = if let Some(secrets) = self.family.reach.secrets.as_ref() {
            match secrets
                .resolve_binding(call.context.as_str(), &binding, None)
                .await
            {
                Ok(resolved) => resolved.bytes.as_str().ok().and_then(|raw| {
                    parse_oauth_credentials(resolved.username.as_deref(), raw).ok()
                }),
                Err(_) => None,
            }
        } else {
            None
        };

        let report = controller
            .verify_gateway(oauth, tag.clone())
            .await
            .map_err(VpnFailure::Control)?;
        let summary = if report.ok {
            format!(
                "Split-Tunnel Gateway verification passed (helper v{}, {} check(s)).",
                report.helper_protocol,
                report.capabilities.len()
            )
        } else {
            report.next_action.clone().unwrap_or_else(|| {
                format!(
                    "Split-Tunnel Gateway verification found issues across {} check(s).",
                    report.capabilities.len()
                )
            })
        };
        let native = json!({
            "ok": report.ok,
            "helper_protocol": report.helper_protocol,
            "checks": report.capabilities.len(),
        });
        Ok(Ran::new(
            VerifyGatewayOutput {
                binding,
                tag,
                report,
            },
            native,
            summary,
        ))
    }
}

pub(crate) fn register_verify(
    composer: &mut Composer,
    family: &Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            VerifyGateway {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(30);
        }),
    )?);
    Ok(())
}
