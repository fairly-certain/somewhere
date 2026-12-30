//! Phase 4A scoped agent browser delegation verbs:
//! - `ingress.grant.v1` (`IdempotentWrite`): issues a short-lived, machine-Generation-bound,
//!   service/method/path-scoped capability grant for Playwright / `preview_*` / Tier 2 evals
//!   with zero access to personal 1Password vaults or raw cloud tokens.
//! - `ingress.grant.revoke.v1` (`IdempotentWrite`): revokes an active browser grant by ID.
//! - `ingress.grants.sweep.v1` (daemon-internal recurring `RepeatableRead`): sweeps expired or
//!   stale-Generation grants and feeds the `grants` View.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::failure::{IngressError, VerbError};
use crate::types::{ActiveGrant, GrantRequest, IngressRuntime};

pub const DEFAULT_GRANT_TTL_SECONDS: u64 = 900;
pub const MIN_GRANT_TTL_SECONDS: u64 = 60;
pub const MAX_GRANT_TTL_SECONDS: u64 = 3600;

const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

fn default_grant_ttl() -> u64 {
    DEFAULT_GRANT_TTL_SECONDS
}

fn default_grant_methods() -> Vec<String> {
    vec!["GET".into(), "HEAD".into()]
}

fn default_grant_paths() -> Vec<String> {
    vec!["/".into()]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantArguments {
    /// Running local machine name to grant scoped browser access to.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Optional declared service name from `~/.config/somewhere/routes`.
    #[serde(default)]
    pub(crate) service: Option<String>,
    /// Optional explicit guest web port (1024..=65535).
    #[serde(default)]
    pub(crate) port: Option<u16>,
    /// Agent principal receiving this scoped grant (e.g. `agent:claude/session-1`).
    #[schemars(length(min = 1))]
    pub(crate) agent_principal: String,
    /// Allowed HTTP methods (default `["GET", "HEAD"]`).
    #[serde(default = "default_grant_methods")]
    pub(crate) methods: Vec<String>,
    /// Allowed URL path prefixes (each starting with `/`, default `["/"]`).
    #[serde(default = "default_grant_paths")]
    pub(crate) path_prefixes: Vec<String>,
    /// Grant lifetime in seconds between 60 and 3600 (default 900 / 15m).
    #[serde(default = "default_grant_ttl")]
    pub(crate) ttl_seconds: u64,
    /// Optional Phase 4B dev persona label (reserved for workload-identity rollout).
    #[serde(default)]
    pub(crate) persona: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Granted {
    #[schemars(schema_with = "object")]
    pub(crate) grant: ActiveGrant,
    #[schemars(schema_with = "string")]
    pub(crate) token: String,
    #[schemars(schema_with = "string")]
    pub(crate) redeem_path: String,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveGrant>,
}

fn normalize_methods(raw: &[String]) -> Result<Vec<String>, IngressError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        let upper = item.trim().to_ascii_uppercase();
        if upper.is_empty() {
            continue;
        }
        if !ALLOWED_HTTP_METHODS.contains(&upper.as_str()) {
            return Err(IngressError::Failed(format!(
                "unsupported HTTP method {upper:?} for ingress.grant.v1 (allowed: {})",
                ALLOWED_HTTP_METHODS.join(", ")
            )));
        }
        if seen.insert(upper.clone()) {
            out.push(upper);
        }
    }
    if out.is_empty() {
        return Ok(default_grant_methods());
    }
    Ok(out)
}

fn normalize_paths(raw: &[String]) -> Result<Vec<String>, IngressError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('/') || crate::path_filter::contains_path_traversal(trimmed) {
            return Err(IngressError::Failed(format!(
                "grant path_prefix {trimmed:?} must start with '/' and contain no '..' or encoded traversal"
            )));
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    if out.is_empty() {
        return Ok(default_grant_paths());
    }
    Ok(out)
}

/// `ingress.grant.v1`.
pub(crate) struct Grant {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Grant {
    const NAME: &'static str = "ingress.grant.v1";
    type Input = GrantArguments;
    type Output = Granted;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Issue a short-lived, machine-Generation-bound, method/path-scoped local browser grant for an agent run (Playwright, preview_*, or Tier 2 evals).",
            "Let a delegated agent inspect or test a local machine's web UI through swd without exposing personal 1Password vaults, host cookies, or raw cloud tokens.",
        )
        .avoid_when("External device or colleague sharing over Tailscale/public HTTPS: use ingress.share.v1 instead.")
        .prerequisite(
            "a running local machine in sw://views/endpoints",
            Some("Read sw://views/endpoints for machine and service/port; if setting persona, check sw://views/personas for agent_allowed."),
        )
        .example(json!({
            "machine": "int-9709",
            "service": "frontend",
            "agent_principal": "agent:claude/session-1",
            "methods": ["GET", "HEAD"],
            "path_prefixes": ["/"],
            "ttl_seconds": 900
        }))
        .arguments(&[
            ("machine", "Running local machine name to grant scoped browser access to."),
            ("service", "Optional declared service name from ~/.config/somewhere/routes."),
            ("port", "Optional explicit guest web port (1024..=65535)."),
            ("agent_principal", "Agent principal receiving the grant (e.g. agent:claude/session-1)."),
            ("methods", "Allowed HTTP methods (default [\"GET\", \"HEAD\"])."),
            ("path_prefixes", "Allowed URL path prefixes starting with '/' (default [\"/\"])."),
            ("ttl_seconds", "Grant lifetime in seconds between 60 and 3600 (default 900)."),
            ("persona", "Optional dev SSO persona name from personas.yaml (must have agent_allowed: true)."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "grant".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        if let Some(port) = args.port
            && port < 1024
        {
            return Err(IngressError::PortInvalid(port).into());
        }
        if !(MIN_GRANT_TTL_SECONDS..=MAX_GRANT_TTL_SECONDS).contains(&args.ttl_seconds) {
            return Err(IngressError::TtlInvalid(args.ttl_seconds).into());
        }
        let persona = args
            .persona
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let methods = normalize_methods(&args.methods)?;
        let path_prefixes = normalize_paths(&args.path_prefixes)?;
        let requested_service = args
            .service
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let requested_port = args.port;
        let req = GrantRequest {
            attempt_key: format!("{}:{:?}", call.attempt.operation, call.attempt.restart),
            machine: args.machine.trim().to_owned(),
            service: requested_service.clone(),
            port: requested_port,
            agent_principal: args.agent_principal.trim().to_owned(),
            methods,
            path_prefixes,
            ttl_seconds: args.ttl_seconds,
            persona,
        };
        let outcome = self.runtime.grant(req).await.map_err(|err| match err {
            IngressError::RouteUndeclared { machine, port: 0 } if requested_port.is_none() => {
                IngressError::ServiceRouteUndeclared {
                    machine,
                    service: requested_service,
                }
            }
            other => other,
        })?;
        let summary = format!(
            "granted {} scoped {} access on {}/{} until {}",
            outcome.grant.agent_principal,
            outcome.grant.methods.join(","),
            outcome.grant.machine,
            outcome.grant.service,
            outcome.grant.expires_at
        );
        // Never record the raw bearer token in native audit metadata — only its SHA-256 digest.
        let native = json!({
            "grant_id": outcome.grant.grant_id,
            "machine": outcome.grant.machine,
            "service": outcome.grant.service,
            "port": outcome.grant.port,
            "agent_principal": outcome.grant.agent_principal,
            "persona": outcome.grant.persona,
            "token_sha256": outcome.grant.token_sha256,
            "expires_at": outcome.grant.expires_at,
        });
        Ok(Ran::new(
            Granted {
                grant: outcome.grant,
                token: outcome.token.expose_once(),
                redeem_path: outcome.redeem_path,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantRevokeArguments {
    /// Grant ID to revoke (from `sw ingress grants` or `ingress.grant.v1` output).
    #[schemars(length(min = 1))]
    pub(crate) grant_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct GrantRevoked {
    #[schemars(schema_with = "string")]
    pub(crate) grant_id: String,
    pub(crate) revoked: bool,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveGrant>,
}

/// `ingress.grant.revoke.v1`.
pub(crate) struct GrantRevoke {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for GrantRevoke {
    const NAME: &'static str = "ingress.grant.revoke.v1";
    type Input = GrantRevokeArguments;
    type Output = GrantRevoked;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Revoke an active scoped agent browser grant immediately so its cookie and token stop working.",
            "End an agent run's local browser access before its TTL expires.",
        )
        .prerequisite(
            "an active grant in sw://views/grants",
            Some("Read sw://views/grants to get the grant_id."),
        )
        .example(json!({"grant_id": "grt_1"}))
        .arguments(&[("grant_id", "Grant ID to revoke.")])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "grant-revoke".into()]),
            positional: vec!["grant_id".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let id = args.grant_id.trim();
        let outcome = self.runtime.revoke_grant(id).await?;
        let summary = if outcome.revoked {
            format!("revoked ingress grant {}", outcome.grant_id)
        } else {
            format!("ingress grant {} was already inactive", outcome.grant_id)
        };
        let native = json!({
            "grant_id": outcome.grant_id,
            "revoked": outcome.revoked,
        });
        Ok(Ran::new(
            GrantRevoked {
                grant_id: outcome.grant_id,
                revoked: outcome.revoked,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantSweepArguments {}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct GrantsSwept {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    #[schemars(schema_with = "array")]
    pub(crate) revoked_ids: Vec<String>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveGrant>,
}

/// `ingress.grants.sweep.v1` (daemon-internal recurring TTL/Generation sweeper feeding `grants` View).
pub(crate) struct GrantsSweep {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for GrantsSweep {
    const NAME: &'static str = "ingress.grants.sweep.v1";
    type Input = GrantSweepArguments;
    type Output = GrantsSwept;
    type Class = RepeatableRead;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Recurring background sweep that revokes expired or stale-Generation agent browser grants and refreshes the grants View.",
            "Never directly: daemon-internal recurring sweep; read sw://views/grants instead.",
        )
        .avoid_when("Invoking interactively from CLI or MCP: submitting a recurring capability never settles; read sw://views/grants or run sw ingress grants.")
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let outcome = self.runtime.sweep_grants().await?;
        let summary = format!(
            "swept {} expired/stale grant(s); {} active grant(s)",
            outcome.revoked_ids.len(),
            outcome.rows.len()
        );
        let native = json!({
            "revoked": outcome.revoked_ids.len(),
            "active": outcome.rows.len(),
        });
        Ok(Ran::new(
            GrantsSwept {
                source: "ingress-grants",
                revoked_ids: outcome.revoked_ids,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}
