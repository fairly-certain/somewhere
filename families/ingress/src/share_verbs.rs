//! Sharing capabilities of the ingress family:
//! - `ingress.share.v1` (`IdempotentWrite`, exposes a running machine service via a pluggable
//!   ingress provider under a time-bounded, Generation-fenced, path-filtered share)
//! - `ingress.revoke.v1` (`IdempotentWrite`, revokes an active share by `share_id`)
//! - `ingress.shares.sweep.v1` (daemon-internal recurring `RepeatableRead`, revokes expired or
//!   stale-Generation shares and feeds the `shares` View)

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::failure::{IngressError, VerbError};
use crate::types::{ActiveShare, IngressRuntime, ShareRequest, ShareScope};

pub const DEFAULT_SHARE_TTL_SECONDS: u64 = 3600;
pub const MIN_SHARE_TTL_SECONDS: u64 = 60;
pub const MAX_SHARE_TTL_SECONDS: u64 = 86_400;
pub const DEFAULT_SHARE_PROVIDER: &str = "tailscale-serve";

fn default_ttl() -> u64 {
    DEFAULT_SHARE_TTL_SECONDS
}

fn default_provider() -> String {
    DEFAULT_SHARE_PROVIDER.to_owned()
}

fn default_block_dev_paths() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ShareArguments {
    /// Running local machine name to share.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Optional declared service name from `~/.config/somewhere/routes`.
    #[serde(default)]
    pub(crate) service: Option<String>,
    /// Optional explicit guest port (1024..=65535); defaults to the service's declared port.
    #[serde(default)]
    pub(crate) port: Option<u16>,
    /// Ingress provider kind (default `"tailscale-serve"`).
    #[serde(default = "default_provider")]
    pub(crate) provider: String,
    /// Audience scope (`"tailnet"` or `"public"`, default `"tailnet"`).
    #[serde(default)]
    #[schemars(schema_with = "crate::types::share_scope_schema")]
    pub(crate) scope: ShareScope,
    /// Share lifetime in seconds (60..=86400, default 3600).
    #[serde(default = "default_ttl")]
    pub(crate) ttl_seconds: u64,
    /// Block dev-introspection paths (`/.env`, `/.git`, `/@vite`, `/actuator`, etc.); default true.
    #[serde(default = "default_block_dev_paths")]
    pub(crate) block_dev_paths: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Shared {
    #[schemars(schema_with = "object")]
    pub(crate) share: ActiveShare,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveShare>,
}

/// `ingress.share.v1`.
pub(crate) struct Share {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Share {
    const NAME: &'static str = "ingress.share.v1";
    type Input = ShareArguments;
    type Output = Shared;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Expose a running local machine's web service over a time-bounded, Generation-fenced HTTPS share (e.g. Tailscale Serve for mobile/tablet devices).",
            "Never directly: invoked by sw ingress share (person-only; agents are denied by default policy and should request a scoped ingress.grant.v1 instead).",
        )
        .avoid_when("Local desktop browsing on the same host: prefer http://<machine>.sw.localhost:<port>/ with zero exposure.")
        .example(json!({
            "machine": "int-9709",
            "service": "frontend",
            "provider": "tailscale-serve",
            "scope": "tailnet",
            "ttl_seconds": 3600,
            "block_dev_paths": true
        }))
        .arguments(&[
            ("machine", "Running local machine name to share."),
            ("service", "Optional declared service name from ~/.config/somewhere/routes."),
            ("port", "Optional guest web port (1024..=65535); overrides or selects the route by port."),
            ("provider", "Ingress provider kind (default tailscale-serve)."),
            ("scope", "Audience scope: tailnet (default) or public."),
            ("ttl_seconds", "Share lifetime in seconds between 60 and 86400 (default 3600)."),
            ("block_dev_paths", "Block dev-introspection paths such as /.env, /.git, /@vite, and /actuator (default true)."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "share".into()]),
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
        if !(MIN_SHARE_TTL_SECONDS..=MAX_SHARE_TTL_SECONDS).contains(&args.ttl_seconds) {
            return Err(IngressError::TtlInvalid(args.ttl_seconds).into());
        }
        let provider = args.provider.trim();
        let provider = if provider.is_empty() {
            DEFAULT_SHARE_PROVIDER.to_owned()
        } else {
            provider.to_owned()
        };
        let requested_service = args
            .service
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let requested_port = args.port;
        let req = ShareRequest {
            attempt_key: format!("{}:{:?}", call.attempt.operation, call.attempt.restart),
            machine: args.machine.trim().to_owned(),
            service: requested_service.clone(),
            port: requested_port,
            provider,
            scope: args.scope,
            ttl_seconds: args.ttl_seconds,
            block_dev_paths: args.block_dev_paths,
        };
        let outcome = self.runtime.share(req).await.map_err(|err| match err {
            IngressError::RouteUndeclared { machine, port: 0 } if requested_port.is_none() => {
                IngressError::ServiceRouteUndeclared {
                    machine,
                    service: requested_service,
                }
            }
            other => other,
        })?;
        let summary = format!(
            "shared {}/{} at {} via {} until {}",
            outcome.share.machine,
            outcome.share.service,
            outcome.share.url,
            outcome.share.provider,
            outcome.share.expires_at
        );
        let native = json!({
            "share_id": outcome.share.share_id,
            "machine": outcome.share.machine,
            "service": outcome.share.service,
            "port": outcome.share.port,
            "provider": outcome.share.provider,
            "url": outcome.share.url,
            "expires_at": outcome.share.expires_at,
        });
        Ok(Ran::new(
            Shared {
                share: outcome.share,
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
pub(crate) struct RevokeArguments {
    /// Share ID to revoke (from `sw ingress shares` or `ingress.share.v1` output).
    #[schemars(length(min = 1))]
    pub(crate) share_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Revoked {
    #[schemars(schema_with = "string")]
    pub(crate) share_id: String,
    pub(crate) revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "string")]
    pub(crate) external_revoke_error: Option<String>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveShare>,
}

/// `ingress.revoke.v1`.
pub(crate) struct Revoke {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Revoke {
    const NAME: &'static str = "ingress.revoke.v1";
    type Input = RevokeArguments;
    type Output = Revoked;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Revoke an active ingress share immediately and tear down its external route and guarded loopback listener.",
            "End an active mobile or colleague preview before its TTL expires.",
        )
        .prerequisite(
            "an active share in sw://views/shares",
            Some("Read sw://views/shares to get the share_id."),
        )
        .example(json!({"share_id": "shr_01"}))
        .arguments(&[("share_id", "Share ID to revoke.")])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "revoke".into()]),
            positional: vec!["share_id".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let id = args.share_id.trim();
        let outcome = self.runtime.revoke(id).await?;
        let summary = match (outcome.revoked, &outcome.external_revoke_error) {
            (true, Some(err)) => format!(
                "revoked ingress share {} locally; external teardown failed: {err}",
                outcome.share_id
            ),
            (true, None) => format!("revoked ingress share {}", outcome.share_id),
            (false, _) => format!("ingress share {} was already inactive", outcome.share_id),
        };
        let mut native = json!({
            "share_id": outcome.share_id,
            "revoked": outcome.revoked,
        });
        if let Some(err) = &outcome.external_revoke_error {
            native["external_revoke_error"] = json!(err);
        }
        Ok(Ran::new(
            Revoked {
                share_id: outcome.share_id,
                revoked: outcome.revoked,
                external_revoke_error: outcome.external_revoke_error,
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
pub(crate) struct SweepArguments {}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Swept {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    #[schemars(schema_with = "array")]
    pub(crate) revoked_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(schema_with = "object")]
    pub(crate) external_revoke_errors: BTreeMap<String, String>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActiveShare>,
}

/// `ingress.shares.sweep.v1` (daemon-internal recurring TTL/Generation sweeper feeding `shares` View).
pub(crate) struct SharesSweep {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for SharesSweep {
    const NAME: &'static str = "ingress.shares.sweep.v1";
    type Input = SweepArguments;
    type Output = Swept;
    type Class = RepeatableRead;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Recurring background sweep that revokes expired or stale-Generation ingress shares and refreshes the shares View.",
            "Never directly: daemon-internal recurring sweep; read sw://views/shares instead.",
        )
        .avoid_when("Invoking interactively from CLI or MCP: submitting a recurring capability never settles; read sw://views/shares or run sw ingress shares.")
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let outcome = self.runtime.sweep_shares().await?;
        let summary = if outcome.external_revoke_errors.is_empty() {
            format!(
                "swept {} expired/stale share(s); {} active share(s)",
                outcome.revoked_ids.len(),
                outcome.rows.len()
            )
        } else {
            format!(
                "swept {} expired/stale share(s) ({} external revoke error(s)); {} active share(s)",
                outcome.revoked_ids.len(),
                outcome.external_revoke_errors.len(),
                outcome.rows.len()
            )
        };
        let mut native = json!({
            "revoked": outcome.revoked_ids.len(),
            "active": outcome.rows.len(),
        });
        if !outcome.external_revoke_errors.is_empty() {
            native["external_revoke_errors"] = json!(outcome.external_revoke_errors);
        }
        Ok(Ran::new(
            Swept {
                source: "ingress-shares",
                revoked_ids: outcome.revoked_ids,
                external_revoke_errors: outcome.external_revoke_errors,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}
