//! Atomic in-place rebind verb: `ingress.rebind.v1`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, object, open, undefaulted};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::binding_types::{BindingMode, RebindRequest, ServiceBinding};
use crate::binding_verbs::{MAX_BINDING_TTL_SECONDS, MIN_BINDING_TTL_SECONDS, trim_opt};
use crate::failure::{IngressError, VerbError};
use crate::types::IngressRuntime;

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct RebindArguments {
    #[schemars(length(min = 1))]
    pub(crate) binding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::binding_types::opt_binding_mode_schema")]
    pub(crate) mode: Option<BindingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ttl_seconds: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Rebound {
    #[schemars(schema_with = "object")]
    pub(crate) binding: ServiceBinding,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceBinding>,
}

/// `ingress.rebind.v1`.
pub(crate) struct Rebind {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Rebind {
    const NAME: &'static str = "ingress.rebind.v1";
    type Input = RebindArguments;
    type Output = Rebound;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Atomically rebind an existing directed service binding in place, preserving its binding_id and listen_port.",
            "Refresh a binding's pinned incarnation after an expected restart, or switch mode/tap/TTL without tearing down its local listener.",
        )
        .prerequisite(
            "active service binding",
            Some("Check sw://views/bindings for the binding_id created by ingress.bind.v1."),
        )
        .example(json!({"binding_id": "bnd_1", "expected_incarnation": "boot:pid:1234:5678", "ttl_seconds": 14400}))
        .arguments(&[
            ("binding_id", "Active binding ID to rebind in place."),
            ("expected_incarnation", "Optional incarnation required to match the live target before rebinding."),
            ("mode", "Optional incarnation handling mode update: follow or pin."),
            ("tap", "Optional toggle for bounded in-memory redacted L7 summaries."),
            ("ttl_seconds", "Optional new lifetime in seconds between 60 and 86400 from now."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "rebind".into()]),
            positional: vec!["binding_id".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let binding_id = args.binding_id.trim();
        if binding_id.is_empty() {
            return Err(IngressError::BindingInvalid("binding_id must not be empty".into()).into());
        }
        if let Some(ttl) = args.ttl_seconds
            && !(MIN_BINDING_TTL_SECONDS..=MAX_BINDING_TTL_SECONDS).contains(&ttl)
        {
            return Err(IngressError::BindingInvalid(format!(
                "ttl_seconds {ttl} must be between {MIN_BINDING_TTL_SECONDS} and {MAX_BINDING_TTL_SECONDS}"
            ))
            .into());
        }
        let outcome = self
            .runtime
            .rebind(RebindRequest {
                binding_id: binding_id.to_owned(),
                expected_incarnation: trim_opt(args.expected_incarnation),
                mode: args.mode,
                tap: args.tap,
                ttl_seconds: args.ttl_seconds,
            })
            .await?;
        let b = &outcome.binding;
        let summary = format!(
            "rebound {} -> {}/{} on {} (status={:?}, mode={:?}, pinned={:?})",
            b.binding_id,
            b.machine,
            b.service,
            b.listen_url,
            b.status,
            b.mode,
            b.pinned_incarnation
        );
        let native = json!({
            "binding_id": b.binding_id, "listen_url": b.listen_url, "listen_port": b.listen_port,
            "status": b.status, "mode": b.mode, "pinned_incarnation": b.pinned_incarnation,
            "observed_incarnation": b.observed_incarnation, "expires_at": b.expires_at,
        });
        Ok(Ran::new(
            Rebound {
                binding: outcome.binding,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}
