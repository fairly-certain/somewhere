//! Observed host listener verbs of the ingress family:
//! - `ingress.attach.v1` (`IdempotentWrite`, registers an already-running loopback listener with
//!   `observed = true` and zero kill authority)
//! - `ingress.detach.v1` (`IdempotentWrite`, removes the route without killing or signaling it)

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, integer, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::failure::{IngressError, VerbError};
use crate::types::{AttachRequest, DetachRequest, HostRewrite, IngressRuntime, ServiceEndpoint};

/// Whether `name` matches `[a-z0-9][a-z0-9-]{0,62}`.
pub(crate) fn is_valid_machine_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether `name` matches `[a-z][a-z0-9-]{0,30}` and does not contain `--` (the mux separator).
pub(crate) fn is_valid_service_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=31).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !name.contains("--")
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct AttachArguments {
    /// Observed host target name matching `[a-z0-9][a-z0-9-]{0,62}`.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Service name matching `[a-z][a-z0-9-]{0,30}`.
    #[schemars(length(min = 1))]
    pub(crate) service: String,
    /// Loopback TCP port (1024..=65535) where the listener is already running.
    pub(crate) port: u16,
    /// Upstream `Host` header rewrite mode (`"preserve"` or `"localhost"`, default `"preserve"`).
    #[serde(default)]
    #[schemars(schema_with = "crate::types::host_rewrite_schema")]
    pub(crate) host_rewrite: HostRewrite,
    /// Optional listener incarnation identity (changes when the process restarts on the same port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) incarnation: Option<String>,
    /// Optional realm label for `<service>--<machine>.<realm>.sw.localhost`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) realm: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Attached {
    #[schemars(schema_with = "object")]
    pub(crate) endpoint: ServiceEndpoint,
    #[schemars(schema_with = "array")]
    pub(crate) endpoints: Vec<ServiceEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "integer")]
    pub(crate) mux_port: Option<u16>,
}

/// `ingress.attach.v1`.
pub(crate) struct Attach {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Attach {
    const NAME: &'static str = "ingress.attach.v1";
    type Input = AttachArguments;
    type Output = Attached;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Attach an already-running loopback host listener to the local ingress mux proxy as an observed endpoint with zero kill authority.",
            "Expose a dev server managed outside Somewhere (for example in tmux) at http://<service>--<machine>[.<realm>].sw.localhost:<mux_port>/ without adopting its process lifecycle.",
        )
        .avoid_when("Routing a Somewhere-managed machine: declare its route in ~/.config/somewhere/routes instead.")
        .prerequisite(
            "listening loopback TCP port",
            Some("Verify the port (>= 1024) via ingress.listeners.observe.v1."),
        )
        .example(json!({
            "machine": "tmux-app",
            "service": "web",
            "port": 3000,
            "host_rewrite": "preserve",
            "incarnation": "inc-1"
        }))
        .arguments(&[
            ("machine", "Target host label matching [a-z0-9][a-z0-9-]{0,62}."),
            ("service", "Service label matching [a-z][a-z0-9-]{0,30} without \"--\"."),
            ("port", "Already-listening loopback TCP port (1024..=65535)."),
            ("host_rewrite", "Upstream Host header mode: preserve (default) or localhost."),
            ("incarnation", "Optional listener incarnation identity."),
            ("realm", "Optional realm label for <service>--<machine>.<realm>.sw.localhost."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "attach".into()]),
            positional: vec!["machine".into(), "service".into(), "port".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let machine = args.machine.trim();
        if !is_valid_machine_name(machine) {
            return Err(IngressError::Failed(format!(
                "machine name {machine:?} must match [a-z0-9][a-z0-9-]{{0,62}}"
            ))
            .into());
        }
        let service = args.service.trim();
        if !is_valid_service_name(service) {
            return Err(IngressError::Failed(format!(
                "service name {service:?} must match [a-z][a-z0-9-]{{0,30}} and must not contain \"--\""
            ))
            .into());
        }
        if args.port < 1024 {
            return Err(IngressError::PortInvalid(args.port).into());
        }
        let incarnation = match args.incarnation {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(IngressError::Failed("incarnation must not be empty".into()).into());
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        let realm = match args.realm {
            Some(raw) => {
                let trimmed = raw.trim();
                if !is_valid_machine_name(trimmed) {
                    return Err(IngressError::Failed(format!(
                        "realm {trimmed:?} must match [a-z0-9][a-z0-9-]{{0,62}}"
                    ))
                    .into());
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };
        let outcome = self
            .runtime
            .attach(AttachRequest {
                machine: machine.to_owned(),
                service: service.to_owned(),
                port: args.port,
                host_rewrite: args.host_rewrite,
                incarnation,
                realm,
            })
            .await?;
        let summary = format!(
            "attached observed listener {}--{} on 127.0.0.1:{}",
            outcome.endpoint.service, outcome.endpoint.machine, outcome.endpoint.port
        );
        let mut native = json!({
            "machine": outcome.endpoint.machine,
            "service": outcome.endpoint.service,
            "port": outcome.endpoint.port,
            "incarnation": outcome.endpoint.incarnation,
            "observed": outcome.endpoint.observed,
        });
        if let Some(mux_port) = outcome.mux_port {
            native["mux_port"] = json!(mux_port);
        }
        Ok(Ran::new(
            Attached {
                endpoint: outcome.endpoint,
                endpoints: outcome.endpoints,
                mux_port: outcome.mux_port,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct DetachArguments {
    /// Observed host target name matching `[a-z0-9][a-z0-9-]{0,62}`.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Service name matching `[a-z][a-z0-9-]{0,30}`.
    #[schemars(length(min = 1))]
    pub(crate) service: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Detached {
    #[schemars(schema_with = "string")]
    pub(crate) machine: String,
    #[schemars(schema_with = "string")]
    pub(crate) service: String,
    pub(crate) detached: bool,
    #[schemars(schema_with = "array")]
    pub(crate) endpoints: Vec<ServiceEndpoint>,
}

/// `ingress.detach.v1`.
pub(crate) struct Detach {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Detach {
    const NAME: &'static str = "ingress.detach.v1";
    type Input = DetachArguments;
    type Output = Detached;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Detach an observed host listener route without killing or signaling its process.",
            "Stop routing http://<service>--<machine>[.<realm>].sw.localhost:<mux_port>/ while leaving the underlying listener running.",
        )
        .prerequisite(
            "attached observed listener route",
            Some("Check sw://views/endpoints for observed routes attached via ingress.attach.v1."),
        )
        .example(json!({"machine": "tmux-app", "service": "web"}))
        .arguments(&[
            ("machine", "Observed host label matching [a-z0-9][a-z0-9-]{0,62}."),
            ("service", "Service label matching [a-z][a-z0-9-]{0,30} without \"--\"."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "detach".into()]),
            positional: vec!["machine".into(), "service".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let machine = args.machine.trim();
        if !is_valid_machine_name(machine) {
            return Err(IngressError::Failed(format!(
                "machine name {machine:?} must match [a-z0-9][a-z0-9-]{{0,62}}"
            ))
            .into());
        }
        let service = args.service.trim();
        if !is_valid_service_name(service) {
            return Err(IngressError::Failed(format!(
                "service name {service:?} must match [a-z][a-z0-9-]{{0,30}} and must not contain \"--\""
            ))
            .into());
        }
        let outcome = self
            .runtime
            .detach(DetachRequest {
                machine: machine.to_owned(),
                service: service.to_owned(),
            })
            .await?;
        let summary = if outcome.detached {
            format!(
                "detached observed listener {}--{} (process untouched)",
                outcome.service, outcome.machine
            )
        } else {
            format!(
                "observed listener {}--{} was not attached",
                outcome.service, outcome.machine
            )
        };
        let native = json!({
            "machine": outcome.machine,
            "service": outcome.service,
            "detached": outcome.detached,
        });
        Ok(Ran::new(
            Detached {
                machine: outcome.machine,
                service: outcome.service,
                detached: outcome.detached,
                endpoints: outcome.endpoints,
            },
            native,
            summary,
        ))
    }
}
