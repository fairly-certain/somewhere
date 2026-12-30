//! Typed capabilities of the ingress family:
//! - `ingress.observe.v1` (one-shot `RepeatableRead`, feeds the `endpoints` View and `sw ingress status`)
//! - `ingress.poll.v1` (recurring `RepeatableRead`, daemon background schedule keeping `endpoints` View fresh)
//! - `ingress.pin.v1` (`IdempotentWrite`, pins bare `localhost:<port>` to a machine Generation)
//! - `ingress.unpin.v1` (`IdempotentWrite`, releases a bare `localhost:<port>` pin)

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, integer, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::failure::{IngressError, VerbError};
use crate::types::{IngressRuntime, PortConflict, PortPin, ServiceEndpoint};

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ObserveArguments {
    /// Read every running machine's routes file again immediately instead of waiting for TTL.
    #[serde(default)]
    pub(crate) reread: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Observed {
    #[schemars(schema_with = "string")]
    pub(crate) source: &'static str,
    pub(crate) serving: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "integer")]
    pub(crate) mux_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "string")]
    pub(crate) mux_conflict: Option<String>,
    #[schemars(schema_with = "array")]
    pub(crate) ports: Vec<u16>,
    #[schemars(schema_with = "array")]
    pub(crate) pins: Vec<PortPin>,
    #[schemars(schema_with = "array")]
    pub(crate) conflicts: Vec<PortConflict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "array")]
    pub(crate) unlisted: Vec<String>,
    /// Abstract `ServiceEndpoint` rows folded into the `endpoints` View.
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceEndpoint>,
}

async fn run_observe(
    runtime: &dyn IngressRuntime,
    reread: bool,
) -> Result<Ran<Observed>, IngressError> {
    let snapshot = runtime.observe(reread).await?;
    let endpoint_count = snapshot.endpoints.len();
    let pin_count = snapshot.pins.len();
    let summary = if !snapshot.serving {
        "local ingress proxy is not serving".to_owned()
    } else {
        format!(
            "observed {endpoint_count} endpoint(s), {} bound port(s), {pin_count} localhost pin(s)",
            snapshot.ports.len()
        )
    };
    let native = json!({
        "endpoints": endpoint_count,
        "ports": snapshot.ports.len(),
        "pins": pin_count,
        "conflicts": snapshot.conflicts.len(),
    });
    let output = Observed {
        source: crate::ADAPTER,
        serving: snapshot.serving,
        mux_port: snapshot.mux_port,
        mux_conflict: snapshot.mux_conflict,
        ports: snapshot.ports,
        pins: snapshot.pins,
        conflicts: snapshot.conflicts,
        unlisted: snapshot.unlisted,
        rows: snapshot.endpoints,
    };
    Ok(Ran::new(output, native, summary))
}

/// `ingress.observe.v1` (one-shot repeatable read safe for CLI `sw ingress status` and MCP).
pub(crate) struct Observe {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Observe {
    const NAME: &'static str = "ingress.observe.v1";
    type Input = ObserveArguments;
    type Output = Observed;
    type Class = RepeatableRead;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Observe local machines' abstract service endpoints, bound loopback ports, conflicts, and active bare-localhost pins.",
            "Inspect which web services are declared across local machines and feed the endpoints View without hardcoding owner-local URLs.",
        )
        .prerequisite(
            "swd local ingress proxy running",
            Some("Inspects local routes and pins into sw://views/endpoints."),
        )
        .example(json!({"reread": true}))
        .arguments(&[(
            "reread",
            "Read every running machine's routes file again immediately rather than waiting for the 10-minute TTL.",
        )])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "status".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        run_observe(self.runtime.as_ref(), args.reread)
            .await
            .map_err(Into::into)
    }
}

/// `ingress.poll.v1` (daemon-internal recurring schedule that keeps the `endpoints` View fresh).
pub(crate) struct Poll {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Poll {
    const NAME: &'static str = "ingress.poll.v1";
    type Input = ObserveArguments;
    type Output = Observed;
    type Class = RepeatableRead;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Recurring background poll that refreshes local ingress endpoints, bound ports, conflicts, and pins into the endpoints View.",
            "Never directly: daemon-internal recurring schedule; read sw://views/endpoints or run one-shot ingress.observe.v1 instead.",
        )
        .avoid_when("Invoking interactively from CLI or MCP: submitting a recurring capability never settles; use ingress.observe.v1 or read the endpoints View.")
        .example(json!({}))
        .arguments(&[(
            "reread",
            "Read every running machine's routes file again immediately rather than waiting for the 10-minute TTL.",
        )])
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        run_observe(self.runtime.as_ref(), args.reread)
            .await
            .map_err(Into::into)
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct PinArguments {
    /// Name of the running local machine to bind bare `localhost:<port>` to.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Guest port (1024..=65535) declared in the machine's routes file.
    pub(crate) port: u16,
    /// Replace an existing pin held by another machine instead of refusing with SW_INGRESS_PORT_PINNED.
    #[serde(default)]
    pub(crate) force: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Pinned {
    #[schemars(schema_with = "object")]
    pub(crate) pin: PortPin,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "string")]
    pub(crate) replaced_machine: Option<String>,
}

/// `ingress.pin.v1`.
pub(crate) struct Pin {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Pin {
    const NAME: &'static str = "ingress.pin.v1";
    type Input = PinArguments;
    type Output = Pinned;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Pin bare http://localhost:<port>/ to one running local machine's current resource Generation under an exclusive port Lease.",
            "An OAuth callback or legacy credential requires exact http://localhost:<port>/ rather than http://<machine>.sw.localhost:<port>/.",
        )
        .avoid_when("Normal multi-machine browsing: prefer http://<machine>.sw.localhost:<port>/ so every machine stays reachable simultaneously.")
        .prerequisite(
            "a running local machine in sw://views/endpoints",
            Some("Read sw://views/endpoints to confirm the machine name and declared port."),
        )
        .example(json!({"machine": "int-9313", "port": 3000, "force": false}))
        .arguments(&[
            ("machine", "Running local machine name to route bare localhost:<port> to."),
            ("port", "Declared guest web port (1024..=65535)."),
            ("force", "When true, replace an existing localhost:<port> pin held by another machine."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "pin".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        if args.port < 1024 {
            return Err(IngressError::PortInvalid(args.port).into());
        }
        let outcome = self
            .runtime
            .pin(args.machine.trim(), args.port, args.force)
            .await?;
        let summary = match &outcome.replaced_machine {
            Some(prev) => format!(
                "pinned http://localhost:{}/ to {} (replaced {})",
                outcome.pin.port, outcome.pin.machine, prev
            ),
            None => format!(
                "pinned http://localhost:{}/ to {}",
                outcome.pin.port, outcome.pin.machine
            ),
        };
        let native = json!({
            "port": outcome.pin.port,
            "machine": outcome.pin.machine,
            "generation": outcome.pin.machine_generation,
            "replaced": outcome.replaced_machine,
        });
        Ok(Ran::new(
            Pinned {
                pin: outcome.pin,
                replaced_machine: outcome.replaced_machine,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct UnpinArguments {
    /// Loopback port (1024..=65535) to unpin from bare `localhost:<port>`.
    pub(crate) port: u16,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Unpinned {
    #[schemars(schema_with = "integer")]
    pub(crate) port: u16,
    pub(crate) removed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "string")]
    pub(crate) previous_machine: Option<String>,
}

/// `ingress.unpin.v1`.
pub(crate) struct Unpin {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Unpin {
    const NAME: &'static str = "ingress.unpin.v1";
    type Input = UnpinArguments;
    type Output = Unpinned;
    type Class = IdempotentWrite;
    type Failure = VerbError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Release a bare http://localhost:<port>/ pin.",
            "Stop routing bare localhost:<port> to a pinned machine so another machine or local host process can use it.",
        )
        .prerequisite(
            "an active localhost pin in sw://views/endpoints",
            Some("Read sw://views/endpoints to confirm the pinned port."),
        )
        .example(json!({"port": 3000}))
        .arguments(&[("port", "Pinned loopback port (1024..=65535) to release.")])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "unpin".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        if args.port < 1024 {
            return Err(IngressError::PortInvalid(args.port).into());
        }
        let outcome = self.runtime.unpin(args.port).await?;
        let summary = match (&outcome.previous_machine, outcome.removed) {
            (Some(prev), true) => {
                format!("unpinned http://localhost:{}/ from {prev}", outcome.port)
            }
            _ => format!("http://localhost:{}/ was not pinned", outcome.port),
        };
        let native = json!({
            "port": outcome.port,
            "removed": outcome.removed,
            "previous_machine": outcome.previous_machine,
        });
        Ok(Ran::new(
            Unpinned {
                port: outcome.port,
                removed: outcome.removed,
                previous_machine: outcome.previous_machine,
            },
            native,
            summary,
        ))
    }
}
