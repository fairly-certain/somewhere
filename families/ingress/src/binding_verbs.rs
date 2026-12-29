//! Phase 2 Slice 2 directed both-end-fenced service binding and witness verbs:
//! `ingress.bind.v1`, `ingress.unbind.v1`, `ingress.bindings.observe.v1`,
//! `ingress.bindings.sweep.v1`, and `ingress.witness.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::{FamilyRegistrar as Composer, StartRead};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    CapabilityName, DeriveLease, EffectCall, FoldSpec, LeaseDecl, LeaseOn, Mode, Rate, Recurrence,
    ResourceAt, ResourceKind, SourceBudget, ViewDecl, ViewUpdate,
};
use sw_verb::schema::{array, object, open, string, undefaulted};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, Options, Plain, Ran, RepeatableRead, Verb, complete, declare,
};

use crate::attach_verbs::is_valid_service_name;
use crate::binding_types::{
    BindRequest, BindingMode, ServiceBinding, ServiceWitness, UnbindRequest, WitnessRequest,
};
use crate::failure::IngressError;
use crate::types::IngressRuntime;
use crate::{ADAPTER, OBSERVE_INTERVAL, RegisterError, Settings, WRITE_TIMEOUT};

pub const BINDINGS_VIEW: &str = "bindings";
pub const DEFAULT_BINDING_TTL_SECONDS: u64 = 14_400;
pub const MIN_BINDING_TTL_SECONDS: u64 = 60;
pub const MAX_BINDING_TTL_SECONDS: u64 = 86_400;

fn default_binding_ttl() -> u64 {
    DEFAULT_BINDING_TTL_SECONDS
}
fn default_probe() -> Option<bool> {
    Some(true)
}
pub(crate) fn trim_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoArguments {}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct BindArguments {
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    #[schemars(length(min = 1))]
    pub(crate) service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) consumer_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) consumer_generation: Option<String>,
    #[serde(default)]
    pub(crate) mode: BindingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) listen_port: Option<u16>,
    #[serde(default = "default_binding_ttl")]
    pub(crate) ttl_seconds: u64,
    #[serde(default)]
    pub(crate) tap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wiretap_session_id: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Bound {
    #[schemars(schema_with = "object")]
    pub(crate) binding: ServiceBinding,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceBinding>,
}

/// `ingress.bind.v1`.
pub(crate) struct Bind {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Bind {
    const NAME: &'static str = "ingress.bind.v1";
    type Input = BindArguments;
    type Output = Bound;
    type Class = IdempotentWrite;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Create a directed, both-end-fenced local loopback binding to a running machine or observed service with optional incarnation pinning and redacted L7 tap summaries.",
            "Bind a frontend, test runner, or agent to a specific backend incarnation (mode=pin) or follow clean restarts with transition tracking (mode=follow).",
        )
        .prerequisite(
            "running machine or observed service endpoint",
            Some("Check sw://views/endpoints or sw://views/machines for the target service."),
        )
        .example(json!({"machine": "int-9709", "service": "api", "consumer_scope": "fe-master", "mode": "pin", "tap": true}))
        .arguments(&[
            ("machine", "Target machine name (managed or observed)."),
            ("service", "Service label matching [a-z][a-z0-9-]{0,30} without \"--\"."),
            ("consumer_scope", "Consumer label stamped on non-authoritative forwarding headers."),
            ("consumer_generation", "Optional consumer generation checked on every request."),
            ("mode", "Incarnation handling mode: follow (default) or pin."),
            ("port", "Optional explicit target port (1024..=65535)."),
            ("listen_port", "Optional loopback listen port (0 or omitted for ephemeral)."),
            ("ttl_seconds", "Binding lifetime in seconds between 60 and 86400 (default 14400)."),
            ("tap", "Capture bounded in-memory redacted L7 summaries."),
            ("fixture_ref", "Optional fixture reference identifier."),
            ("wiretap_session_id", "Optional external wiretap session identifier."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "bind".into()]),
            positional: vec!["machine".into(), "service".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let machine = args.machine.trim();
        let service = args.service.trim();
        if machine.is_empty() {
            return Err(IngressError::BindingInvalid(
                "machine name must not be empty".into(),
            ));
        }
        if !is_valid_service_name(service) {
            return Err(IngressError::BindingInvalid(format!(
                "service name {service:?} must match [a-z][a-z0-9-]{{0,30}} without \"--\""
            )));
        }
        if let Some(p) = args.port
            && p < 1024
        {
            return Err(IngressError::PortInvalid(p));
        }
        if let Some(lp) = args.listen_port
            && lp != 0
            && lp < 1024
        {
            return Err(IngressError::PortInvalid(lp));
        }
        if !(MIN_BINDING_TTL_SECONDS..=MAX_BINDING_TTL_SECONDS).contains(&args.ttl_seconds) {
            return Err(IngressError::BindingInvalid(format!(
                "ttl_seconds {} must be between {MIN_BINDING_TTL_SECONDS} and {MAX_BINDING_TTL_SECONDS}",
                args.ttl_seconds
            )));
        }
        let consumer_scope = trim_opt(args.consumer_scope)
            .or_else(|| {
                call.delegation
                    .map(|d| format!("delegation:{}", d.granted_by))
            })
            .or_else(|| {
                let ctx = call.context.to_string();
                (!ctx.is_empty()).then_some(ctx)
            })
            .unwrap_or_else(|| "local".to_owned());
        let attempt_key = format!("{}:{:?}", call.attempt.operation, call.attempt.restart);
        let outcome = self
            .runtime
            .bind(BindRequest {
                attempt_key,
                machine: machine.to_owned(),
                service: service.to_owned(),
                consumer_scope,
                consumer_generation: trim_opt(args.consumer_generation),
                mode: args.mode,
                port: args.port,
                listen_port: args.listen_port,
                ttl_seconds: args.ttl_seconds,
                tap: args.tap,
                fixture_ref: trim_opt(args.fixture_ref),
                wiretap_session_id: trim_opt(args.wiretap_session_id),
            })
            .await?;
        let b = &outcome.binding;
        let summary = format!(
            "bound {} ({}) -> {}/{} on {} (mode={:?}, shared={}, consumers={})",
            b.binding_id,
            b.consumer_scope,
            b.machine,
            b.service,
            b.listen_url,
            b.mode,
            b.shared_target,
            b.consumer_count
        );
        let native = json!({
            "binding_id": b.binding_id, "listen_url": b.listen_url, "listen_port": b.listen_port,
            "shared_target": b.shared_target, "consumer_count": b.consumer_count, "pinned_incarnation": b.pinned_incarnation,
        });
        Ok(Ran::new(
            Bound {
                binding: outcome.binding,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnbindArguments {
    #[schemars(length(min = 1))]
    pub(crate) binding_id: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Unbound {
    #[schemars(schema_with = "string")]
    pub(crate) binding_id: String,
    pub(crate) unbound: bool,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceBinding>,
}

/// `ingress.unbind.v1`.
pub(crate) struct Unbind {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Unbind {
    const NAME: &'static str = "ingress.unbind.v1";
    type Input = UnbindArguments;
    type Output = Unbound;
    type Class = IdempotentWrite;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Release a directed service binding and close its local loopback listener.",
            "Tear down an active binding created by ingress.bind.v1.",
        )
        .prerequisite(
            "active service binding",
            Some("Check sw://views/bindings for the binding_id to release."),
        )
        .example(json!({"binding_id": "bnd_1"}))
        .arguments(&[("binding_id", "Active binding ID to release.")])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "unbind".into()]),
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
            return Err(IngressError::BindingInvalid(
                "binding_id must not be empty".into(),
            ));
        }
        let outcome = self
            .runtime
            .unbind(UnbindRequest {
                binding_id: binding_id.to_owned(),
            })
            .await?;
        let summary = if outcome.unbound {
            format!("unbound service binding {}", outcome.binding_id)
        } else {
            format!("no active service binding {}", outcome.binding_id)
        };
        let native = json!({"binding_id": outcome.binding_id, "unbound": outcome.unbound});
        Ok(Ran::new(
            Unbound {
                binding_id: outcome.binding_id,
                unbound: outcome.unbound,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ObservedBindings {
    #[schemars(schema_with = "string")]
    pub(crate) authority: String,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceBinding>,
}

/// `ingress.bindings.observe.v1`.
pub(crate) struct ObserveBindings {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for ObserveBindings {
    const NAME: &'static str = "ingress.bindings.observe.v1";
    type Input = NoArguments;
    type Output = ObservedBindings;
    type Class = RepeatableRead;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List active directed service bindings and their incarnation/fan-in status.",
            "Inspect active bindings in sw://views/bindings.",
        )
        .prerequisite(
            "local swd daemon running",
            Some("Check sw://views/daemon on the local host."),
        )
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "bindings".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let snap = self.runtime.observe_bindings().await?;
        let summary = format!("{} active service binding(s)", snap.rows.len());
        let native = json!({"authority": snap.authority, "count": snap.rows.len()});
        Ok(Ran::new(
            ObservedBindings {
                authority: snap.authority,
                rows: snap.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct BindingsSwept {
    #[schemars(schema_with = "array")]
    pub(crate) expired_ids: Vec<String>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ServiceBinding>,
}

/// `ingress.bindings.sweep.v1`.
pub(crate) struct BindingsSweep {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for BindingsSweep {
    const NAME: &'static str = "ingress.bindings.sweep.v1";
    type Input = NoArguments;
    type Output = BindingsSwept;
    type Class = RepeatableRead;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Recover persisted bindings, expire past-TTL listeners, refresh fan-in/incarnation status, and publish the bindings View.",
            "Never directly: daemon-internal recurring sweep feeding sw://views/bindings.",
        )
        .avoid_when("Submitting interactively from CLI or MCP: use ingress.bindings.observe.v1 instead.")
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let outcome = self.runtime.sweep_bindings().await?;
        let summary = format!(
            "expired {} binding(s); {} active",
            outcome.expired_ids.len(),
            outcome.rows.len()
        );
        let native = json!({"expired_count": outcome.expired_ids.len(), "active_count": outcome.rows.len(), "persist_error": outcome.persist_error});
        Ok(Ran::new(
            BindingsSwept {
                expired_ids: outcome.expired_ids,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct WitnessArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) probe_path: Option<String>,
    #[serde(default = "default_probe")]
    pub(crate) probe: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expected_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wiretap_session_id: Option<String>,
}

/// `ingress.witness.v1`.
pub(crate) struct Witness {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for Witness {
    const NAME: &'static str = "ingress.witness.v1";
    type Input = WitnessArguments;
    type Output = ServiceWitness;
    type Class = RepeatableRead;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Probe a bound or addressed service with a fresh nonce and produce an epistemic witness distinguishing Declared, Observed, IndependentlyConfirmed, and Unknown.",
            "Verify which backend incarnation and revision actually answered a request, including shared fan-in and recent redacted tap summaries.",
        )
        .prerequisite(
            "active binding or running target service",
            Some("Check sw://views/bindings or sw://views/endpoints for the target."),
        )
        .example(json!({"binding_id": "bnd_1", "expected_revision": "rev-abc", "probe_path": "/healthz"}))
        .arguments(crate::binding_types::WITNESS_ARGUMENTS)
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "witness".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let binding_id = trim_opt(args.binding_id);
        let machine = trim_opt(args.machine);
        let service = trim_opt(args.service);
        if binding_id.is_none() && (machine.is_none() || service.is_none()) {
            return Err(IngressError::BindingInvalid(
                "specify binding_id or both machine and service".into(),
            ));
        }
        let witness = self
            .runtime
            .witness(WitnessRequest {
                binding_id,
                machine,
                service,
                probe_path: trim_opt(args.probe_path),
                probe: args.probe.unwrap_or(true),
                expected_revision: trim_opt(args.expected_revision),
                fixture_ref: trim_opt(args.fixture_ref),
                wiretap_session_id: trim_opt(args.wiretap_session_id),
            })
            .await?;
        let summary = format!(
            "witness {:?}: {} (nonce={})",
            witness.epistemic_status, witness.reason, witness.request_nonce
        );
        let native = json!({
            "epistemic_status": witness.epistemic_status, "request_nonce": witness.request_nonce,
            "probe_status": witness.probe_status, "incarnation_match": witness.incarnation_match, "revision_match": witness.revision_match,
            "fixture_match": witness.fixture_match, "responding_fixture_ref": witness.responding_fixture_ref,
        });
        Ok(Ran::new(witness, native, summary))
    }
}

fn binding_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    if let Some(binding_id) = arguments.get("binding_id").and_then(Value::as_str) {
        return Some(format!("ingress:binding:{binding_id}"));
    }
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    let service = arguments.get("service").and_then(Value::as_str)?;
    let consumer = arguments
        .get("consumer_scope")
        .and_then(Value::as_str)
        .unwrap_or("local");
    Some(format!("ingress:binding:{consumer}:{machine}:{service}"))
}

pub(crate) fn binding_write(o: &mut Options) {
    let derived = DeriveLease(Arc::new(binding_resource));
    o.timeout = WRITE_TIMEOUT;
    o.resource = Some(ResourceAt::Derived(derived.clone()));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(derived),
            WRITE_TIMEOUT,
        )
        .naming("ingress:binding:<target>")
        .waiting(),
    ];
    o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
}

pub(crate) fn register_bindings(
    composer: &mut Composer,
    settings: Settings,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    let bind_cap = CapabilityName::new(Bind::NAME)?;
    let rebind_cap = CapabilityName::new(crate::binding_rebind::Rebind::NAME)?;
    let unbind_cap = CapabilityName::new(Unbind::NAME)?;
    let observe_cap = CapabilityName::new(ObserveBindings::NAME)?;
    let sweep_cap = CapabilityName::new(BindingsSweep::NAME)?;
    composer.capability(complete(
        declare(
            Bind {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(binding_write),
    )?);
    composer.capability(complete(
        declare(
            crate::binding_rebind::Rebind {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(binding_write),
    )?);
    composer.capability(complete(
        declare(
            Unbind {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(binding_write),
    )?);
    composer.capability(complete(
        declare(
            ObserveBindings {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(30);
            o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(
            BindingsSweep {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.recurring(Recurrence {
                interval: OBSERVE_INTERVAL,
                jitter: SignedDuration::from_secs(5),
                while_failing: None,
                source: Arc::new(|_| Ok("ingress-bindings".to_owned())),
                budget: SourceBudget {
                    capacity: 4,
                    refill: Rate {
                        tokens_per_hour: 2.0 * 3600.0 / OBSERVE_INTERVAL.as_secs_f64(),
                    },
                },
            });
            o.timeout = SignedDuration::from_secs(45);
            o.triggered_by = vec![bind_cap.clone(), rebind_cap.clone(), unbind_cap.clone()];
            o.publishes = vec![BINDINGS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(declare(Witness { runtime }, ADAPTER).options(
        |o| {
            o.timeout = SignedDuration::from_secs(30);
            o.publishes = vec!["operation".into()];
        },
    ))?);
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: BINDINGS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: observe_cap,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(sweep_cap.clone(), "/rows"),
            ViewUpdate::whole(bind_cap, "/rows"),
            ViewUpdate::whole(rebind_cap, "/rows"),
            ViewUpdate::whole(unbind_cap, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    if settings.follow {
        composer.follow(StartRead {
            name: "ingress-bindings-sweep".into(),
            capability: sweep_cap,
            arguments: json!({}),
        });
    }
    Ok(())
}
