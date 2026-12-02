//! Phase 4B dev SSO / persona-switching verbs:
//! - `ingress.personas.observe.v1` (`RepeatableRead`): lists configured dev personas from
//!   `personas.yaml`, active machine bindings, and the daemon's local OIDC issuer/JWKS paths.
//! - `ingress.persona.set.v1` (`IdempotentWrite`): binds a configured persona to a running local
//!   machine's current Generation so `swd` injects short-lived EdDSA (`Ed25519`) JWTs and
//!   trusted-proxy headers on upstream requests without passwords.
//! - `ingress.persona.clear.v1` (`IdempotentWrite`): removes the active dev persona on a machine.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    CapabilityName, DeriveLease, EffectCall, FoldSpec, LeaseDecl, LeaseOn, Mode, ResourceAt,
    ResourceKind, ViewDecl, ViewUpdate,
};
use sw_verb::schema::{array, object, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, Options, Plain, Ran, RepeatableRead, Verb, complete, declare,
};

use crate::failure::IngressError;
use crate::types::{ActivePersonaBinding, IngressRuntime, PersonaSetRequest, PersonaSpec};
use crate::{ADAPTER, RegisterError};

pub const PERSONAS_VIEW: &str = "personas";
pub const DEFAULT_PERSONA_TTL_SECONDS: u64 = 14_400;
pub const MIN_PERSONA_TTL_SECONDS: u64 = 60;
pub const MAX_PERSONA_TTL_SECONDS: u64 = 86_400;

fn default_persona_ttl() -> u64 {
    DEFAULT_PERSONA_TTL_SECONDS
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservePersonasArguments {}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ObservedPersonas {
    #[schemars(schema_with = "string")]
    pub(crate) authority: String,
    #[schemars(schema_with = "string")]
    pub(crate) issuer_path: String,
    #[schemars(schema_with = "string")]
    pub(crate) jwks_path: String,
    #[schemars(schema_with = "string")]
    pub(crate) key_id: String,
    #[schemars(schema_with = "array")]
    pub(crate) catalog: Vec<PersonaSpec>,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActivePersonaBinding>,
}

/// `ingress.personas.observe.v1`.
pub(crate) struct ObservePersonas {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for ObservePersonas {
    const NAME: &'static str = "ingress.personas.observe.v1";
    type Input = ObservePersonasArguments;
    type Output = ObservedPersonas;
    type Class = RepeatableRead;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "List configured dev SSO personas, active machine persona bindings, and the daemon's local OIDC discovery/JWKS paths.",
            "Inspect which dev personas are configured in personas.yaml and which machines currently have an active dev SSO persona binding.",
        )
        .prerequisite(
            "swd running on the local host",
            Some("Reads configured personas from personas.yaml and active bindings into sw://views/personas."),
        )
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "personas".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let snap = self.runtime.observe_personas().await?;
        let summary = format!(
            "{} configured dev persona(s), {} active machine binding(s)",
            snap.catalog.len(),
            snap.rows.len()
        );
        let native = json!({
            "authority": snap.authority,
            "key_id": snap.key_id,
            "catalog_count": snap.catalog.len(),
            "active_count": snap.rows.len(),
        });
        Ok(Ran::new(
            ObservedPersonas {
                authority: snap.authority,
                issuer_path: snap.issuer_path,
                jwks_path: snap.jwks_path,
                key_id: snap.key_id,
                catalog: snap.catalog,
                rows: snap.rows,
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct PersonaSetArguments {
    /// Running local machine name to bind the dev persona to.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
    /// Persona name defined in `personas.yaml` (e.g. `admin`, `readonly`).
    #[schemars(length(min = 1))]
    pub(crate) persona: String,
    /// Binding lifetime in seconds between 60 and 86400 (default 14400 / 4h).
    #[serde(default = "default_persona_ttl")]
    pub(crate) ttl_seconds: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct PersonaSetResult {
    #[schemars(schema_with = "object")]
    pub(crate) binding: ActivePersonaBinding,
    #[schemars(schema_with = "string")]
    pub(crate) issuer_path: String,
    #[schemars(schema_with = "string")]
    pub(crate) jwks_path: String,
    #[schemars(schema_with = "string")]
    pub(crate) key_id: String,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActivePersonaBinding>,
}

/// `ingress.persona.set.v1`.
pub(crate) struct PersonaSet {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for PersonaSet {
    const NAME: &'static str = "ingress.persona.set.v1";
    type Input = PersonaSetArguments;
    type Output = PersonaSetResult;
    type Class = IdempotentWrite;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Bind a configured dev SSO persona to a running local machine's current Generation so swd injects short-lived signed EdDSA JWTs and trusted-proxy headers on upstream requests.",
            "Never directly: invoked by sw ingress persona (person-only; agents are denied by default policy and should request a persona-scoped ingress.grant.v1 instead).",
        )
        .avoid_when("Agent browser runs: use ingress.grant.v1 with --persona instead so acting and tested identities remain isolated.")
        .example(json!({
            "machine": "int-9709",
            "persona": "readonly",
            "ttl_seconds": 14400
        }))
        .arguments(&[
            ("machine", "Running local machine name to bind the dev persona to."),
            ("persona", "Persona name defined in personas.yaml beside config.toml."),
            ("ttl_seconds", "Binding lifetime in seconds between 60 and 86400 (default 14400 / 4h)."),
        ])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "persona".into()]),
            positional: vec!["machine".into(), "persona".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let machine = args.machine.trim();
        if machine.is_empty() {
            return Err(IngressError::Failed(
                "machine name must not be empty".into(),
            ));
        }
        let persona = args.persona.trim();
        if persona.is_empty() {
            return Err(IngressError::PersonaUnavailable(
                "persona name must not be empty".into(),
            ));
        }
        if !(MIN_PERSONA_TTL_SECONDS..=MAX_PERSONA_TTL_SECONDS).contains(&args.ttl_seconds) {
            return Err(IngressError::TtlInvalid(args.ttl_seconds));
        }
        let acting_principal = call
            .delegation
            .map(|d| d.for_person.to_string())
            .unwrap_or_else(|| format!("owner@{}", call.daemon.id));
        let outcome = self
            .runtime
            .set_persona(PersonaSetRequest {
                machine: machine.to_owned(),
                persona: persona.to_owned(),
                acting_principal,
                ttl_seconds: args.ttl_seconds,
            })
            .await?;
        let summary = format!(
            "bound dev persona {} (sub={}) to {} until {}",
            outcome.binding.persona,
            outcome.binding.sub,
            outcome.binding.machine,
            outcome.binding.expires_at
        );
        let native = json!({
            "machine": outcome.binding.machine,
            "persona": outcome.binding.persona,
            "sub": outcome.binding.sub,
            "key_id": outcome.key_id,
            "expires_at": outcome.binding.expires_at,
        });
        Ok(Ran::new(
            PersonaSetResult {
                binding: outcome.binding,
                issuer_path: outcome.issuer_path,
                jwks_path: outcome.jwks_path,
                key_id: outcome.key_id,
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
pub(crate) struct PersonaClearArguments {
    /// Local machine whose active dev persona binding should be cleared.
    #[schemars(length(min = 1))]
    pub(crate) machine: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct PersonaCleared {
    #[schemars(schema_with = "string")]
    pub(crate) machine: String,
    pub(crate) cleared: bool,
    #[schemars(schema_with = "array")]
    pub(crate) rows: Vec<ActivePersonaBinding>,
}

/// `ingress.persona.clear.v1`.
pub(crate) struct PersonaClear {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for PersonaClear {
    const NAME: &'static str = "ingress.persona.clear.v1";
    type Input = PersonaClearArguments;
    type Output = PersonaCleared;
    type Class = IdempotentWrite;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Clear the active dev SSO persona binding on a local machine immediately.",
            "Never directly: invoked by sw ingress persona-clear (person-only; agents are denied by default policy).",
        )
        .example(json!({ "machine": "int-9709" }))
        .arguments(&[("machine", "Local machine name whose active dev persona should be cleared.")])
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "persona-clear".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let machine = args.machine.trim();
        if machine.is_empty() {
            return Err(IngressError::Failed(
                "machine name must not be empty".into(),
            ));
        }
        let outcome = self.runtime.clear_persona(machine).await?;
        let summary = if outcome.cleared {
            format!("cleared dev persona binding for {}", outcome.machine)
        } else {
            format!("no active dev persona binding for {}", outcome.machine)
        };
        let native = json!({
            "machine": outcome.machine,
            "cleared": outcome.cleared,
        });
        Ok(Ran::new(
            PersonaCleared {
                machine: outcome.machine,
                cleared: outcome.cleared,
                rows: outcome.rows,
            },
            native,
            summary,
        ))
    }
}

fn persona_resource(
    arguments: &Value,
    _machines: &dyn sw_kernel_types::MachineNames,
) -> Option<String> {
    let machine = arguments.get("machine").and_then(Value::as_str)?;
    Some(format!("ingress:persona:{machine}"))
}

fn persona_write(o: &mut Options) {
    let timeout = SignedDuration::from_secs(30);
    o.timeout = timeout;
    o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(persona_resource))));
    o.leases = vec![
        LeaseDecl::on(
            ResourceKind::Workflow,
            Mode::ExclusiveWrite,
            LeaseOn::Derived(DeriveLease(Arc::new(persona_resource))),
            timeout,
        )
        .naming("ingress:persona:<machine>")
        .waiting(),
    ];
    o.publishes = vec![PERSONAS_VIEW.into(), "operation".into()];
}

pub(crate) fn register_personas(
    composer: &mut Composer,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            ObservePersonas {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = SignedDuration::from_secs(30);
            o.publishes = vec![PERSONAS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(
            PersonaSet {
                runtime: runtime.clone(),
            },
            ADAPTER,
        )
        .options(persona_write),
    )?);
    composer.capability(complete(
        declare(PersonaClear { runtime }, ADAPTER).options(persona_write),
    )?);
    let observe_cap = CapabilityName::new(ObservePersonas::NAME)?;
    let set_cap = CapabilityName::new(PersonaSet::NAME)?;
    let clear_cap = CapabilityName::new(PersonaClear::NAME)?;
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: PERSONAS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(900),
        },
        capability: observe_cap,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(set_cap, "/rows"),
            ViewUpdate::whole(clear_cap, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    Ok(())
}
