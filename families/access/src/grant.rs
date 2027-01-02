//! The family's three verbs: a grant, a revoke and the read of the counts, each with what it
//! does, when to use it, one example and what each argument means, the registry View's
//! descriptor, which the MCP export and the generated skills read.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::json;
use sw_kernel_types::{ContextId, EffectCall};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, NoArguments, Plain, Ran, RepeatableRead, Verb};

use crate::ADAPTER;
use crate::access::{Access, GrantRow};
use crate::failure::AccessFailure;
use crate::output::{COVERAGE, Granted, Observed};

/// Use the same name the machines View selected for the Decision and writer
/// Lease. Resolving a kind alias again against only machines with channels can
/// miss that instance or select a different principal.
fn leased_machine<'a>(
    call: &'a EffectCall<'_>,
    submitted: &'a str,
    destination: &str,
) -> Result<&'a str, AccessFailure> {
    // Direct effects without a kernel use the supplied machine name.
    if call.fences.is_empty() {
        return Ok(submitted);
    }
    let prefix = call.context.scoped("access:machine:");
    call.fences
        .iter()
        .filter(|f| f.resource.kind == sw_kernel_types::ResourceKind::Workflow)
        .find_map(|f| {
            f.resource
                .id
                .strip_prefix(&prefix)?
                .strip_suffix(destination)?
                .strip_suffix('/')
        })
        .filter(|machine| !machine.is_empty())
        .ok_or_else(|| AccessFailure::NoChannel {
            machine: submitted.to_owned(),
        })
}

/// What a grant or a revoke answers: the row it wrote, with `summary`.
fn granted(row: &GrantRow, summary: String) -> Ran<Granted> {
    let native = json!({"grant": row.key, "state": row.state});
    Ran::new(Granted::of(row), native, summary)
}

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are not an object or a sequence of the wrong length ("expected struct
/// GrantArguments with 5 elements"), and that text is the SW_INTENT_ARGUMENTS message
/// (tests/failures.json). The schema's `oneOf` is admission's: the handler refuses both or
/// neither of `machine` and `principal` itself. `skip_serializing_if` only keeps a `default`
/// member out of the derived schema, which today's has none of: the struct never serialises.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(
    crate = "sw_verb::schemars",
    extend("oneOf" = [{"required": ["machine"]}, {"required": ["principal"]}])
)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantArguments {
    /// A machine, as the machines View names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", length(min = 1))]
    machine: Option<String>,
    /// A principal by its own name: a bundle's process, `bundle:<bundle>@<executable digest>`
    /// (K3), whose module's start grants each destination its manifest declares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        with = "String",
        regex(pattern = r"^bundle:[a-z][a-z0-9-]*@[0-9a-f]{64}$")
    )]
    principal: Option<String>,
    #[schemars(length(min = 1))]
    destination: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    /// Optional explicit Context override; permitted only when it matches the Operation's
    /// Context or for a non-delegated daemon-admin call in the default Context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", length(min = 1))]
    context: Option<String>,
}

/// `access.grant.v1`.
pub(crate) struct Grant {
    pub(crate) access: Arc<Access>,
}

impl Verb for Grant {
    const NAME: &'static str = "access.grant.v1";
    type Input = GrantArguments;
    type Output = Granted;
    type Class = IdempotentWrite;
    type Failure = AccessFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Let a machine reach one configured service, such as GitLab or a model provider, through the broker, with the person's credential added on the host and never written into the machine.",
            "A machine's git, npm or API call needs the person's credential: the guest calls http://127.0.0.1:7700/<destination>/<path>, or the socket /run/sw/broker.sock on Docker, and the broker adds the credential.",
        )
        .avoid_when("You would copy a token into the machine: a grant keeps it on the host, and a fork or a capture of the machine holds none.")
        .prerequisite("a configured destination", Some("access.yaml beside config.toml names the destination, its https base, its account and its credential; sw://views/access shows each grant."))
        .example(json!({"machine": "docker/int-9313", "destination": "gitlab", "methods": ["GET"], "paths": ["/api/v4/"]}))
        .arguments(&[
            (
                "machine",
                "The machine, as the machines View names it, such as docker/int-9313. A grant names a machine or a principal.",
            ),
            (
                "principal",
                "A bundle's process, bundle:<bundle>@<executable SHA-256>: the module's start grants each destination its manifest declares, and a person never needs to.",
            ),
            (
                "destination",
                "The destination's name in access.yaml, or one the bundle's manifest declares, such as gitlab.",
            ),
            (
                "methods",
                "The HTTP methods the grant allows, narrower than the destination's; all of the destination's when left out.",
            ),
            (
                "paths",
                "The path prefixes the grant allows, each under one of the destination's; all of the destination's when left out.",
            ),
            (
                "context",
                "Optional Context ID override; must match the Operation's Context unless called by daemon-admin in the default Context.",
            ),
        ])
    }

    async fn run(
        &self,
        args: GrantArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Granted>, AccessFailure> {
        let is_delegated = call.delegation.is_some();
        let (context, principal, channel, destination) = match (&args.machine, &args.principal) {
            (Some(machine), None) => {
                self.machine_grant(
                    call.context,
                    args.context.as_deref(),
                    is_delegated,
                    leased_machine(&call, machine, &args.destination)?,
                    &args.destination,
                )
                .await?
            }
            (None, Some(principal)) => self.bundle_grant(
                call.context,
                args.context.as_deref(),
                is_delegated,
                principal,
                &args.destination,
            )?,
            _ => return Err(AccessFailure::NotOnePrincipal { what: "grant" }),
        };
        let (methods, paths) = destination
            .narrow(&args.methods, &args.paths)
            .map_err(AccessFailure::Widened)?;
        // The secret is read once now, so a grant whose secret cannot be read fails here
        // and not at the first request.
        if destination.credential != crate::Credential::None {
            self.access
                .secret_in_context(&context, &principal, &destination.name)
                .await
                .map_err(AccessFailure::Secret)?;
        }
        let row = GrantRow {
            key: GrantRow::key_in_context(&context, &principal, &destination.name),
            kind: "grant".into(),
            principal: principal.clone(),
            destination: destination.name.clone(),
            state: "active".into(),
            methods,
            paths,
            channel: Some(channel),
            operation: call.attempt.operation.to_string(),
            at: call.accepted,
        };
        self.access.apply(row.clone());
        let summary = format!(
            "{principal} may reach {} with {} under {}.",
            destination.name,
            row.methods.join(", "),
            row.paths.join(", ")
        );
        Ok(granted(&row, summary))
    }
}

impl Grant {
    /// A machine's grant: the destination from `access.yaml` or context bindings, bound to the
    /// machine's channel and scoped to the resolved `ContextId`.
    async fn machine_grant(
        &self,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        machine: &str,
        name: &str,
    ) -> Result<(ContextId, String, String, crate::Destination), AccessFailure> {
        let context = self
            .access
            .resolve_machine_context(call_context, explicit_context, is_delegated, machine, name)
            .map_err(AccessFailure::ContextBoundary)?;
        let destination = match self.access.destination_in_context(&context, name) {
            Some(dest) => dest,
            None => {
                if let Some(other) = self
                    .access
                    .destination_claimed_by_other_context(&context, name)
                {
                    return Err(AccessFailure::ContextBoundary(format!(
                        "context {:?} cannot grant destination {name:?} bound in context {:?}",
                        context.as_str(),
                        other.as_str()
                    )));
                }
                return Err(AccessFailure::UnknownDestination {
                    name: name.to_owned(),
                    configured: self
                        .access
                        .destinations()
                        .names()
                        .collect::<Vec<_>>()
                        .join(", "),
                });
            }
        };
        self.access.loaded().await;
        let (principal, channel) =
            self.access
                .machine(machine)
                .ok_or_else(|| AccessFailure::NoChannel {
                    machine: machine.to_owned(),
                })?;
        let context = self
            .access
            .resolve_principal_context(
                call_context,
                explicit_context,
                is_delegated,
                &principal,
                &destination.name,
            )
            .map_err(AccessFailure::ContextBoundary)?;
        Ok((context, principal, channel, destination))
    }

    /// A bundle's grant (K3): a destination its manifest declares, bound to its executable's
    /// digest, while its process is declared to the broker.
    fn bundle_grant(
        &self,
        call_context: &ContextId,
        explicit_context: Option<&str>,
        is_delegated: bool,
        principal: &str,
        name: &str,
    ) -> Result<(ContextId, String, String, crate::Destination), AccessFailure> {
        let parsed: crate::Principal = principal.parse().map_err(AccessFailure::NotAPrincipal)?;
        if !matches!(parsed, crate::Principal::Bundle { .. }) {
            return Err(AccessFailure::AMachine {
                principal: principal.to_owned(),
            });
        }
        let context = self
            .access
            .resolve_principal_context(
                call_context,
                explicit_context,
                is_delegated,
                principal,
                name,
            )
            .map_err(AccessFailure::ContextBoundary)?;
        let (channel, destination) =
            self.access
                .bundle_destination(principal, name)
                .ok_or_else(|| AccessFailure::Undeclared {
                    principal: principal.to_owned(),
                    name: name.to_owned(),
                })?;
        Ok((context, principal.to_owned(), channel, destination))
    }
}

/// Its Rust name is part of a refusal a client reads, as [`GrantArguments`]'s is.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(
    crate = "sw_verb::schemars",
    extend("oneOf" = [{"required": ["machine"]}, {"required": ["principal"]}])
)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", length(min = 1))]
    machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        with = "String",
        regex(pattern = r"^bundle:[a-z][a-z0-9-]*@[0-9a-f]{64}$")
    )]
    principal: Option<String>,
    #[schemars(length(min = 1))]
    destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String", length(min = 1))]
    context: Option<String>,
}

/// `access.revoke.v1`.
pub(crate) struct Revoke {
    pub(crate) access: Arc<Access>,
}

impl Verb for Revoke {
    const NAME: &'static str = "access.revoke.v1";
    type Input = RevokeArguments;
    type Output = Granted;
    type Class = IdempotentWrite;
    type Failure = AccessFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "End a machine's grant of one destination: the broker refuses its next request.",
            "A machine no longer needs a service, or should lose it now.",
        )
        .prerequisite("a grant in the access View", Some("Read sw://views/access and name the machine or principal and the destination as the grant's row does."))
        .example(json!({"machine": "docker/int-9313", "destination": "gitlab"}))
        .arguments(&[
            (
                "machine",
                "The machine the grant is of, such as docker/int-9313; a machine that is gone is found by name. A revoke names a machine or a principal.",
            ),
            (
                "principal",
                "A bundle's process, bundle:<bundle>@<executable SHA-256>, whose grant ends.",
            ),
            ("destination", "The destination's name, such as gitlab."),
            (
                "context",
                "Optional Context ID override; must match the Operation's Context unless called by daemon-admin in the default Context.",
            ),
        ])
    }

    async fn run(
        &self,
        args: RevokeArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Granted>, AccessFailure> {
        self.access.loaded().await;
        let is_delegated = call.delegation.is_some();
        // A revoke names a machine that may be gone: its grant is found by name within its Context.
        let (context, principal) = match (&args.machine, &args.principal) {
            (None, Some(principal)) => {
                let context = self
                    .access
                    .resolve_principal_context(
                        call.context,
                        args.context.as_deref(),
                        is_delegated,
                        principal,
                        &args.destination,
                    )
                    .map_err(AccessFailure::ContextBoundary)?;
                (context, principal.clone())
            }
            (Some(machine), None) => {
                let machine = leased_machine(&call, machine, &args.destination)?;
                let context = self
                    .access
                    .resolve_machine_context(
                        call.context,
                        args.context.as_deref(),
                        is_delegated,
                        machine,
                        &args.destination,
                    )
                    .map_err(AccessFailure::ContextBoundary)?;
                let principal = self
                    .access
                    .machine(machine)
                    .map(|(principal, _)| principal)
                    .or_else(|| {
                        self.access
                            .granted_in_context(&context, machine, &args.destination)
                    })
                    .unwrap_or_else(|| format!("machine:{machine}"));
                (context, principal)
            }
            _ => return Err(AccessFailure::NotOnePrincipal { what: "revoke" }),
        };
        let row = GrantRow {
            key: GrantRow::key_in_context(&context, &principal, &args.destination),
            kind: "grant".into(),
            principal: principal.clone(),
            destination: args.destination.clone(),
            state: "revoked".into(),
            methods: Vec::new(),
            paths: Vec::new(),
            channel: None,
            operation: call.attempt.operation.to_string(),
            at: call.accepted,
        };
        self.access.apply(row.clone());
        let summary = format!(
            "{principal} may no longer reach {}; its next request is refused.",
            args.destination
        );
        Ok(granted(&row, summary))
    }
}

/// `access.observe.v1`.
pub(crate) struct Observe {
    pub(crate) access: Arc<Access>,
}

impl Verb for Observe {
    const NAME: &'static str = "access.observe.v1";
    type Input = NoArguments;
    type Output = Observed;
    type Class = RepeatableRead;
    type Failure = AccessFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read the counts of brokered access into the access View: each grant's requests, refusals by reason, bytes and last use, and each machine's last 20 refusals.",
            "Never directly: the daemon reads it on its schedule; read sw://views/access.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Observed>, AccessFailure> {
        let rows = self.access.rows();
        let summary = format!("{} rows of brokered access read.", rows.len());
        let output = Observed {
            source: ADAPTER,
            coverage: COVERAGE,
            rows,
        };
        Ok(Ran::new(output, json!({}), summary))
    }
}
