//! What every verb of the family shares (development-loop-plan.md, "Phase 5"): its one
//! failure type, the run a handler answers with, its descriptor read from the family's
//! table, and its output types.
//!
//! - [`Failure`] keeps each refusal exactly as the handler built it before it was a verb:
//!   the family's refusals are written where they arise, with their reason, message and
//!   retry flag, and a provider's error goes through its own conversion. Arguments that do
//!   not read are refused `SW_MACHINE_NAME_INVALID` with serde's message, as the family's
//!   decoder refused them.
//! - [`ran`] names the receipt's provider on every run: no declaration of the family has an
//!   `instance` pointer, so the call's provider is the host's, while each receipt names the
//!   instance its handler resolved, a guest, a diagnosis subject or the host's own name.
//! - An output is the members the handler builds, as a map that serialises whole ([`Out`]):
//!   its schema is a placeholder, given by a shape of opaque members, so a View folds and a
//!   client reads the value the handler built, null and absent members as they were.

use std::borrow::Cow;
use std::marker::PhantomData;

use serde::Serialize;
use serde_json::{Map, Value, json};
use sw_compute::ProviderError;
use sw_kernel_types::describe::Describe;
use sw_kernel_types::{Code, Disposition, DispositionKind, EffectError};
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use sw_verb::{
    AfterEffect, Described, EmptyProvider, Provider, Ran, Reconcile, Reconciled, Recovery,
    Unreadable,
};

use crate::reason;

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    /// The arguments do not read as the verb's input.
    #[error("{0}")]
    Unreadable(#[from] Unreadable),
    /// A refusal or a failure as the family or a provider worded it.
    #[error("{}", .0.message)]
    Refused(EffectError),
}

impl From<EffectError> for Failure {
    fn from(error: EffectError) -> Self {
        Failure::Refused(error)
    }
}

impl From<ProviderError> for Failure {
    fn from(error: ProviderError) -> Self {
        Failure::Refused(error.into())
    }
}

impl From<Failure> for EffectError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Unreadable(e) => EffectError {
                code: Code::Failed,
                reason: reason::SW_MACHINE_NAME_INVALID,
                message: e.to_string(),
                chain: Vec::new(),
                retryable: false,
            },
            Failure::Refused(error) => error,
        }
    }
}

/// A run whose receipt names `provider`, with the resource Generation it left. Every caller
/// names an instance by its `InstanceId`, which is never empty, a name with a fixed prefix
/// (`guest:`, `diagnosis:`) or `local`, so [`Provider::new`] takes it. Were one empty, the
/// receipt names it as written, as the handler did before it was a verb, rather than failing.
/// It never fails; it answers a `Result` so that its callers read as the family's other runs.
pub(crate) fn ran<O>(
    output: O,
    native: Value,
    summary: String,
    resource_generation: Option<u64>,
    provider: impl Into<String>,
) -> Result<Ran<O>, Failure> {
    let ran = Ran::new(output, native, summary);
    let mut ran = match Provider::new(provider) {
        Ok(provider) => ran.provider(provider),
        Err(EmptyProvider) => ran.provider_as_written(""),
    };
    ran.resource_generation = resource_generation;
    Ok(ran)
}

/// The run of a receipt the family's shared code builds, as the verb whose output wraps its
/// members answers it: the same provider, output, native answer, summary and Generation.
pub(crate) fn of_receipt<O>(
    receipt: sw_kernel_types::Receipt,
    output: impl FnOnce(Map<String, Value>) -> O,
) -> Result<Ran<O>, Failure> {
    let sw_kernel_types::Receipt {
        provider,
        native,
        output: members,
        summary,
        resource_generation,
    } = receipt;
    ran(
        output(members),
        native,
        summary,
        resource_generation,
        provider,
    )
}

/// The run of a receipt whose provider the family's shared code read from a child's output,
/// the arguments or a row, and so may be any string, the empty one included: the receipt names
/// it exactly as the handler wrote it before it was a verb ([`Ran::provider_as_written`]).
pub(crate) fn of_receipt_as_written<O>(
    receipt: sw_kernel_types::Receipt,
    output: impl FnOnce(Map<String, Value>) -> O,
) -> Ran<O> {
    let sw_kernel_types::Receipt {
        provider,
        native,
        output: members,
        summary,
        resource_generation,
    } = receipt;
    let mut ran = Ran::new(output(members), native, summary).provider_as_written(provider);
    ran.resource_generation = resource_generation;
    ran
}

/// A lookup's answer other than completed, passed through as the provider gave it: an
/// absence with its proof, a pending one or an unknown one. A completed answer is the verb's
/// to make with its run, and only reaches here by a mistake in the family.
pub(crate) fn passed<O>(disposition: Disposition) -> Result<Reconciled<O>, Failure> {
    Reconciled::try_from(disposition).map_err(|_| {
        Failure::Refused(EffectError {
            code: Code::Failed,
            reason: sw_kernel_types::reason::SW_EFFECT_FAILED,
            message: "a completed lookup is answered with its run, not passed through".into(),
            chain: Vec::new(),
            retryable: false,
        })
    })
}

/// The interrupted histories of a machine write (durability design, "Preserve meaning
/// through an upgrade"; F47) at semantic revision `semantic`: an Operation with `arguments`,
/// on `int-0001` unless they name a machine, whose effect began and whose receipt was lost.
/// Asked about an attempt it never ran, the instance's read shows nothing done, so the hook
/// answers absent and recovery runs the write again under the same attempt. Asked once the
/// effect ran, the read shows it done, so the hook answers completed and recovery takes the
/// outcome.
pub(crate) fn interrupted<V: Reconcile>(semantic: u32, mut arguments: Value) -> Recovery<V> {
    if arguments.get("machine").is_none() {
        arguments["machine"] = json!("int-0001");
    }
    Recovery::from_arguments(
        semantic,
        arguments.clone(),
        DispositionKind::Absent,
        AfterEffect::Ran(arguments),
    )
}

/// A descriptor of the family's table (`describe.rs`, or the export's own) as a verb gives
/// it: every member as the table wrote it. Each of the family's descriptors names when to
/// use its capability.
pub(crate) fn described(d: Describe) -> Described {
    let Describe {
        summary,
        use_when,
        avoid_when,
        prerequisites,
        example,
        arguments,
        cli,
    } = d;
    let mut out = Described::new(summary, use_when.unwrap_or_default());
    if let Some(text) = avoid_when {
        out = out.avoid_when(text);
    }
    for p in prerequisites {
        out = out.prerequisite(p.name, p.detail.as_deref());
    }
    if let Some(example) = example {
        out = out.example(example);
    }
    if let Some(hint) = cli {
        out = out.cli(hint);
    }
    let pairs: Vec<(&str, &str)> = arguments
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    out.arguments(&pairs)
}

/// A member whose schema says only that it is a boolean.
pub(crate) fn boolean(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "boolean"})
}

/// An output: the members its handler builds, whole, serialised as they are, with the
/// placeholder schema of the shape `S`, whose members each name the schema of one member.
#[derive(Debug)]
pub(crate) struct Out<S>(pub(crate) Map<String, Value>, PhantomData<fn() -> S>);

impl<S> Out<S> {
    pub(crate) fn new(members: Map<String, Value>) -> Self {
        Self(members, PhantomData)
    }
}

impl<S> Serialize for Out<S> {
    fn serialize<Z: serde::Serializer>(&self, serializer: Z) -> Result<Z::Ok, Z::Error> {
        self.0.serialize(serializer)
    }
}

impl<S: JsonSchema> JsonSchema for Out<S> {
    fn schema_name() -> Cow<'static, str> {
        S::schema_name()
    }

    fn schema_id() -> Cow<'static, str> {
        S::schema_id()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        S::json_schema(generator)
    }
}

pub(crate) fn inventory_recurrence(
    host: &sw_compute::InstanceId,
    reads: &[sw_compute::InstanceId],
) -> sw_kernel_types::Recurrence {
    use jiff::SignedDuration;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use sw_kernel_types::{Rate, Recurrence, SourceBudget, SourceRefused, WhileFailing};

    let known_reads: BTreeSet<String> = reads.iter().map(ToString::to_string).collect();
    let default_instance = host.to_string();
    Recurrence {
        interval: SignedDuration::from_secs(i64::from(crate::ACTIVE_INTERVAL_SECS)),
        jitter: SignedDuration::from_secs(i64::from(crate::ACTIVE_JITTER_SECS)),
        while_failing: Some(WhileFailing {
            interval: SignedDuration::from_secs(30),
            holds: None,
        }),
        source: Arc::new(move |arguments| {
            let instance = match arguments.get("instance") {
                None | Some(Value::Null) => default_instance.as_str(),
                Some(Value::String(s)) => s.as_str(),
                Some(_) => {
                    return Err(SourceRefused::new(
                        crate::reason::SW_MACHINE_NAME_INVALID,
                        "instance must be a string",
                    ));
                }
            };
            if !known_reads.contains(instance) {
                return Err(SourceRefused::new(
                    crate::reason::SW_MACHINE_INSTANCE_UNKNOWN,
                    format!("this daemon has no inventory for provider instance {instance}"),
                ));
            }
            Ok(format!("inventory:{instance}"))
        }),
        budget: SourceBudget {
            capacity: 30,
            refill: Rate {
                tokens_per_hour: 1800.0,
            },
        },
    }
}
