//! Track D's retire (checkpoints-grants-pools.md, "D1 capabilities" and "The pin"): a sealed
//! checkpoint's capture removed from its instance, so nothing restores from it again.
//!
//! - **`machine.checkpoint.retire.v1`**, a composite: the checkpoint read, then the stage.
//!   The read refuses a checkpoint that did not seal before anything is removed, and hands
//!   the stage the capture, so the stage's lookup needs no daemon.
//! - **`machine.stage.retire.v1`**, a reconcilable write under an exclusive Lease on
//!   `checkpoint:<operation>`. It declares `Pin::Retires`, so the kernel refuses its effect
//!   `SW_CHECKPOINT_PINNED` while an Operation that is not settled names the checkpoint
//!   in a member its capability declares `Pin::Holds` on, or while the checkpoint is its
//!   machine's last seal and the machine exists. Its result records `checkpoint_retired`,
//!   which the kernel's fold of seals reads. On Docker a retire removes the capture's tag:
//!   the Docker half of F57.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{Action, CaptureId, CaptureReceipt, CaptureRequest, capture_of};
use sw_kernel_types::{
    ChildOutcome, Composite, Dispatched, Disposition, EffectCall, EffectError, LeaseDecl, LeaseOn,
    Mode, Pin, Planned, ProviderClass, Receipt, ResourceKind, WaitPolicy,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Verb,
};

use crate::RegisterError;
use crate::handlers::Instances;
use crate::revert::{CheckpointRead, READ, child, succeeded};
use crate::verb::{Failure, Out, described, of_receipt, passed};

pub const RETIRE: &str = <Compose as sw_verb::Verb>::NAME;
pub const STAGE: &str = <Stage as sw_verb::Verb>::NAME;

const TIMEOUT: SignedDuration = SignedDuration::from_mins(10);

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct RetireArguments {
    checkpoint: String,
}

/// The retire's output: its stage's retire.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Retired {
    #[schemars(schema_with = "sw_verb::schema::object")]
    retire: Value,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct StageArguments {
    checkpoint: String,
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    capture: String,
}

/// The stage's output: the retire, and the retired checkpoint the kernel's fold of seals
/// reads.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Removed {
    #[schemars(schema_with = "sw_verb::schema::object")]
    retire: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    checkpoint_retired: Value,
}

/// `machine.stage.retire.v1`.
struct Stage {
    instances: Arc<Instances>,
}

/// A retire resolved against the checkpoint's instance.
struct Retiring {
    id: sw_compute::InstanceId,
    checkpoint: String,
    captures: Arc<dyn sw_compute::Captures>,
    request: CaptureRequest,
}

impl Retiring {
    fn receipt(&self, done: &CaptureReceipt) -> Receipt {
        let mut output = Map::new();
        output.insert(
            "retire".into(),
            json!({"checkpoint": self.checkpoint, "capture": done.capture.0, "machine": done.resource.name, "removed": !done.repeated}),
        );
        output.insert(
            "checkpoint_retired".into(),
            json!({"checkpoint": self.checkpoint, "capture": done.capture.0}),
        );
        Receipt {
            provider: self.id.to_string(),
            native: done.native.clone(),
            output,
            summary: format!(
                "The capture {} of checkpoint {} is retired: nothing restores from it again.",
                done.capture, self.checkpoint
            ),
            resource_generation: None,
        }
    }
}

impl Stage {
    fn resolve(&self, args: StageArguments) -> Result<Retiring, EffectError> {
        let (id, served, named) = self
            .instances
            .target(&args.machine, args.instance.as_deref())?;
        let captures = served.captures.clone().ok_or_else(|| {
            sw_compute::ProviderError::from(
                sw_compute::ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("the {} instance {id} holds no captures", served.kind),
                )
                .action(Action::RETIRE)
                .constraint("captures: none"),
            )
        })?;
        let request = CaptureRequest::Retire {
            capture: CaptureId(args.capture),
            resource: named.name,
        };
        captures.plan(&request)?;
        Ok(Retiring {
            id,
            checkpoint: args.checkpoint,
            captures,
            request,
        })
    }
}

impl Verb for Stage {
    const NAME: &'static str = "machine.stage.retire.v1";
    type Input = StageArguments;
    type Output = Out<Removed>;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: StageArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Removed>>, Failure> {
        let op = sw_compute::OperationContext::of(&call, None);
        let retiring = self.resolve(args)?;
        let done = retiring
            .captures
            .apply(&op, retiring.request.clone())
            .await?;
        of_receipt(retiring.receipt(&done), Out::new)
    }
}

impl Reconcile for Stage {
    async fn reconcile(
        &self,
        args: StageArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Removed>>, Failure> {
        let at = sw_compute::LookupContext::of(&call);
        let retiring = self.resolve(args)?;
        Ok(
            match retiring.captures.reconcile(&at, &retiring.request).await? {
                Disposition::Completed {
                    outcome,
                    observation,
                } => match (sw_compute::resource_of(&outcome), capture_of(&outcome)) {
                    (Some(resource), Some(capture)) => Reconciled::Completed {
                        ran: of_receipt(
                            retiring.receipt(&CaptureReceipt {
                                action: Action::RETIRE,
                                capture,
                                resource,
                                repeated: true,
                                native: outcome.native.clone(),
                            }),
                            Out::new,
                        )?,
                        observation,
                    },
                    _ => Reconciled::unknown(observation),
                },
                other => passed(other)?,
            },
        )
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}

/// The retire's children: the read, then the stage with what it found.
fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<RetireArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let mut children = vec![child("seal", READ, json!({"checkpoint": args.checkpoint}))];
    if let Some(found) = succeeded(dispatched, "seal").and_then(|d| CheckpointRead::of(&d.output)) {
        children.push(child(
            "retire",
            STAGE,
            json!({"checkpoint": found.operation, "machine": found.machine, "instance": found.instance, "capture": found.capture}),
        ));
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

/// The retire's own effect: the stage's result as its own.
struct Compose;

impl Compose {
    async fn effect(
        &self,
        args: RetireArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let stage: Option<&ChildOutcome> =
            call.children.iter().find(|c| c.key.as_str() == "retire");
        let retire = stage
            .and_then(|c| c.output.get("retire"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut output = Map::new();
        output.insert("retire".into(), retire);
        Ok(Receipt {
            provider: "local".into(),
            native: json!({"children": call.children.len()}),
            output,
            summary: stage.map_or_else(
                || format!("Checkpoint {} is retired.", args.checkpoint),
                |c| c.summary.clone(),
            ),
            resource_generation: None,
        })
    }
}

impl Verb for Compose {
    const NAME: &'static str = "machine.checkpoint.retire.v1";
    type Input = RetireArguments;
    type Output = Out<Retired>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: RetireArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Retired>>, Failure> {
        of_receipt(self.effect(args, call).await?, Out::new)
    }
}

/// Registers the retire and its stage.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.as_str();
    let stage = Stage {
        instances: instances.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(stage, host)
            .options(|o| {
                o.leases = vec![
                    LeaseDecl::on(
                        ResourceKind::Workflow,
                        Mode::ExclusiveWrite,
                        LeaseOn::Derived(sw_kernel_types::DeriveLease(Arc::new(
                            |arguments: &Value, _: &dyn sw_kernel_types::MachineNames| {
                                arguments
                                    .get("checkpoint")
                                    .and_then(Value::as_str)
                                    .map(|c| format!("checkpoint:{c}"))
                            },
                        ))),
                        TIMEOUT,
                    )
                    .naming("checkpoint:<operation>")
                    .waiting(),
                ];
                o.resource = Some("/checkpoint".into());
                o.pins = Some(Pin::Retires("/checkpoint".into()));
                o.timeout = TIMEOUT;
            })
            .recovery(crate::verb::interrupted(
                0,
                json!({"checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "capture": "capture-1"}),
            )),
    )?);

    composer.capability(sw_verb::complete(sw_verb::declare(Compose, host).options(
        |o| {
            o.resource = Some("/checkpoint".into());
            o.timeout = TIMEOUT;
            o.composite = Some(Composite {
                plan: Arc::new(plan),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
        },
    ))?);
    Ok(())
}
