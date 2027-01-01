//! Track D's revert (checkpoints-grants-pools.md, "D1 capabilities"): a machine put back to a
//! sealed checkpoint in place, and the read that finds the checkpoint.
//!
//! - **`machine.checkpoint.read.v1`**, a repeatable read: the seal of the checkpoint it names,
//!   or the machine's last seal, with the capture the machine's instance reads in it. A
//!   checkpoint that did not seal, or that sealed another machine, is refused
//!   `SW_CHECKPOINT_UNSEALED`. A revert, a fork and a retire read their checkpoint through
//!   it as their first child, so a stage's arguments carry the capture and its lookup needs no
//!   daemon.
//! - **`machine.stage.revert.v1`**, a reconcilable write under the machine's owned sub-Lease:
//!   the instance's restore in place of a stopped machine. It neither releases nor adopts.
//! - **`machine.revert.v1`**, a composite that holds no Lease on the machine, as a create holds
//!   none: a stage that holds the machine's sub-Lease cannot wait on a stop that needs it (K1
//!   phase 3, "What did not fit the design as written"). Its children are the read, a
//!   `machine.stop.v1`, the stage, and a `machine.start.v1` when the stop found the machine
//!   running or the caller asked for one. The stop converges, so it is dispatched whatever
//!   the machine's state: a composite's plan reads only its arguments and its children.
//!
//! A capture is of a machine's disk only, so a database in it recovers as after a crash; each
//! result says so.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, InventoryQuery, OperationContext,
    ProviderError, ProviderRefusal, Resource, ResourceGeneration, RestoreInto, resource_of,
};
use sw_kernel_types::{
    CapabilityName, ChildOutcome, ChildSpec, Composite, Dispatched, Disposition, EffectCall,
    EffectError, IntentKey, Planned, ProviderClass, Receipt, TerminalKind, WaitPolicy,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    Described, IdempotentWrite, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Verb,
};

use crate::export::reason::SW_CHECKPOINT_UNSEALED;
use crate::handlers::{Instances, Served, machine_receipt, refused};
use crate::verb::{Failure, Out, described, of_receipt, of_receipt_as_written, passed};
use crate::{RegisterError, VIEW};

mod read;

use read::Read;

pub const READ: &str = <read::Read as sw_verb::Verb>::NAME;
pub const REVERT: &str = <Compose as sw_verb::Verb>::NAME;
pub const STAGE: &str = <Stage as sw_verb::Verb>::NAME;

/// What every revert's result says of the capture it restored.
pub const DISK_ONLY: &str =
    "The capture is of the disk only, so a database in the machine recovers as after a crash.";

/// How long the restore may run: the engine makes a container from a capture.
const STAGE_TIMEOUT: SignedDuration = SignedDuration::from_mins(30);
/// How long the read and the parent's composition may run.
const SHORT_TIMEOUT: SignedDuration = SignedDuration::from_mins(1);

fn unsealed(message: String) -> EffectError {
    refused(SW_CHECKPOINT_UNSEALED, message)
}

/// The capture verbs of the instance `served` is, or the refusal of an instance that serves
/// none, before any effect.
fn captures_of(
    served: &Served,
    machine: &str,
) -> Result<Arc<dyn sw_compute::Captures>, EffectError> {
    served.captures.clone().ok_or_else(|| {
        ProviderError::from(
            ProviderRefusal::new(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "the {} instance captures and restores no machine, so {machine} cannot be put back to a checkpoint",
                    served.kind
                ),
            )
            .action(Action::RESTORE)
            .resource(machine)
            .constraint("captures: none"),
        )
        .into()
    })
}

/// A checkpoint as the read answers it, which its callers' plans read from its output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct CheckpointRead {
    /// The checkpoint Operation.
    pub operation: String,
    /// The machine as the checkpoint or the caller named it, and its instance.
    pub machine: String,
    pub instance: String,
    /// The resource the seal covers, as its owner names it.
    pub resource: String,
    /// The capture, as the instance's capture verbs name it.
    pub capture: String,
    /// The journal cursor the capture covers.
    pub boundary: String,
    /// The machine's state as its instance listed it at the read, before any child of the
    /// caller changed it, when the instance lists it: a revert starts the machine again
    /// when it was running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl CheckpointRead {
    /// The read a child's output records, under `checkpoint`.
    pub fn of(output: &Map<String, Value>) -> Option<Self> {
        serde_json::from_value(output.get("checkpoint")?.clone()).ok()
    }
}

/// The stage's arguments: the machine, and the checkpoint and capture its parent's read found.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct StageArguments {
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    checkpoint: String,
    capture: String,
}

/// The stage's output: the machine's row and the revert.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Restored {
    #[schemars(schema_with = "sw_verb::schema::object")]
    machine: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    revert: Value,
}

/// `machine.stage.revert.v1`.
struct Stage {
    instances: Arc<Instances>,
}

/// A revert stage resolved against its instance.
struct Reverting {
    id: sw_compute::InstanceId,
    served: Served,
    name: String,
    checkpoint: String,
    captures: Arc<dyn sw_compute::Captures>,
    capture: CaptureId,
}

impl Reverting {
    fn request(&self, generation: ResourceGeneration) -> CaptureRequest {
        CaptureRequest::Restore {
            capture: self.capture.clone(),
            into: RestoreInto::InPlace {
                resource: self.name.clone(),
                generation,
            },
        }
    }

    fn receipt(&self, instances: &Instances, done: &CaptureReceipt) -> Receipt {
        let mut receipt = machine_receipt(
            instances,
            &self.id,
            &self.served.kind,
            &done.resource,
            true,
            &done.native,
            |row| {
                format!(
                    "{} is back at checkpoint {}, {}. {DISK_ONLY}",
                    row.machine, self.checkpoint, done.resource.state
                )
            },
        );
        let machine = receipt
            .output
            .get("machine")
            .and_then(|m| m.get("name"))
            .cloned()
            .unwrap_or(Value::Null);
        receipt.output.insert(
            "revert".into(),
            json!({"machine": machine, "checkpoint": self.checkpoint, "capture": self.capture.0, "disk_only": true}),
        );
        receipt
    }

    /// The machine as the instance lists it now, when it does.
    async fn listed(&self) -> Result<Option<Resource>, EffectError> {
        let Some(inventory) = &self.served.inventory else {
            return Ok(None);
        };
        let page = inventory
            .observe(InventoryQuery {
                names: vec![self.name.clone()],
                ..InventoryQuery::default()
            })
            .await?;
        Ok(page.find(&self.name).cloned())
    }
}

impl Stage {
    fn resolve(&self, args: StageArguments) -> Result<Reverting, EffectError> {
        let (id, served, name) = self
            .instances
            .target(&args.machine, args.instance.as_deref())?;
        let captures = captures_of(served, &name.name)?;
        let reverting = Reverting {
            id,
            served: served.clone(),
            name: name.name,
            checkpoint: args.checkpoint,
            captures,
            capture: CaptureId(args.capture),
        };
        reverting
            .captures
            .plan(&reverting.request(ResourceGeneration(0)))?;
        Ok(reverting)
    }
}

impl Verb for Stage {
    const NAME: &'static str = "machine.stage.revert.v1";
    type Input = StageArguments;
    type Output = Out<Restored>;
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
    ) -> Result<Ran<Out<Restored>>, Failure> {
        let op = OperationContext::of(&call, None);
        let resolved = self.resolve(args);
        let reverting = resolved?;
        // The machine's Generation as the instance lists it now. A revert run again after
        // its old container went finds none, and the kind goes on from what it staged.
        let generation = reverting
            .listed()
            .await?
            .map_or(ResourceGeneration(0), |r| r.generation);
        let done = reverting
            .captures
            .apply(&op, reverting.request(generation))
            .await?;
        of_receipt(reverting.receipt(&self.instances, &done), Out::new)
    }
}

impl Reconcile for Stage {
    async fn reconcile(
        &self,
        args: StageArguments,
        call: EffectCall<'_>,
    ) -> Result<Reconciled<Out<Restored>>, Failure> {
        let at = sw_compute::LookupContext::of(&call);
        let resolved = self.resolve(args);
        let reverting = resolved?;
        let request = reverting.request(ResourceGeneration(0));
        Ok(match reverting.captures.reconcile(&at, &request).await? {
            Disposition::Completed {
                outcome,
                observation,
            } => match resource_of(&outcome) {
                Some(resource) => {
                    let done = CaptureReceipt {
                        action: Action::RESTORE,
                        capture: reverting.capture.clone(),
                        resource,
                        repeated: true,
                        native: outcome.native.clone(),
                    };
                    Reconciled::Completed {
                        ran: of_receipt(reverting.receipt(&self.instances, &done), Out::new)?,
                        observation,
                    }
                }
                None => Reconciled::unknown(observation),
            },
            other => passed(other)?,
        })
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        self.instances.class_of(arguments)
    }
}

/// The revert's arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
struct RevertArguments {
    #[schemars(with = "String")]
    machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    checkpoint: Option<String>,
    #[serde(default)]
    start: bool,
    /// The Operation this revert undoes, when an undo made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    compensates: Option<String>,
}

/// The revert's output: what it put back and how the machine stands.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct Reverted {
    #[schemars(schema_with = "sw_verb::schema::object")]
    revert: Value,
}

/// One child of a composite in this family, keyed `key`.
pub(crate) fn child(key: &str, capability: &str, arguments: Value) -> Option<ChildSpec> {
    Some(ChildSpec {
        key: Some(IntentKey::new(key).ok()?),
        capability: CapabilityName::new(capability).ok()?,
        arguments,
        background: false,
        after: Vec::new(),
        authority: None,
    })
}

/// The child under `key` once it succeeded.
pub(crate) fn succeeded<'a>(dispatched: &'a [Dispatched], key: &str) -> Option<&'a Dispatched> {
    dispatched
        .iter()
        .find(|d| d.key.as_str() == key && d.settled == Some(TerminalKind::Succeeded))
}

/// A machine's name and instance as a child's arguments carry them.
pub(crate) fn machine_arguments(machine: &str, instance: Option<&str>) -> Map<String, Value> {
    let mut arguments = Map::new();
    arguments.insert("machine".into(), json!(machine));
    if let Some(instance) = instance {
        arguments.insert("instance".into(), json!(instance));
    }
    arguments
}

/// The revert's children so far: the read, the stop once the read succeeded, the stage once
/// the stop did, and the start once the stage did, when the read found the machine running or
/// the caller asked for it. The read's state is recorded before the stop runs, so a death
/// between the stop's effect and its receipt cannot hide that the machine ran: the stop's
/// lookup reads a stopped machine as stopped by it.
fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<RevertArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let base = machine_arguments(&args.machine, args.instance.as_deref());
    let mut read = base.clone();
    if let Some(checkpoint) = &args.checkpoint {
        read.insert("checkpoint".into(), json!(checkpoint));
    }
    let mut children: Vec<Option<ChildSpec>> = vec![child("seal", READ, Value::Object(read))];
    let found = succeeded(dispatched, "seal").and_then(|d| CheckpointRead::of(&d.output));
    if let Some(found) = found {
        children.push(child("stop", crate::STOP, Value::Object(base.clone())));
        if succeeded(dispatched, "stop").is_some() {
            let mut stage = base.clone();
            stage.insert("checkpoint".into(), json!(found.operation));
            stage.insert("capture".into(), json!(found.capture));
            children.push(child("revert", STAGE, Value::Object(stage)));
            let ran = found.state.as_deref() == Some("running");
            if succeeded(dispatched, "revert").is_some() && (args.start || ran) {
                children.push(child("start", crate::START, Value::Object(base)));
            }
        }
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

/// The child under `key` as the composite's own effect reads it.
fn outcome<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

/// The revert's own effect: it composes its children's results.
struct Compose;

impl Compose {
    async fn effect(
        &self,
        args: RevertArguments,
        call: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let read = outcome(call.children, "seal")
            .and_then(|c| CheckpointRead::of(&c.output))
            .ok_or_else(|| unsealed("the revert's read found no checkpoint".into()))?;
        let state = |key: &str| {
            outcome(call.children, key)
                .and_then(|c| c.output.get("machine"))
                .and_then(|m| m.get("state"))
                .cloned()
        };
        let started = outcome(call.children, "start").is_some();
        let state = state("start")
            .or_else(|| state("revert"))
            .unwrap_or(Value::Null);
        let mut revert = json!({
            "machine": args.machine,
            "checkpoint": read.operation,
            "capture": read.capture,
            "state": state,
            "started": started,
            "disk_only": true,
        });
        if let Some(compensates) = &args.compensates {
            revert["compensates"] = json!(compensates);
        }
        let mut output = Map::new();
        output.insert("revert".into(), revert);
        let reversing = args
            .compensates
            .as_ref()
            .map_or_else(String::new, |op| format!(", reversing {op}"));
        Ok(Receipt {
            provider: read.instance.clone(),
            native: json!({"children": call.children.len()}),
            output,
            summary: format!(
                "{} is back at checkpoint {}{reversing}{}. {DISK_ONLY}",
                args.machine,
                read.operation,
                if started { " and running" } else { "" }
            ),
            resource_generation: None,
        })
    }
}

impl Verb for Compose {
    const NAME: &'static str = "machine.revert.v1";
    type Input = RevertArguments;
    type Output = Out<Reverted>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: RevertArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Reverted>>, Failure> {
        // The receipt names the instance the seal child's read recorded, as the handler wrote
        // it before it was a verb, whatever that output holds.
        Ok(of_receipt_as_written(
            self.effect(args, call).await?,
            Out::new,
        ))
    }
}

/// Registers the read, the stage and the revert over the family's instances.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.as_str();
    let read = Read {
        instances: instances.clone(),
        daemon: composer.daemon(),
    };
    composer.capability(sw_verb::complete(sw_verb::declare(read, host).options(
        |o| {
            o.timeout = SHORT_TIMEOUT;
            o.publishes = vec!["operation".into()];
        },
    ))?);

    let stage = Stage {
        instances: instances.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(stage, host)
            .options(|o| {
                o.bulkhead = Some(crate::bulkheads(instances));
                // The restore acts on the machine under its owner, waiting for a write that
                // holds it.
                o.leases = vec![
                    crate::handlers::machine_lease(instances, STAGE_TIMEOUT)
                        .owned()
                        .waiting(),
                ];
                o.bind_machine = Some(crate::resolve::machine_binding(instances));
                o.resource = Some("/machine".into());
                o.publishes = vec![VIEW.into(), "operation".into()];
                o.timeout = STAGE_TIMEOUT;
                o.pins = Some(sw_kernel_types::Pin::Holds("/checkpoint".into()));
            })
            .recovery(crate::verb::interrupted(
                0,
                json!({"checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "capture": "capture-1"}),
            )),
    )?);

    composer.capability(sw_verb::complete(sw_verb::declare(Compose, host).options(
        |o| {
            crate::handlers::machine_resource(o, instances);
            o.publishes = vec!["operation".into()];
            o.timeout = SHORT_TIMEOUT;
            o.pins = Some(sw_kernel_types::Pin::Holds("/checkpoint".into()));
            o.composite = Some(Composite {
                plan: Arc::new(plan),
                policy: WaitPolicy::FailFast,
                cleanup: None,
            });
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settled(key: &str, output: Value) -> Dispatched {
        let mut d = Dispatched::new(
            IntentKey::new(key).expect("a key"),
            Some(TerminalKind::Succeeded),
        );
        d.output = output.as_object().cloned().unwrap_or_default();
        d
    }

    fn keys(planned: &Planned) -> Vec<&str> {
        planned
            .children
            .iter()
            .filter_map(|c| c.key.as_ref().map(IntentKey::as_str))
            .collect()
    }

    #[test]
    fn a_revert_reads_stops_restores_and_starts_only_a_machine_that_ran() {
        let args = json!({"machine": "docker/m"});
        assert_eq!(keys(&plan(&args, &[])), ["seal"]);
        let read = settled(
            "seal",
            json!({"checkpoint": {"operation": "op_1", "machine": "docker/m", "instance": "docker", "resource": "docker/m", "capture": "sha256:c", "boundary": "x", "state": "stopped"}}),
        );
        assert_eq!(
            keys(&plan(&args, std::slice::from_ref(&read))),
            ["seal", "stop"]
        );
        let stopped = settled("stop", json!({"machine": {"changed": false}}));
        let planned = plan(&args, &[read.clone(), stopped.clone()]);
        assert_eq!(keys(&planned), ["seal", "stop", "revert"]);
        assert_eq!(planned.children[2].arguments["capture"], "sha256:c");
        assert_eq!(planned.children[2].arguments["checkpoint"], "op_1");
        let reverted = settled("revert", json!({}));
        assert_eq!(
            keys(&plan(&args, &[read.clone(), stopped, reverted.clone()])),
            ["seal", "stop", "revert"],
            "a machine that was stopped stays stopped"
        );
        let running = settled(
            "seal",
            json!({"checkpoint": {"operation": "op_1", "machine": "docker/m", "instance": "docker", "resource": "docker/m", "capture": "sha256:c", "boundary": "x", "state": "running"}}),
        );
        let ran = settled("stop", json!({"machine": {"changed": true}}));
        assert_eq!(
            keys(&plan(&args, &[running, ran, reverted.clone()])),
            ["seal", "stop", "revert", "start"],
            "a machine that ran runs again"
        );
        let lost = settled("stop", json!({"machine": {"changed": true}}));
        assert_eq!(
            keys(&plan(&args, &[read.clone(), lost, reverted.clone()])),
            ["seal", "stop", "revert"],
            "a stop's lookup that reads it as changed does not start a machine that was stopped"
        );
        let asked = json!({"machine": "docker/m", "start": true});
        let stopped = settled("stop", json!({"machine": {"changed": false}}));
        assert_eq!(
            keys(&plan(&asked, &[read, stopped, reverted])),
            ["seal", "stop", "revert", "start"]
        );
    }
}
