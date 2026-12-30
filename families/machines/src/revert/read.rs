//! `machine.checkpoint.read.v1`: the seal of the checkpoint it names, or the machine's last
//! seal, with the capture the machine's instance reads in it. Moved from `revert.rs`
//! unchanged.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::FamilyDaemonSlot as DaemonSlot;
use sw_compute::InventoryQuery;
use sw_kernel_types::{EffectCall, EffectError, Receipt};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::{CheckpointRead, captures_of, unsealed};
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::verb::{Failure, Out, described, of_receipt};

/// The read's arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(super) struct ReadArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    machine: Option<crate::row::MachineRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    checkpoint: Option<String>,
}

/// The read's output: the checkpoint it found.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(super) struct Found {
    #[schemars(schema_with = "sw_verb::schema::object")]
    checkpoint: Value,
}

/// `machine.checkpoint.read.v1`.
pub(super) struct Read {
    pub(super) instances: Arc<Instances>,
    pub(super) daemon: DaemonSlot,
}

impl Read {
    async fn read(&self, args: ReadArguments) -> Result<Receipt, EffectError> {
        let daemon = self.daemon.get().ok_or_else(|| EffectError {
            retryable: true,
            ..unsealed("the daemon is not open yet, so no seal can be read".into())
        })?;
        let (operation, seal, machine, instance) = match (&args.checkpoint, &args.machine) {
            (Some(checkpoint), named) => {
                let read = crate::export::sealed(daemon, checkpoint).await?;
                let (machine, instance) = match named {
                    Some(m) => (
                        m.as_str().to_owned(),
                        args.instance.as_deref().map(str::to_owned),
                    ),
                    None => (read.machine.clone(), read.instance.clone()),
                };
                (checkpoint.clone(), read.seal, machine, instance)
            }
            (None, Some(machine)) => {
                let (id, served, named) =
                    self.instances.target(machine, args.instance.as_deref())?;
                let canonical = format!("{}/{}", served.kind, named.name);
                let last = match daemon
                    .checkpoint(&canonical)
                    .await
                    .map_err(|e| unsealed(e.to_string()))?
                {
                    Some(last) => last,
                    None => {
                        if let Some(inventory) = &served.inventory
                            && let Ok(page) = inventory
                                .observe(InventoryQuery {
                                    names: vec![named.name.clone()],
                                    ..InventoryQuery::default()
                                })
                                .await
                            && page.find(&named.name).is_none()
                        {
                            return Err(refused(
                                reason::SW_MACHINE_NOT_FOUND,
                                format!("{canonical} was not found on {id}"),
                            ));
                        }
                        return Err(unsealed(format!(
                            "{canonical} has no sealed checkpoint; seal one with machine.checkpoint.v1 while it is stopped"
                        )));
                    }
                };
                let seal = sw_kernel_types::checkpoint::Seal {
                    resource: last.resource,
                    boundary: last.boundary,
                    capture: last.capture,
                };
                (
                    last.checkpoint.to_string(),
                    seal,
                    machine.as_str().to_owned(),
                    args.instance.as_deref().map(str::to_owned),
                )
            }
            (None, None) => {
                return Err(refused(
                    reason::SW_MACHINE_NAME_INVALID,
                    "name a machine, a checkpoint, or both".into(),
                ));
            }
        };
        let (id, served, named) = self.instances.target(&machine, instance.as_deref())?;
        let canonical = format!("{}/{}", served.kind, named.name);
        if seal.resource != canonical {
            return Err(unsealed(format!(
                "{operation} sealed {}, not {canonical}",
                seal.resource
            )));
        }
        let captures = captures_of(served, &named.name)?;
        let capture = captures.sealed(&seal.capture).ok_or_else(|| {
            unsealed(format!(
                "{operation}'s seal names no capture the {} instance {id} reads",
                served.kind
            ))
        })?;
        let state = match &served.inventory {
            Some(inventory) => inventory
                .observe(InventoryQuery {
                    names: vec![named.name.clone()],
                    ..InventoryQuery::default()
                })
                .await
                .ok()
                .and_then(|page| page.find(&named.name).map(|r| r.state.word().to_owned())),
            None => None,
        };
        let read = CheckpointRead {
            operation: operation.clone(),
            machine: machine.to_string(),
            instance: id.to_string(),
            resource: seal.resource,
            capture: capture.0,
            boundary: seal.boundary.to_string(),
            state,
        };
        let mut output = Map::new();
        output.insert("checkpoint".into(), json!(read));
        Ok(Receipt {
            provider: id.to_string(),
            native: json!({"checkpoint": operation, "capture": read.capture}),
            output,
            summary: format!(
                "{operation} sealed {} at {} with the capture {}.",
                read.resource, read.boundary, read.capture
            ),
            resource_generation: None,
        })
    }
}

impl Verb for Read {
    const NAME: &'static str = "machine.checkpoint.read.v1";
    type Input = ReadArguments;
    type Output = Out<Found>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        args: ReadArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Out<Found>>, Failure> {
        of_receipt(self.read(args).await?, Out::new)
    }
}
