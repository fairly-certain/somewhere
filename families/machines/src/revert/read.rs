//! `machine.checkpoint.read.v1`: the seal of the checkpoint it names, or the machine's last
//! seal, with the capture the machine's instance reads in it.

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

/// The instance recorded on the checkpoint Operation, when its record is still
/// available. An unavailable record (such as one compacted away) leaves the seal
/// to prove its ownership on its own; contradictory records still fail closed.
async fn recorded_owner(
    daemon: &sw_compose::FamilyDaemon,
    checkpoint: sw_kernel_types::OperationId,
) -> Result<Option<String>, EffectError> {
    let Some(read) = daemon
        .operation(checkpoint)
        .await
        .map_err(|e| unsealed(e.to_string()))?
    else {
        return Ok(None);
    };
    Ok(crate::export::checkpoint_owner(&read)?.map(str::to_owned))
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
        let (operation, seal, machine, instance, recorded) = match (&args.checkpoint, &args.machine)
        {
            (Some(checkpoint), named) => {
                let read = crate::export::sealed(daemon, checkpoint).await?;
                let (machine, instance) = match named {
                    Some(m) => (
                        m.as_str().to_owned(),
                        args.instance.as_deref().map(str::to_owned),
                    ),
                    None => (
                        read.machine,
                        args.instance
                            .as_deref()
                            .map(str::to_owned)
                            .or_else(|| read.instance.clone()),
                    ),
                };
                (
                    checkpoint.clone(),
                    read.seal,
                    machine,
                    instance,
                    read.instance,
                )
            }
            (None, Some(machine)) => {
                let (id, served, named) =
                    self.instances.target(machine, args.instance.as_deref())?;
                let canonical = crate::row::canonical_ref(id.as_str(), &named.name);
                let alias = self.instances.storage_alias(&id, &canonical);
                let mut resources = vec![canonical.as_str()];
                if alias != canonical {
                    resources.push(alias.as_str());
                }
                // An older kind key can be shared by multiple instances, and can also
                // equal a sibling's canonical ID. Prefer the first candidate whose seal
                // names this machine's instance, using the original Operation when its
                // record is available to disambiguate. If no record is available, the
                // seal must be unambiguous on its own; a rejected candidate stays as the
                // fallback so the common check refuses with its resource.
                let mut selected = None;
                let mut rejected = None;
                for resource in resources {
                    let Some(found) = daemon
                        .checkpoint(resource)
                        .await
                        .map_err(|e| unsealed(e.to_string()))?
                    else {
                        continue;
                    };
                    let owner = recorded_owner(daemon, found.checkpoint).await?;
                    if self.instances.matches_seal(
                        &id,
                        &named.name,
                        &found.resource,
                        owner.as_deref(),
                    ) {
                        selected = Some((found, owner));
                        break;
                    }
                    if rejected.is_none() {
                        rejected = Some((found, owner));
                    }
                }
                let (last, recorded) = match selected.or(rejected) {
                    Some(found) => found,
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
                    Some(id.to_string()),
                    recorded,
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
        if !self
            .instances
            .matches_seal(&id, &named.name, &seal.resource, recorded.as_deref())
        {
            let canonical = crate::row::canonical_ref(id.as_str(), &named.name);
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use jiff::Timestamp;
    use serde_json::{Value, json};
    use sw_compose::CheckpointSummary;
    use sw_kernel_types::{
        ContextId, Cursor, DaemonId, Epoch, OperationId, OperationState, Reason, Terminal,
    };

    use super::{Read, ReadArguments};
    use crate::row::{MachineRef, WireInstanceId};

    use crate::checkpoint_test::*;

    fn checkpoint(
        id: OperationId,
        resource: &str,
        capture: &str,
        ts: Timestamp,
    ) -> CheckpointSummary {
        CheckpointSummary {
            checkpoint: id,
            resource: resource.to_owned(),
            boundary: Cursor {
                authority: DaemonId::from_parts(ts, 1),
                epoch: Epoch::FIRST,
                seq: sw_kernel_types::Seq::new(1),
            },
            capture: json!({"capture": capture}),
        }
    }

    fn read(
        ts: Timestamp,
        ops: &[(OperationId, &str, &str)],
        checkpoints: &[(&str, OperationId, &str)],
    ) -> Read {
        let slot = mk_slot(MockDaemon {
            info: info(ts),
            ops: ops
                .iter()
                .map(|&(id, machine, instance)| {
                    (
                        id,
                        mk_summary(
                            id,
                            ContextId::default(),
                            crate::CHECKPOINT,
                            instance,
                            machine,
                            OperationState::Settled(Terminal::Succeeded),
                            None,
                            ts,
                        ),
                    )
                })
                .collect(),
            checkpoints: checkpoints
                .iter()
                .map(|&(resource, id, capture)| {
                    (resource.to_owned(), checkpoint(id, resource, capture, ts))
                })
                .collect(),
        });
        let instances = Arc::new(mk_instances(
            "local",
            slot.clone(),
            mock_captures(),
            &[("boat", "daytona"), ("emu", "boat"), ("local", "test")],
        ));
        Read {
            instances,
            daemon: slot,
        }
    }

    fn args(instance: &str) -> ReadArguments {
        ReadArguments {
            machine: Some(MachineRef::new("src").expect("a machine")),
            instance: Some(WireInstanceId::new(instance).expect("an instance")),
            checkpoint: None,
        }
    }

    async fn capture(read: Read, instance: &str) -> (String, String) {
        let receipt = read
            .read(args(instance))
            .await
            .unwrap_or_else(|err| panic!("{instance} should read its seal: {err:?}"));
        let found = receipt.output.get("checkpoint").expect("checkpoint");
        (
            found
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            found
                .get("capture")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        )
    }

    async fn refusal(read: Read, instance: &str) -> Reason {
        match read.read(args(instance)).await {
            Ok(_) => panic!("{instance} accepted a foreign seal"),
            Err(err) => err.reason,
        }
    }

    #[tokio::test]
    async fn last_seal_lookup_rejects_foreign_canonical_and_keeps_own_alias() {
        let ts: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let op_emu = OperationId::from_parts(ts, 1);
        let op_boat = OperationId::from_parts(ts, 2);
        let op_local = OperationId::from_parts(ts, 3);
        let ops = [(op_emu, "src", "emu"), (op_boat, "src", "boat")];
        let both = [
            ("boat/src", op_emu, "emu-cap"),
            ("daytona/src", op_boat, "boat-cap"),
        ];

        // boat skips emu's foreign canonical key and selects its own legacy alias.
        assert_eq!(
            capture(read(ts, &ops, &both), "boat").await,
            (op_boat.to_string(), "boat-cap".to_owned())
        );

        // The foreign canonical key alone must never be accepted for boat, while emu's
        // recorded legacy seal remains accepted on emu.
        let foreign = [("boat/src", op_emu, "emu-cap")];
        assert_eq!(
            refusal(read(ts, &ops[..1], &foreign), "boat").await,
            crate::reason::SW_CHECKPOINT_UNSEALED
        );
        assert_eq!(
            capture(read(ts, &ops[..1], &foreign), "emu").await,
            (op_emu.to_string(), "emu-cap".to_owned())
        );

        // With the operation record unavailable (as after compaction), the ambiguous
        // canonical key fails closed while an unambiguous canonical key still reads.
        assert_eq!(
            refusal(read(ts, &[], &foreign), "boat").await,
            crate::reason::SW_CHECKPOINT_UNSEALED
        );
        assert_eq!(
            capture(
                read(ts, &[], &[("local/src", op_local, "local-cap")]),
                "local"
            )
            .await,
            (op_local.to_string(), "local-cap".to_owned())
        );
    }

    #[test]
    fn matches_seal_fails_closed_on_mixed_id_kind_ambiguity() {
        use sw_compute::InstanceId;

        let instances = mk_instances(
            "local",
            mk_slot(MockDaemon {
                info: info("2026-12-27T12:00:00Z".parse().unwrap()),
                ops: BTreeMap::new(),
                checkpoints: BTreeMap::new(),
            }),
            mock_captures(),
            &[("boat", "daytona"), ("emu", "boat"), ("local", "test")],
        );
        let boat = InstanceId::new("boat").expect("an ID");
        let emu = InstanceId::new("emu").expect("an ID");
        let local = InstanceId::new("local").expect("an ID");

        // `boat/src` is boat's canonical resource and emu's legacy kind resource;
        // `daytona/src` is only boat's legacy resource.
        for (id, resource, recorded, expected) in [
            (&boat, "boat/src", None, false),
            (&boat, "boat/src", Some("emu"), false),
            (&boat, "boat/src", Some("boat"), true),
            (&emu, "boat/src", None, false),
            (&emu, "boat/src", Some("boat"), false),
            (&emu, "boat/src", Some("emu"), true),
            (&boat, "daytona/src", None, true),
            (&boat, "daytona/src", Some("boat"), true),
            (&emu, "daytona/src", None, false),
            (&emu, "daytona/src", Some("emu"), false),
            (&local, "local/src", None, true),
            (&local, "test/src", None, true),
        ] {
            assert_eq!(
                instances.matches_seal(id, "src", resource, recorded),
                expected,
                "{id} {resource} {recorded:?}"
            );
        }
    }
}
