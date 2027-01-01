//! The export's and the import's verbs, the seal of a checkpoint they read, their
//! descriptors and their registration.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_compose::{FamilyDaemon, FamilyDaemonSlot as DaemonSlot, FamilyRegistrar as Composer};
use sw_compute::{InstanceId, OperationContext};
use sw_kernel_types::{
    EffectCall, EffectError, OperationId, Receipt,
    describe::{Describe, Prerequisite},
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use super::{
    Exporter, Source, TIMEOUT, load, reason, receipt, refused, unsupported, verified, write,
};
use crate::handlers::Instances;
use crate::verb::{Failure, Out, described, of_receipt};
use crate::{CHECKPOINT, RegisterError};

/// The export's arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ExportArguments {
    checkpoint: String,
    #[schemars(with = "String")]
    directory: PathBuf,
}

/// The export's output: where it is, and the checkpoint the ownership View marks exported.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Exported {
    #[schemars(schema_with = "sw_verb::schema::object")]
    export: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    checkpoint_export: Value,
}

/// The import's output: the from a create names.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Imported {
    #[schemars(schema_with = "sw_verb::schema::object")]
    import: Value,
}

/// `machine.checkpoint.export.v1`.
pub(super) struct Export {
    instances: Arc<Instances>,
    daemon: DaemonSlot,
}

/// A sealed checkpoint as an export, a revert, a fork and a retire read it: its seal, and the
/// machine and instance its arguments name.
pub(crate) struct Sealed {
    pub(crate) seal: sw_kernel_types::checkpoint::Seal,
    pub(crate) machine: String,
    pub(crate) instance: Option<String>,
}

impl Instances {
    /// Before instance-qualified seals, a checkpoint's resource used the provider kind.
    /// The stored instance must agree even if that kind is now a sibling's exact ID.
    pub(crate) fn matches_seal(
        &self,
        id: &InstanceId,
        name: &str,
        resource: &str,
        recorded: Option<&str>,
    ) -> bool {
        if recorded.is_some_and(|owner| owner != id.as_str()) {
            return false;
        }
        let Some((prefix, bare)) = resource.split_once('/') else {
            return false;
        };
        if bare != name {
            return false;
        }
        let Some(served) = self.by_id.get(id) else {
            return false;
        };
        let canonical = prefix == id.as_str();
        let legacy = prefix == served.kind.as_str();
        if !canonical && !legacy {
            return false;
        }
        if recorded == Some(id.as_str()) {
            return true;
        }
        // Without a recorded owner, the prefix must name only this instance under
        // either reading: an instance ID (canonical seal) or a provider kind
        // (legacy seal). A sibling whose kind is this instance's ID, or whose ID
        // is this instance's kind, makes both readings ambiguous.
        let mut owners = self.by_id.iter().filter(|(other, other_served)| {
            other.as_str() == prefix || other_served.kind.as_str() == prefix
        });
        match (owners.next(), owners.next()) {
            (Some((only, _)), None) => only == id,
            _ => false,
        }
    }
}

/// A bare original argument can acquire a different owner over time. Prefer the
/// instance persisted in the checkpoint receipt, and reject contradictory records.
pub(crate) fn checkpoint_owner(
    read: &sw_compose::OperationSummary,
) -> Result<Option<&str>, EffectError> {
    let requested = read.arguments.get("instance").and_then(Value::as_str);
    let observed = read
        .result_output
        .as_ref()
        .and_then(|output| output.get("machine"))
        .and_then(|machine| machine.get("instance"))
        .and_then(Value::as_str);
    if observed.zip(requested).is_some_and(|(a, b)| a != b) {
        return Err(refused(
            reason::SW_CHECKPOINT_UNSEALED,
            format!("{} recorded conflicting checkpoint instances", read.id),
        ));
    }
    Ok(observed.or(requested))
}

/// The seal of the checkpoint Operation `id`, refused `SW_CHECKPOINT_UNSEALED` when it is
/// not a `machine.checkpoint.v1` that sealed.
pub(crate) async fn sealed(daemon: &FamilyDaemon, id: &str) -> Result<Sealed, EffectError> {
    let unsealed = |why: String| {
        refused(
            reason::SW_CHECKPOINT_UNSEALED,
            format!("{id} is not a sealed {CHECKPOINT}: {why}"),
        )
    };
    let operation: OperationId = id
        .parse()
        .map_err(|_| unsealed("not an Operation ID".into()))?;
    let read = daemon
        .operation(operation)
        .await
        .map_err(|e| unsealed(e.to_string()))?
        .ok_or_else(|| unsealed("this daemon has no such Operation".into()))?;
    if read.capability.as_str() != CHECKPOINT {
        return Err(unsealed(format!("it is a {}", read.capability)));
    }
    let instance = checkpoint_owner(&read)?.map(str::to_owned);
    let seal = read
        .sealed
        .ok_or_else(|| unsealed("its result records no seal".into()))?;
    let member = |n: &str| read.arguments.get(n).and_then(Value::as_str);
    Ok(Sealed {
        seal,
        machine: member("machine").unwrap_or_default().to_owned(),
        instance,
    })
}

impl Export {
    async fn export(
        &self,
        args: ExportArguments,
        call: &EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        if !args.directory.is_absolute() {
            return Err(refused(
                crate::reason::SW_MACHINE_NAME_INVALID,
                format!("{} is not an absolute directory", args.directory.display()),
            ));
        }
        let daemon = self.daemon.get().ok_or_else(|| {
            refused(
                reason::SW_CHECKPOINT_EXPORT_FAILED,
                "the daemon is not open yet".into(),
            )
        })?;
        let sealed = sealed(daemon, &args.checkpoint).await?;
        let (id, served, machine) = self
            .instances
            .target(&sealed.machine, sealed.instance.as_deref())?;
        if !self.instances.matches_seal(
            &id,
            &machine.name,
            &sealed.seal.resource,
            sealed.instance.as_deref(),
        ) {
            return Err(refused(
                reason::SW_CHECKPOINT_UNSEALED,
                format!("{} does not seal {id}/{}", args.checkpoint, machine.name),
            ));
        }
        let captures = served
            .captures
            .clone()
            .ok_or_else(|| unsupported(&id, &served.kind))?;
        let info = daemon.info();
        let now = || daemon.now().to_string();
        let exporter = Exporter {
            daemon: info.id.to_string(),
            build: info.build.clone(),
            now: &now,
        };
        let source = Source {
            checkpoint: &args.checkpoint,
            seal: &sealed.seal,
            machine: &machine.name,
            instance: &id,
            kind: &served.kind,
        };
        let op = OperationContext::of(call, None);
        let written = write(
            &args.directory,
            &source,
            &exporter,
            // The store as one read transaction sees it: the seal and everything before it.
            async |path: &Path| daemon.snapshot_store_into(path).await,
            captures.as_ref(),
            &op,
        )
        .await?;
        Ok(receipt(&id.to_string(), &written))
    }
}

impl Verb for Export {
    const NAME: &'static str = "machine.checkpoint.export.v1";
    type Input = ExportArguments;
    type Output = Out<Exported>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(export_describe())
    }

    async fn run(
        &self,
        args: ExportArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Exported>>, Failure> {
        of_receipt(self.export(args, &call).await?, Out::new)
    }
}

/// The import's arguments.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportArguments {
    #[schemars(with = "String")]
    export: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
}

/// `machine.checkpoint.import.v1`.
pub(super) struct Import {
    instances: Arc<Instances>,
}

impl Import {
    async fn import(
        &self,
        args: ImportArguments,
        call: &EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let manifest = verified(&args.export)?;
        let (id, served) = self.instances.named(args.instance.as_deref())?;
        let op = OperationContext::of(call, None);
        load(
            &manifest,
            &args.export,
            &id,
            &served.kind,
            served.captures.clone(),
            &op,
        )
        .await
    }
}

impl Verb for Import {
    const NAME: &'static str = "machine.checkpoint.import.v1";
    type Input = ImportArguments;
    type Output = Out<Imported>;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(import_describe())
    }

    async fn run(
        &self,
        args: ImportArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Imported>>, Failure> {
        of_receipt(self.import(args, &call).await?, Out::new)
    }
}

fn export_describe() -> Describe {
    Describe {
        summary: "Write a sealed checkpoint to a local directory: a store snapshot, the capture's bytes and a sealed manifest.".into(),
        use_when: Some("A checkpoint must leave the host, for a backup tool to carry off or a restore into another home. Read the ownership View for the machine's last sealed checkpoint first.".into()),
        avoid_when: Some("Reverting a machine on this host: its capture is already here.".into()),
        prerequisites: vec![Prerequisite {
            name: "sealed checkpoint".into(),
            detail: Some("Read sw://views/ownership.".into()),
        }],
        example: Some(json!({"checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "directory": "/home/me/somewhere-checkpoints"})),
        arguments: sw_kernel_types::describe::arguments(&[
            ("checkpoint", "The sealed machine.checkpoint.v1 Operation, as the ownership View's checkpoint column names it."),
            ("directory", "An absolute local directory: the export is written in a directory named for the checkpoint inside it."),
        ]),
        cli: None,
    }
}

fn import_describe() -> Describe {
    Describe {
        summary: "Verify a checkpoint export and load its capture into an instance, answering the from a create names.".into(),
        use_when: Some("Restoring a machine from an export on another home, once that daemon's ownership is established.".into()),
        avoid_when: Some("An export that does not verify: restore an earlier one instead.".into()),
        prerequisites: vec![Prerequisite {
            name: "verified export directory".into(),
            detail: Some("Created by machine.checkpoint.export.v1.".into()),
        }],
        example: Some(json!({"export": "/home/me/somewhere-checkpoints/op_01JBQB3C4D5E6F7G8H9J0K1M2N", "instance": "docker"})),
        arguments: sw_kernel_types::describe::arguments(&[
            ("export", "The export's own directory, named for its checkpoint."),
            ("instance", "The provider instance to load the capture into; the host's own when absent."),
        ]),
        cli: None,
    }
}

/// Registers the export and the import over the family's instances. An instance whose kind
/// fills no capture seam refuses both with what is missing.
pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
) -> Result<(), RegisterError> {
    let host = instances.host.clone();
    let export = Export {
        instances: instances.clone(),
        daemon: composer.daemon(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(export, host.as_str()).options(|o| {
            o.timeout = TIMEOUT;
            o.publishes = vec!["operation".into()];
            // An export reads the capture's bytes, so a retire waits until it settles.
            o.pins = Some(sw_kernel_types::Pin::Holds("/checkpoint".into()));
        }),
    )?);
    let import = Import {
        instances: instances.clone(),
    };
    composer.capability(sw_verb::complete(
        sw_verb::declare(import, host.as_str()).options(|o| {
            o.timeout = TIMEOUT;
            o.publishes = vec!["operation".into()];
        }),
    )?);
    Ok(())
}
