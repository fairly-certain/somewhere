//! Checkpoint export and import in the scenario world (F156; durability/checkpoint-export.md).
//!
//! The world registers `machine.checkpoint.export.v1` and `machine.checkpoint.import.v1` over
//! each daemon's fake, which fills the capture seam. They are stand-ins for the machines
//! family's capabilities, which register through `sw_core`'s composer and read the daemon
//! through its driver, neither of which the world has. Everything that writes, verifies or
//! loads an export is the family's own code: [`family::write`] writes the directory,
//! [`family::verify`] checks it, [`family::load`] loads the capture, and [`family::receipt`]
//! answers the export. The stand-ins add only what the family takes from the daemon:
//!
//! - the checkpoint's seal and machine, read from the checkpoint Operation's journal through a
//!   reader of the daemon's own log;
//! - the store snapshot, taken through the same reader's `snapshot_into`, as `forged` takes it;
//! - the daemon's identity and build, and the world's clock.
//!
//! The world hands the reader to an export as its run starts ([`Exports::hand`]), because a
//! handler holds no kernel. The reader is dropped with the run, and with the daemon if it dies
//! first.
//!
//! Every daemon writes its exports into the folder `exports` beside the stores. A setup that
//! lists either capability makes it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;
use sw_compute::{InstanceId, OperationContext, ProviderKind};
use sw_family_machines::export as family;
use sw_kernel::{
    Body, CapabilityDecl, CapabilityName, Code, DaemonId, Effect, EffectCall, EffectError,
    EffectFuture, Execute, LogReader, OperationId, Reason, Receipt, SchemaDoc,
};
use sw_provider_fake::Fake;

use crate::capabilities::CapabilityError;

pub use sw_family_machines::export::{EXPORT, IMPORT};

/// The folder beside the stores that every daemon writes its exports into.
pub const FOLDER: &str = "exports";

/// What an export's run reads the daemon through: its own log, its identity, its build and
/// the world's clock as the run started.
#[derive(Debug)]
pub(crate) struct Source {
    pub(crate) reader: LogReader,
    pub(crate) daemon: DaemonId,
    pub(crate) build: String,
    pub(crate) now: Timestamp,
}

/// A daemon's side of the exports: the folder they are written into, and the source the next
/// export's run takes.
#[derive(Debug, Clone, Default)]
pub struct Exports {
    pub root: Option<PathBuf>,
    slot: Arc<Mutex<Option<Source>>>,
}

impl Exports {
    /// Hands `source` to the export whose run starts next.
    pub(crate) fn hand(&self, source: Source) {
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// Drops a source no run took, as the daemon's process ends.
    pub(crate) fn clear(&self) {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    fn take(&self) -> Option<Source> {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

fn refused(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

/// The fake's instance and kind, as an export's manifest names them.
fn instance(fake: &Fake) -> Result<(InstanceId, ProviderKind), EffectError> {
    let failed = |e: sw_compute::InvalidIdentity| {
        refused(
            family::reason::SW_CHECKPOINT_EXPORT_FAILED,
            format!("the instance {}: {e}", fake.name()),
        )
    };
    Ok((
        InstanceId::new(fake.name()).map_err(failed)?,
        ProviderKind::new(sw_provider_fake::KIND).map_err(failed)?,
    ))
}

/// The export's arguments, as the family's schema takes them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportArguments {
    checkpoint: String,
    directory: PathBuf,
}

/// The import's arguments, as the family's schema takes them. The world's daemons have one
/// instance each, so `instance` names nothing else.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArguments {
    export: PathBuf,
    #[serde(default)]
    instance: Option<String>,
}

fn arguments<T: serde::de::DeserializeOwned>(arguments: &Value) -> Result<T, EffectError> {
    serde_json::from_value(arguments.clone()).map_err(|e| {
        refused(
            family::reason::SW_CHECKPOINT_EXPORT_FAILED,
            format!("the arguments: {e}"),
        )
    })
}

/// The seal and the machine of the checkpoint Operation `id`, read from its journal, or why
/// it is not a sealed checkpoint.
fn sealed(
    reader: &LogReader,
    id: &str,
) -> Result<(sw_kernel::checkpoint::Seal, String), EffectError> {
    let unsealed = |why: String| {
        refused(
            family::reason::SW_CHECKPOINT_UNSEALED,
            format!(
                "{id} is not a sealed {}: {why}",
                sw_family_machines::CHECKPOINT
            ),
        )
    };
    let operation: OperationId = id
        .parse()
        .map_err(|_| unsealed("not an Operation ID".into()))?;
    let journal: Vec<sw_kernel::Entry> = reader
        .operation(operation)
        .map_err(|e| unsealed(e.to_string()))?
        .into_iter()
        .filter_map(|logged| logged.entry.ok())
        .collect();
    if journal.is_empty() {
        return Err(unsealed("this daemon has no such Operation".into()));
    }
    let record = sw_kernel::fold(&journal).map_err(|e| unsealed(e.detail))?;
    if record.capability.as_str() != sw_family_machines::CHECKPOINT {
        return Err(unsealed(format!("it is a {}", record.capability)));
    }
    let seal = journal
        .iter()
        .rev()
        .find_map(|entry| match &entry.body {
            Body::Result(result) => result.sealed.clone(),
            _ => None,
        })
        .ok_or_else(|| unsealed("its result records no seal".into()))?;
    let machine = record
        .arguments
        .get("machine")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok((seal, machine))
}

/// The world's `machine.checkpoint.export.v1`.
#[derive(Debug, Clone)]
struct Export {
    fake: Fake,
    exports: Exports,
}

impl Execute for Export {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let parsed = arguments::<ExportArguments>(call.arguments);
        let source = self.exports.take();
        let fake = self.fake.clone();
        Box::pin(async move {
            let args = parsed?;
            if !args.directory.is_absolute() {
                return Err(refused(
                    sw_family_machines::reason::SW_MACHINE_NAME_INVALID,
                    format!("{} is not an absolute directory", args.directory.display()),
                ));
            }
            let Source {
                reader,
                daemon,
                build,
                now,
            } = source.ok_or_else(|| {
                refused(
                    family::reason::SW_CHECKPOINT_EXPORT_FAILED,
                    "the daemon is not open yet".into(),
                )
            })?;
            let (seal, machine) = sealed(&reader, &args.checkpoint)?;
            let (id, kind) = instance(&fake)?;
            let at = || now.to_string();
            let exporter = family::Exporter {
                daemon: daemon.to_string(),
                build,
                now: &at,
            };
            let source = family::Source {
                checkpoint: &args.checkpoint,
                seal: &seal,
                machine: &machine,
                instance: &id,
                kind: &kind,
            };
            // The store as one read transaction sees it, through the daemon's own reader, as
            // forged takes it.
            let snapshot = async move |path: &Path| {
                reader
                    .snapshot_into(path)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            };
            let written =
                family::write(&args.directory, &source, &exporter, snapshot, &fake, &op).await?;
            Ok(family::receipt(&fake.name(), &written))
        })
    }
}

/// The world's `machine.checkpoint.import.v1`.
#[derive(Debug, Clone)]
struct Import {
    fake: Fake,
}

impl Execute for Import {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let parsed = arguments::<ImportArguments>(call.arguments);
        let fake = self.fake.clone();
        Box::pin(async move {
            let args = parsed?;
            let manifest = family::verified(&args.export)?;
            let (id, kind) = instance(&fake)?;
            if let Some(named) = args.instance.filter(|n| *n != id.as_str()) {
                return Err(refused(
                    sw_family_machines::reason::SW_MACHINE_INSTANCE_UNKNOWN,
                    format!("this daemon has no instance {named}, only {id}"),
                ));
            }
            let captures: Arc<dyn sw_compute::Captures> = Arc::new(fake.clone());
            family::load(&manifest, &args.export, &id, &kind, Some(captures), &op).await
        })
    }
}

fn decl(
    name: &str,
    input: SchemaDoc,
    output: SchemaDoc,
    effect: Effect,
    provider: String,
) -> Result<CapabilityDecl, CapabilityError> {
    let mut decl = CapabilityDecl::new(CapabilityName::new(name)?, input, output, effect, provider);
    decl.timeout = family::TIMEOUT;
    decl.publishes = vec!["operation".into()];
    Ok(decl)
}

/// The export or the import over `fake`, as the family declares them, with the schemas its
/// verbs derive, or none for another name.
pub(crate) fn capability(
    name: &str,
    fake: &Fake,
    exports: &Exports,
) -> Result<Option<CapabilityDecl>, CapabilityError> {
    let Some((input, output)) = family::schemas(name)? else {
        return Ok(None);
    };
    let effect = if name == EXPORT {
        Effect::IdempotentWrite(Arc::new(Export {
            fake: fake.clone(),
            exports: exports.clone(),
        }))
    } else {
        Effect::IdempotentWrite(Arc::new(Import { fake: fake.clone() }))
    };
    Ok(Some(decl(name, input, output, effect, fake.name())?))
}

/// The folder a world under `dir` writes its exports into, when its setup lists either
/// capability.
pub(crate) fn root(dir: &Path, setup: &[crate::load::CapabilitySpec]) -> Option<PathBuf> {
    setup
        .iter()
        .any(|c| c.name == EXPORT || c.name == IMPORT)
        .then(|| dir.join(FOLDER))
}

/// `restore.damage`: what is done to a copy of the export before the restore reads it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DamageSpec {
    /// The export's file: `store.db`, `capture.bin`, `manifest.json` or `manifest.sha256`.
    pub file: String,
    pub kind: DamageKind,
}

/// How a copy's file is damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DamageKind {
    /// One bit of the byte in the middle of the file is flipped.
    FlippedByte,
    /// The file is removed.
    Missing,
}

/// `exports`: whether the export the keyed Operation wrote verifies from its own files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportExpect {
    pub key: String,
    pub verifies: bool,
}

/// Where an export Operation's result says it wrote the export.
fn location_of(record: &sw_kernel::Operation) -> Option<PathBuf> {
    record
        .result
        .as_ref()?
        .output
        .get("export")?
        .get("location")?
        .as_str()
        .map(PathBuf::from)
}

/// Copies the flat folder `from` to `to`, a folder that does not exist yet.
fn copy_folder(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): the scenario copies an export folder"
        )]
        std::fs::copy(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

fn damage(folder: &Path, spec: &DamageSpec) -> std::io::Result<()> {
    let path = folder.join(&spec.file);
    match spec.kind {
        DamageKind::FlippedByte => {
            let mut bytes = std::fs::read(&path)?;
            let middle = bytes.len() / 2;
            if let Some(byte) = bytes.get_mut(middle) {
                *byte ^= 0x01;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the scenario damages an export file"
            )]
            std::fs::write(&path, bytes)
        }
        DamageKind::Missing => std::fs::remove_file(&path),
    }
}

impl crate::world::World {
    /// Resolves the references among a client's arguments (S23), each an object of exactly
    /// these members, before the daemon aliases:
    ///
    /// - `{ operation: <key> }`: the ID of the Operation keyed `key`;
    /// - `{ exports: <daemon> }`: the absolute folder the daemon writes its exports into;
    /// - `{ result: <key>, at: <pointer> }`: the value at the RFC 6901 `pointer` into the
    ///   machine data of the keyed Operation's result.
    pub(crate) fn references(&self, value: &Value) -> Result<Value, crate::WorldError> {
        use crate::world::action;
        Ok(match value {
            Value::Object(members) => {
                let keys: Vec<&str> = members.keys().map(String::as_str).collect();
                let text = |name: &str| members.get(name).and_then(Value::as_str);
                match (
                    keys.as_slice(),
                    text("operation"),
                    text("exports"),
                    text("result"),
                ) {
                    (["operation"], Some(key), _, _) => {
                        Value::String(self.one(key)?.1.id.to_string())
                    }
                    (["exports"], _, Some(daemon), _) => {
                        let index = self.node(daemon)?;
                        let root =
                            self.nodes[index]
                                .outside
                                .exports
                                .root
                                .as_ref()
                                .ok_or_else(|| {
                                    action(format!("{daemon} writes no exports: list {EXPORT}"))
                                })?;
                        Value::String(root.display().to_string())
                    }
                    (["at", "result"], _, _, Some(key)) => {
                        let pointer = text("at").unwrap_or_default();
                        let record = self.one(key)?.1;
                        record
                            .result
                            .as_ref()
                            .and_then(|r| Value::Object(r.output.clone()).pointer(pointer).cloned())
                            .ok_or_else(|| {
                                action(format!("{key}'s result holds nothing at {pointer}"))
                            })?
                    }
                    _ => Value::Object(
                        members
                            .iter()
                            .map(|(k, v)| Ok((k.clone(), self.references(v)?)))
                            .collect::<Result<_, crate::WorldError>>()?,
                    ),
                }
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|v| self.references(v))
                    .collect::<Result<_, _>>()?,
            ),
            other => other.clone(),
        })
    }

    /// `restore` from an export (S23), as `forged --restore-from` does: the export is
    /// verified first, and a damaged one is refused with what is wrong, before anything is
    /// activated. A whole one loses the daemon's host: its replacement starts in a new home
    /// whose store is the export's snapshot, marked as a restore, over a provider on another
    /// host that holds nothing yet.
    pub(crate) fn restore_export(
        &mut self,
        daemon: &str,
        export: &str,
        damaged: Option<&DamageSpec>,
    ) -> Result<(), crate::WorldError> {
        use crate::world::action;
        let index = self.node(daemon)?;
        let record = self.one(export)?.1;
        let mut from = location_of(&record)
            .ok_or_else(|| action(format!("{export}'s result names no export")))?;
        let home = self.nodes[index]
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        if let Some(spec) = damaged {
            let copy = home
                .join("damaged")
                .join(format!("{}-{:?}", spec.file, spec.kind));
            if copy.exists() {
                std::fs::remove_dir_all(&copy)
                    .map_err(|e| action(format!("clearing {}: {e}", copy.display())))?;
            }
            copy_folder(&from, &copy)
                .and_then(|()| damage(&copy, spec))
                .map_err(|e| action(format!("damaging a copy of {}: {e}", from.display())))?;
            from = copy;
        }
        let manifest = match family::verify(&from) {
            Ok(manifest) => manifest,
            Err(damage) => {
                self.refusals.push(sw_kernel::Refusal::new(
                    Code::Failed,
                    family::reason::SW_CHECKPOINT_EXPORT_DAMAGED,
                    format!(
                        "the checkpoint export at {} does not verify, so nothing was activated: {damage}",
                        from.display()
                    ),
                ));
                return Ok(());
            }
        };
        let restored_from: DaemonId = manifest
            .daemon
            .parse()
            .map_err(|_| action(format!("the export names no daemon: {:?}", manifest.daemon)))?;
        let node = &mut self.nodes[index];
        let store = home.join(format!("{}.home{}.db", node.alias, node.earlier.len() + 2));
        if store.exists() {
            return Err(action(format!("{} already holds a store", store.display())));
        }
        node.crash(crate::world::Down::Planned);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): the scenario places an export's store"
        )]
        std::fs::copy(from.join(family::STORE), &store)
            .and_then(|_| std::fs::File::open(&store)?.sync_all())
            .map_err(|e| action(format!("placing {}: {e}", store.display())))?;
        sw_kernel::mark_restore(&store, restored_from)
            .map_err(|e| action(format!("marking {}: {e}", store.display())))?;
        node.earlier.push(node.fake.ledger());
        node.fake = node.fake.on_another_host();
        node.path = store;
        node.start = crate::world::Start::Restore;
        let opened = self.open(index)?;
        if opened.is_none() && self.armed().sweep.is_none() {
            return Err(action(format!("{daemon} was killed as it restored")));
        }
        self.run()
    }

    pub(crate) fn expect_exports(&self, want: &[ExportExpect]) -> Result<(), String> {
        let mut problems = Vec::new();
        for expect in want {
            let record = self.one(&expect.key).map_err(|e| e.to_string())?.1;
            let verified = match location_of(&record) {
                Some(location) => family::verify(&location)
                    .map(|_| ())
                    .map_err(|d| d.to_string()),
                None => Err("its result names no export".into()),
            };
            if verified.is_ok() != expect.verifies {
                problems.push(format!(
                    "{} verifies: {verified:?}, want {}",
                    expect.key, expect.verifies
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

/// `export_reported_done_verifies`: every export a running daemon reported written still
/// verifies from its own files, whatever the kills and power losses did, and at rest every
/// export has succeeded. An earlier export is never damaged by a later one, and an export the
/// Operation reported as done survives a power loss under its host. The sweeps check it
/// (crate::sweep::EXPORTS); a plain run checks `exports` where its file asks.
#[cfg(feature = "faults")]
pub(crate) fn reported_done_verifies(world: &crate::world::World, at_rest: bool) -> Vec<String> {
    let mut problems = Vec::new();
    for node in &world.nodes {
        let Some(kernel) = &node.kernel else {
            continue;
        };
        for record in kernel
            .operations()
            .filter(|r| r.capability.as_str() == EXPORT)
        {
            let succeeded = record
                .result
                .as_ref()
                .is_some_and(|r| r.state == sw_kernel::TerminalKind::Succeeded);
            if !succeeded {
                if at_rest {
                    problems.push(format!(
                        "{}: {} ({}) is {:?} at rest",
                        node.alias, record.key, record.id, record.state
                    ));
                }
                continue;
            }
            let Some(location) = location_of(record) else {
                problems.push(format!(
                    "{}: {} succeeded naming no export",
                    node.alias, record.key
                ));
                continue;
            };
            if let Err(damage) = family::verify(&location) {
                problems.push(format!(
                    "{}: {} reported {} written, which does not verify: {damage}",
                    node.alias,
                    record.key,
                    location.display()
                ));
            }
        }
    }
    problems
}
