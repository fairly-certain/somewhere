//! Checkpoint export and import (durability delivery, "Checkpoint export"; findings F61 and
//! F148): a sealed checkpoint written to a local directory the person names, and its capture
//! loaded back into an instance on another home.
//!
//! - **`machine.checkpoint.export.v1`** writes, for one sealed checkpoint, a directory named
//!   for the checkpoint Operation holding a consistent snapshot of the daemon's store
//!   ([`STORE`]), the capture's bytes as the instance's [`Captures`] seam writes them
//!   ([`CAPTURE`]), and a [`Manifest`] that names each file with its size and SHA-256, the
//!   checkpoint, its journal cursor, the daemon and the build, sealed by the manifest's own
//!   digest ([`SEAL`]). The files are written in a partial directory and renamed into place
//!   once the seal is written, so an interrupted export leaves no export, and an earlier one
//!   beside it stays whole. Asked again, an export whose directory exists answers it.
//! - **`machine.checkpoint.import.v1`** verifies an export, then loads its capture into an
//!   instance of the same kind and answers what a create's `from` names: the step from a
//!   seal's capture to a machine.
//! - **[`verify`]** reads every file and its digest before anything is activated, and names
//!   the first missing or damaged one. `forged --restore-from` runs it before it opens the
//!   store snapshot as a restore.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_compute::{Captures, OperationContext};
use sw_kernel_types::{Code, EffectError, Receipt};

mod handler;

pub(crate) use handler::{checkpoint_owner, register, sealed};

pub const EXPORT: &str = <handler::Export as sw_verb::Verb>::NAME;
pub const IMPORT: &str = <handler::Import as sw_verb::Verb>::NAME;

/// The export's format, which the manifest names first.
pub const FORMAT: &str = "sw.checkpoint-export/1";
/// The store snapshot's file.
pub const STORE: &str = "store.db";
/// The capture's file.
pub const CAPTURE: &str = "capture.bin";
/// The manifest's file.
pub const MANIFEST: &str = "manifest.json";
/// The manifest's seal: the SHA-256 of the manifest's bytes.
pub const SEAL: &str = "manifest.sha256";

/// How long an export or an import may run: a capture's bytes.
pub const TIMEOUT: SignedDuration = SignedDuration::from_mins(60);

/// The reasons the export and the import refuse with.
pub mod reason {
    pub use crate::reason::{
        SW_CHECKPOINT_EXPORT_DAMAGED, SW_CHECKPOINT_EXPORT_FAILED,
        SW_CHECKPOINT_EXPORT_UNSUPPORTED, SW_CHECKPOINT_UNSEALED,
    };
}

/// One file an export holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// What an export holds and where it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    /// The checkpoint Operation, which is the checkpoint's identity.
    pub checkpoint: String,
    /// The resource the seal covers, as its owner names it.
    pub resource: String,
    /// The journal cursor the capture began at.
    pub cursor: String,
    /// The capture as the instance answered it, which the seal keeps.
    pub capture: Value,
    /// The format the instance wrote the capture's bytes in.
    pub capture_format: String,
    pub machine: String,
    pub instance: String,
    pub kind: String,
    /// The daemon that sealed and exported it, and its build.
    pub daemon: String,
    pub build: String,
    /// The export Operation.
    pub exported_by: String,
    pub at: String,
    pub files: Vec<ManifestFile>,
}

/// What is wrong with an export, found before anything is activated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Damage {
    #[error("{file} is missing")]
    Missing { file: String },
    #[error("{file} cannot be read: {detail}")]
    Unreadable { file: String, detail: String },
    #[error("{MANIFEST} does not match its seal {SEAL}: the manifest was changed")]
    Seal,
    #[error("{MANIFEST} names format {found:?}, not {FORMAT}")]
    Format { found: String },
    #[error("{file} is {got} bytes, and the manifest says {want}")]
    Size { file: String, want: u64, got: u64 },
    #[error("{file}'s SHA-256 differs from the manifest's: its bytes were changed")]
    Digest { file: String },
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A file's SHA-256 and size, read a megabyte at a time.
fn digest_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        total += n as u64;
    }
    Ok((hex(&hasher.finalize()), total))
}

fn read_file(dir: &Path, file: &str) -> Result<Vec<u8>, Damage> {
    std::fs::read(dir.join(file)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Damage::Missing { file: file.into() },
        _ => Damage::Unreadable {
            file: file.into(),
            detail: e.to_string(),
        },
    })
}

/// Verifies the export at `dir` from its own files alone: the manifest against its seal, then
/// every file the manifest names against its size and SHA-256. Nothing is written.
pub fn verify(dir: &Path) -> Result<Manifest, Damage> {
    let manifest = read_file(dir, MANIFEST)?;
    let seal = read_file(dir, SEAL)?;
    if String::from_utf8_lossy(&seal).trim() != hex(&Sha256::digest(&manifest)) {
        return Err(Damage::Seal);
    }
    let manifest: Manifest = serde_json::from_slice(&manifest).map_err(|e| Damage::Unreadable {
        file: MANIFEST.into(),
        detail: e.to_string(),
    })?;
    // Checkpoints exported before the public rename use the same manifest layout.
    if !matches!(
        manifest.format.as_str(),
        FORMAT | "forge.checkpoint-export/1"
    ) {
        return Err(Damage::Format {
            found: manifest.format,
        });
    }
    for file in [STORE, CAPTURE] {
        if !manifest.files.iter().any(|f| f.name == file) {
            return Err(Damage::Missing { file: file.into() });
        }
    }
    for file in &manifest.files {
        let path = dir.join(&file.name);
        let got = std::fs::metadata(&path)
            .map_err(|_| Damage::Missing {
                file: file.name.clone(),
            })?
            .len();
        if got != file.bytes {
            return Err(Damage::Size {
                file: file.name.clone(),
                want: file.bytes,
                got,
            });
        }
        let (sha256, _) = digest_file(&path).map_err(|e| Damage::Unreadable {
            file: file.name.clone(),
            detail: e.to_string(),
        })?;
        if sha256 != file.sha256 {
            return Err(Damage::Digest {
                file: file.name.clone(),
            });
        }
    }
    Ok(manifest)
}

/// Where a checkpoint's export lives in `directory`.
pub fn location(directory: &Path, checkpoint: &str) -> PathBuf {
    directory.join(checkpoint)
}

fn refused(reason: sw_kernel_types::Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

fn io_failed(what: &str, path: &Path, e: impl std::fmt::Display) -> EffectError {
    refused(
        reason::SW_CHECKPOINT_EXPORT_FAILED,
        format!("{what} {}: {e}", path.display()),
    )
}

/// Where an export's files come from: the sealed checkpoint and the machine, instance and kind
/// that captured it.
#[derive(Debug, Clone)]
pub struct Source<'a> {
    /// The checkpoint Operation, as the export's arguments name it.
    pub checkpoint: &'a str,
    pub seal: &'a sw_kernel_types::checkpoint::Seal,
    pub machine: &'a str,
    pub instance: &'a sw_compute::InstanceId,
    pub kind: &'a sw_compute::ProviderKind,
}

/// The daemon that writes an export: its identity, its build, and its clock, which the
/// manifest's `at` reads once the capture is written.
pub struct Exporter<'a> {
    pub daemon: String,
    pub build: String,
    pub now: &'a (dyn Fn() -> String + Sync),
}

impl std::fmt::Debug for Exporter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exporter")
            .field("daemon", &self.daemon)
            .field("build", &self.build)
            .finish_non_exhaustive()
    }
}

/// An export at its place: written by this call, or found whole from an earlier one.
#[derive(Debug, Clone)]
pub struct Written {
    pub destination: PathBuf,
    pub manifest: Manifest,
    pub found: bool,
}

/// Writes the export of `source` into `directory`, or finds a whole one already there, under
/// the export Operation `op`. `snapshot` writes the store's consistent copy to the path it is
/// given. Every file is synced, the partial directory is synced, renamed into place, and the
/// parent synced, all through `sw_store::durable`, so the power-loss model hears of each.
/// The capture is synced here whatever the instance did: the [`Captures`] seam does not ask
/// an instance to sync the file it writes.
pub async fn write(
    directory: &Path,
    source: &Source<'_>,
    exporter: &Exporter<'_>,
    snapshot: impl AsyncFnOnce(&Path) -> Result<(), String>,
    captures: &dyn Captures,
    op: &OperationContext,
) -> Result<Written, EffectError> {
    let destination = location(directory, source.checkpoint);
    // Asked again, an export that is already whole answers it.
    if destination.exists() {
        return match verify(&destination) {
            Ok(manifest) => Ok(Written {
                destination,
                manifest,
                found: true,
            }),
            Err(damage) => Err(refused(
                reason::SW_CHECKPOINT_EXPORT_DAMAGED,
                format!(
                    "an earlier export of {} at {} does not verify: {damage}; remove it, then export again",
                    source.checkpoint,
                    destination.display()
                ),
            )),
        };
    }
    let partial = directory.join(format!(
        "{}.partial-{}",
        source.checkpoint, op.attempt.operation
    ));
    if partial.exists() {
        std::fs::remove_dir_all(&partial).map_err(|e| io_failed("clear", &partial, e))?;
    }
    std::fs::create_dir_all(&partial).map_err(|e| io_failed("create", &partial, e))?;
    // The store as one read transaction sees it: the seal and everything before it.
    snapshot(&partial.join(STORE)).await.map_err(|e| {
        io_failed(
            "snapshot the store into",
            &partial,
            std::io::Error::other(e),
        )
    })?;
    let capture = partial.join(CAPTURE);
    let written = captures.export(op, &source.seal.capture, &capture).await?;
    // The instance wrote the capture's bytes, and nothing asked it to sync them (F161).
    sw_store::durable::sync(&capture).map_err(|e| io_failed("sync", &capture, e))?;
    let mut files = Vec::new();
    for file in [STORE, CAPTURE] {
        let path = partial.join(file);
        let (sha256, bytes) = digest_file(&path).map_err(|e| io_failed("digest", &path, e))?;
        files.push(ManifestFile {
            name: file.into(),
            bytes,
            sha256,
        });
    }
    let manifest = Manifest {
        format: FORMAT.into(),
        checkpoint: source.checkpoint.to_owned(),
        resource: source.seal.resource.clone(),
        cursor: source.seal.boundary.to_string(),
        capture: source.seal.capture.clone(),
        capture_format: written.format,
        machine: source.machine.to_owned(),
        instance: source.instance.to_string(),
        kind: source.kind.to_string(),
        daemon: exporter.daemon.clone(),
        build: exporter.build.clone(),
        exported_by: op.attempt.operation.to_string(),
        at: (exporter.now)(),
        files,
    };
    let text = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| io_failed("encode the manifest for", &partial, e))?;
    sw_store::durable::create(&partial.join(MANIFEST), &text)
        .map_err(|e| io_failed("write", &partial.join(MANIFEST), e))?;
    sw_store::durable::create(
        &partial.join(SEAL),
        format!("{}\n", hex(&Sha256::digest(&text))).as_bytes(),
    )
    .map_err(|e| io_failed("write", &partial.join(SEAL), e))?;
    sw_store::durable::sync_folder(&partial).map_err(|e| io_failed("sync", &partial, e))?;
    // The rename is the export's seal: before it there is no export, after it a whole one.
    // It syncs the parent once the name has moved.
    sw_store::durable::rename(&partial, &destination)
        .map_err(|e| io_failed("rename", &destination, e))?;
    Ok(Written {
        destination,
        manifest,
        found: false,
    })
}

/// Verifies the export at `export` for an import, refusing a damaged one with what is wrong.
pub fn verified(export: &Path) -> Result<Manifest, EffectError> {
    verify(export).map_err(|damage| {
        refused(
            reason::SW_CHECKPOINT_EXPORT_DAMAGED,
            format!(
                "the export at {} does not verify: {damage}",
                export.display()
            ),
        )
    })
}

/// Loads the capture of the verified export at `export` into the instance `id` of `kind`, and
/// answers the import's receipt, whose output names the `from` a create takes.
pub async fn load(
    manifest: &Manifest,
    export: &Path,
    id: &sw_compute::InstanceId,
    kind: &sw_compute::ProviderKind,
    captures: Option<Arc<dyn Captures>>,
    op: &OperationContext,
) -> Result<Receipt, EffectError> {
    if kind.as_str() != manifest.kind {
        return Err(refused(
            reason::SW_CHECKPOINT_EXPORT_UNSUPPORTED,
            format!(
                "the export holds a capture of the {} kind, and {id} is a {kind} instance",
                manifest.kind
            ),
        ));
    }
    let captures = captures.ok_or_else(|| unsupported(id, kind))?;
    let imported = captures.import(op, &export.join(CAPTURE)).await?;
    let mut output = Map::new();
    output.insert(
        "import".into(),
        json!({"from": imported.from, "checkpoint": manifest.checkpoint,
               "machine": manifest.machine, "instance": id}),
    );
    Ok(Receipt {
        provider: id.to_string(),
        native: json!({"from": imported.from}),
        output,
        summary: format!(
            "The capture of {} from checkpoint {} is loaded into {id}: create a machine from it with machine.create.v1 and from {}.",
            manifest.machine, manifest.checkpoint, imported.from
        ),
        resource_generation: None,
    })
}

fn unsupported(id: &sw_compute::InstanceId, kind: &sw_compute::ProviderKind) -> EffectError {
    refused(
        reason::SW_CHECKPOINT_EXPORT_UNSUPPORTED,
        format!(
            "the {id} instance, of the {kind} kind, fills no capture seam: its captures cannot be written to a file or loaded from one, so they stay on its host"
        ),
    )
}

/// The export's receipt from the instance `provider`. `checkpoint_export` names where the
/// checkpoint was written, which the ownership View's checkpoint column reads.
pub fn receipt(provider: &str, written: &Written) -> Receipt {
    let (manifest, found) = (&written.manifest, written.found);
    let location = written.destination.display().to_string();
    let mut output = Map::new();
    output.insert(
        "export".into(),
        json!({"location": location, "checkpoint": manifest.checkpoint, "machine": manifest.machine,
               "cursor": manifest.cursor, "files": manifest.files, "found": found}),
    );
    output.insert(
        "checkpoint_export".into(),
        json!({"checkpoint": manifest.checkpoint, "location": location}),
    );
    Receipt {
        provider: provider.to_owned(),
        native: json!({"location": location, "found": found}),
        output,
        summary: format!(
            "The checkpoint {} of {} is written to {location}.",
            manifest.checkpoint, manifest.machine
        ),
        resource_generation: None,
    }
}

/// The input and output schema documents of `capability`, the export or the import, as its
/// verb derives them, or none for another name: what a stand-in that declares either
/// capability, such as the scenario world's, declares, so the two pin one digest.
pub fn schemas(
    capability: &str,
) -> Result<
    Option<(sw_kernel_types::SchemaDoc, sw_kernel_types::SchemaDoc)>,
    sw_kernel_types::RegistryError,
> {
    use crate::verb::Out;
    use sw_verb::schema::doc_of;
    Ok(Some(match capability {
        EXPORT => (
            doc_of::<handler::ExportArguments>()?,
            doc_of::<Out<handler::Exported>>()?,
        ),
        IMPORT => (
            doc_of::<handler::ImportArguments>()?,
            doc_of::<Out<handler::Imported>>()?,
        ),
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A capture seam that writes the capture's bytes and syncs nothing, as an instance whose
    /// kind leaves the sync to the caller may. It captures and restores nothing.
    struct Unsynced;

    fn captures_nothing() -> sw_compute::ProviderError {
        sw_compute::ProviderRefusal::new(
            sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            "the test seam only writes and loads bytes",
        )
        .constraint("captures: export and import only")
        .into()
    }

    impl Captures for Unsynced {
        fn plan(
            &self,
            _request: &sw_compute::CaptureRequest,
        ) -> Result<(), sw_compute::ProviderError> {
            Err(captures_nothing())
        }

        fn sealed(&self, _capture: &Value) -> Option<sw_compute::CaptureId> {
            None
        }

        fn apply<'a>(
            &'a self,
            _op: &'a OperationContext,
            _request: sw_compute::CaptureRequest,
        ) -> sw_kernel_types::EffectFuture<
            'a,
            Result<sw_compute::CaptureReceipt, sw_compute::ProviderError>,
        > {
            Box::pin(async { Err(captures_nothing()) })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a sw_compute::LookupContext,
            _request: &'a sw_compute::CaptureRequest,
        ) -> sw_kernel_types::EffectFuture<
            'a,
            Result<sw_kernel_types::Disposition, sw_compute::ProviderError>,
        > {
            Box::pin(async { Err(captures_nothing()) })
        }

        fn export<'a>(
            &'a self,
            _op: &'a OperationContext,
            _capture: &'a Value,
            into: &'a Path,
        ) -> sw_kernel_types::EffectFuture<
            'a,
            Result<sw_compute::ExportedCapture, sw_compute::ProviderError>,
        > {
            Box::pin(async move {
                std::fs::write(into, b"the capture's bytes").map_err(|e| {
                    sw_compute::ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: e.to_string(),
                    }
                })?;
                Ok(sw_compute::ExportedCapture {
                    format: "test-bytes".into(),
                })
            })
        }

        fn import<'a>(
            &'a self,
            _op: &'a OperationContext,
            _from: &'a Path,
        ) -> sw_kernel_types::EffectFuture<
            'a,
            Result<sw_compute::ImportedCapture, sw_compute::ProviderError>,
        > {
            Box::pin(async move {
                Ok(sw_compute::ImportedCapture {
                    from: "loaded".into(),
                })
            })
        }
    }

    /// Every sync the durable writes reported, in order: files and folders.
    static SYNCED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

    fn note(path: &Path) {
        SYNCED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(path.to_path_buf());
    }

    /// F161: the export syncs the capture whatever the instance did with it, so a capture the
    /// manifest names is on stable storage before the manifest is written. Each of the
    /// export's syncs and its rename is reported to the store's observer, which the
    /// power-loss model listens on.
    #[tokio::test]
    async fn the_export_syncs_a_capture_its_instance_left_unsynced() {
        sw_store::faults::observe(sw_store::faults::Observer {
            file_synced: note,
            renamed: |_, _| {},
            folder_synced: note,
        });
        let dir = tempfile::tempdir().expect("a directory");
        let checkpoint = "op_01JBQB3C4D5E6F7G8H9J0K1M2N";
        let seal = sw_kernel_types::checkpoint::Seal {
            resource: "test/m".into(),
            boundary: sw_kernel_types::Cursor {
                authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("an ID"),
                epoch: sw_kernel_types::Epoch::new(1),
                seq: sw_kernel_types::Seq::new(9),
            },
            capture: json!({"capture": "c-1"}),
        };
        let instance = sw_compute::InstanceId::new("test").expect("an ID");
        let kind = sw_compute::ProviderKind::new("test").expect("a kind");
        let source = Source {
            checkpoint,
            seal: &seal,
            machine: "m",
            instance: &instance,
            kind: &kind,
        };
        let now = || "2026-11-10T20:00:00Z".to_owned();
        let exporter = Exporter {
            daemon: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".into(),
            build: "test".into(),
            now: &now,
        };
        let op = OperationContext::new(
            sw_kernel_types::faults::attempt(
                "op_01JBQB3C4D5E6F7G8H9J0K1M2P".parse().expect("an ID"),
                sw_kernel_types::RestartCount::ZERO,
                1,
            ),
            sw_kernel_types::DaemonIdentity::alone(
                "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("an ID"),
            ),
            sw_kernel_types::CapabilityName::new(EXPORT).expect("a name"),
            None,
        );
        let written = write(
            dir.path(),
            &source,
            &exporter,
            async |path: &Path| std::fs::write(path, b"a store").map_err(|e| e.to_string()),
            &Unsynced,
            &op,
        )
        .await
        .expect("written");
        assert!(!written.found);
        assert_eq!(
            verify(&written.destination).map(|m| m.machine),
            Ok("m".into())
        );
        let partial = dir
            .path()
            .join(format!("{checkpoint}.partial-{}", op.attempt.operation));
        let synced: Vec<PathBuf> = SYNCED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|p| p.starts_with(dir.path()))
            .cloned()
            .collect();
        assert_eq!(
            synced,
            [
                partial.join(CAPTURE),
                partial.join(MANIFEST),
                partial.join(SEAL),
                partial.clone(),
                dir.path().to_path_buf(),
            ],
            "the capture, the manifest, the seal, the partial folder, then the parent once the export is renamed into place"
        );
    }

    /// The schemas a stand-in declares are the verbs' own, and only the export and the
    /// import have them; tests/schemas.json pins their digests and documents.
    #[test]
    fn the_schemas_are_the_verbs_own() {
        use crate::verb::Out;
        use sw_verb::schema::doc_of;
        let (input, output) = schemas(EXPORT).unwrap().unwrap();
        assert_eq!(input, doc_of::<handler::ExportArguments>().unwrap());
        assert_eq!(output, doc_of::<Out<handler::Exported>>().unwrap());
        let (input, output) = schemas(IMPORT).unwrap().unwrap();
        assert_eq!(input, doc_of::<handler::ImportArguments>().unwrap());
        assert_eq!(output, doc_of::<Out<handler::Imported>>().unwrap());
        assert!(schemas(crate::CHECKPOINT).unwrap().is_none());
    }

    /// An export written as the capability writes one.
    fn written(dir: &Path) {
        let mut files = Vec::new();
        for (file, bytes) in [(STORE, &b"a store"[..]), (CAPTURE, &b"a capture"[..])] {
            std::fs::write(dir.join(file), bytes).expect("written");
            let (sha256, bytes) = digest_file(&dir.join(file)).expect("digested");
            files.push(ManifestFile {
                name: file.into(),
                bytes,
                sha256,
            });
        }
        let manifest = Manifest {
            format: FORMAT.into(),
            checkpoint: "op_01JBQB3C4D5E6F7G8H9J0K1M2N".into(),
            resource: "docker/m".into(),
            cursor: "dmn_x:1:9".into(),
            capture: json!({"capture": {"image": "sha256:00"}}),
            capture_format: "docker-image-tarball".into(),
            machine: "m".into(),
            instance: "docker".into(),
            kind: "docker".into(),
            daemon: "dmn_x".into(),
            build: "test".into(),
            exported_by: "op_01JBQB3C4D5E6F7G8H9J0K1M2P".into(),
            at: "2026-11-10T20:00:00Z".into(),
            files,
        };
        let text = serde_json::to_vec_pretty(&manifest).expect("encoded");
        std::fs::write(dir.join(MANIFEST), &text).expect("written");
        std::fs::write(dir.join(SEAL), hex(&Sha256::digest(&text))).expect("written");
    }

    fn flip(path: &Path) {
        let mut bytes = std::fs::read(path).expect("read");
        bytes[2] ^= 0x01;
        std::fs::write(path, bytes).expect("written");
    }

    /// Every damage the live gate plants is found before anything is activated, naming the
    /// file.
    #[test]
    fn a_damaged_export_names_what_is_wrong_and_a_whole_one_verifies() {
        let fresh = || {
            let dir = tempfile::tempdir().expect("a directory");
            written(dir.path());
            dir
        };
        let whole = fresh();
        assert_eq!(verify(whole.path()).map(|m| m.machine), Ok("m".into()));

        let legacy = fresh();
        let path = legacy.path().join(MANIFEST);
        let old = std::fs::read_to_string(&path)
            .unwrap()
            .replace(FORMAT, "forge.checkpoint-export/1");
        std::fs::write(&path, &old).unwrap();
        std::fs::write(
            legacy.path().join(SEAL),
            hex(&Sha256::digest(old.as_bytes())),
        )
        .unwrap();
        assert_eq!(verify(legacy.path()).map(|m| m.machine), Ok("m".into()));

        let store = fresh();
        flip(&store.path().join(STORE));
        assert_eq!(
            verify(store.path()),
            Err(Damage::Digest { file: STORE.into() })
        );

        let capture = fresh();
        flip(&capture.path().join(CAPTURE));
        assert_eq!(
            verify(capture.path()),
            Err(Damage::Digest {
                file: CAPTURE.into()
            })
        );

        let manifest = fresh();
        flip(&manifest.path().join(MANIFEST));
        assert_eq!(verify(manifest.path()), Err(Damage::Seal));

        let missing = fresh();
        std::fs::remove_file(missing.path().join(CAPTURE)).expect("removed");
        assert_eq!(
            verify(missing.path()),
            Err(Damage::Missing {
                file: CAPTURE.into()
            })
        );

        let cut = fresh();
        std::fs::write(cut.path().join(STORE), b"a st").expect("written");
        assert!(matches!(verify(cut.path()), Err(Damage::Size { .. })));

        let unsealed = fresh();
        std::fs::remove_file(unsealed.path().join(SEAL)).expect("removed");
        assert_eq!(
            verify(unsealed.path()),
            Err(Damage::Missing { file: SEAL.into() })
        );
    }
}
