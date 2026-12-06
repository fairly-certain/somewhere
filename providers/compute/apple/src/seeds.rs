//! Stored Apple seed disks and APFS copy-on-write cloning (`provisioning-on-verbs.md`,
//! decision 4): reads a published seed generation under `seeds_dir/<seed>/current`,
//! validates the `container` 1.4.1 machine bundle layout, clones `rootfs.ext4` with
//! `/bin/cp -c`, and durably writes `forge-seed.json`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::tools::{ToolError, Tools};

/// The verified Apple `container` CLI version whose bundle layout we replace disks in.
const RUNTIME_VERSION: &str = "1.4.1";
const SEED_RECEIPT: &str = "forge-seed.json";

/// One published seed disk manifest (`versions/<version>/manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DiskSeed {
    pub version: String,
    pub seed: String,
    pub image: String,
    pub image_digest: String,
    pub username: String,
    pub runtime: String,
    pub created: Timestamp,
    pub bytes: u64,
}

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Where Apple `container` 1.4.1 keeps a machine's bundle under the host user's home.
pub(crate) fn machine_directory(home: &Path, name: &str) -> Result<PathBuf, String> {
    if !valid_component(name) {
        return Err(format!("apple: invalid machine name {name:?}"));
    }
    Ok(home
        .join("Library")
        .join("Application Support")
        .join("com.apple.container")
        .join("plugin-state")
        .join("machine-apiserver")
        .join("machines")
        .join(name))
}

fn seed_directory(seeds_dir: &Path, seed: &str) -> Result<PathBuf, String> {
    if !valid_component(seed) {
        return Err(format!("apple: invalid seed name {seed:?}"));
    }
    Ok(seeds_dir.join(seed))
}

/// Reads the OCI image reference recorded in this machine's `config.json`, when present.
pub(crate) fn machine_image(home: &Path, name: &str) -> Option<String> {
    let dir = machine_directory(home, name).ok()?;
    let config: ConfigFile =
        serde_json::from_slice(&std::fs::read(dir.join("config.json")).ok()?).ok()?;
    (config.configuration.id == name && !config.configuration.image.reference.is_empty())
        .then_some(config.configuration.image.reference)
}

/// Reads the seed copied into this machine's bundle, independent of the current publication.
pub(crate) fn copied_seed(home: &Path, name: &str) -> Option<DiskSeed> {
    let dir = machine_directory(home, name).ok()?;
    let receipt = dir.join(SEED_RECEIPT);
    if !std::fs::symlink_metadata(&receipt)
        .ok()?
        .file_type()
        .is_file()
    {
        return None;
    }
    let seed: DiskSeed = serde_json::from_slice(&std::fs::read(receipt).ok()?).ok()?;
    let config: ConfigFile =
        serde_json::from_slice(&std::fs::read(dir.join("config.json")).ok()?).ok()?;
    (valid_component(&seed.seed)
        && valid_component(&seed.version)
        && !seed.image_digest.is_empty()
        && config.configuration.id == name
        && config.configuration.image.descriptor.digest == seed.image_digest)
        .then_some(seed)
}

/// Reads the published seed manifest for `seed` under `seeds_dir` without starting any VM.
pub(crate) fn stored_seed(
    seeds_dir: &Path,
    seed: &str,
    expected_user: Option<&str>,
) -> Result<(DiskSeed, PathBuf), String> {
    let dir = seed_directory(seeds_dir, seed)?;
    let current = std::fs::read_to_string(dir.join("current"))
        .map_err(|e| format!("no stored disk for {seed:?}: {e}"))?;
    let version = current.trim();
    if !valid_component(version) {
        return Err(format!(
            "apple: invalid published seed generation {version:?}"
        ));
    }
    let version_dir = dir.join("versions").join(version);
    let manifest_bytes = std::fs::read(version_dir.join("manifest.json"))
        .map_err(|e| format!("apple: cannot read seed manifest for {seed}/{version}: {e}"))?;
    let manifest: DiskSeed = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("apple: invalid seed manifest for {seed}/{version}: {e}"))?;
    if manifest.version != version
        || manifest.seed != seed
        || manifest.runtime != RUNTIME_VERSION
        || manifest.image.is_empty()
        || manifest.image_digest.is_empty()
        || manifest.bytes == 0
        || expected_user.is_some_and(|u| manifest.username != u)
    {
        return Err(format!(
            "apple: stored seed {seed}/{version} is invalid or incompatible with this instance"
        ));
    }
    let disk = version_dir.join("rootfs.ext4");
    let meta = std::fs::symlink_metadata(&disk)
        .map_err(|e| format!("apple: stored seed disk {}: {e}", disk.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("apple: {} is not a regular file", disk.display()));
    }
    if meta.len() != manifest.bytes {
        return Err(format!(
            "apple: stored seed disk size {} differs from manifest {}",
            meta.len(),
            manifest.bytes
        ));
    }
    Ok((manifest, disk))
}

#[derive(Deserialize)]
struct ConfigFile {
    configuration: MachineConfig,
}

#[derive(Deserialize)]
struct MachineConfig {
    id: String,
    image: ImageConfig,
    platform: PlatformConfig,
}

#[derive(Deserialize)]
struct ImageConfig {
    reference: String,
    descriptor: ImageDescriptor,
}

#[derive(Deserialize)]
struct ImageDescriptor {
    digest: String,
}

#[derive(Deserialize)]
struct PlatformConfig {
    os: String,
    architecture: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootConfig {
    #[serde(default)]
    home_mount: String,
    #[serde(default)]
    virtualization: bool,
    #[serde(default)]
    kernel_path: String,
}

#[derive(Deserialize)]
struct RootfsConfig {
    source: String,
    destination: String,
}

/// Verifies that the freshly created, unbooted machine bundle at `dir` matches `expected_digest`
/// and the `container` 1.4.1 disk layout before replacing its `rootfs.ext4`.
fn verify_created_bundle(dir: &Path, name: &str, expected_digest: &str) -> Result<PathBuf, String> {
    let config: ConfigFile = serde_json::from_slice(
        &std::fs::read(dir.join("config.json"))
            .map_err(|e| format!("apple: read config.json for {name}: {e}"))?,
    )
    .map_err(|e| format!("apple: parse config.json for {name}: {e}"))?;
    let cfg = config.configuration;
    if cfg.id != name
        || cfg.platform.os != "linux"
        || cfg.platform.architecture != "arm64"
        || cfg.image.reference.is_empty()
        || cfg.image.descriptor.digest.is_empty()
    {
        return Err("apple: unexpected machine configuration; refusing disk copy".into());
    }
    if cfg.image.descriptor.digest != expected_digest {
        return Err(
            "apple: source image tag changed; restore its pinned image before cloning".into(),
        );
    }
    let boot: BootConfig = serde_json::from_slice(
        &std::fs::read(dir.join("boot-config.json"))
            .map_err(|e| format!("apple: read boot-config.json for {name}: {e}"))?,
    )
    .map_err(|e| format!("apple: parse boot-config.json for {name}: {e}"))?;
    if boot.home_mount != "none" || boot.virtualization || !boot.kernel_path.is_empty() {
        return Err(
            "apple: disk templates require no home mount and the default kernel without nested virtualization".into(),
        );
    }
    let disk = dir.join("rootfs.ext4");
    let meta = std::fs::symlink_metadata(&disk)
        .map_err(|e| format!("apple: inspect {}: {e}", disk.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("apple: {} is not a regular file", disk.display()));
    }
    let rootfs: RootfsConfig = serde_json::from_slice(
        &std::fs::read(dir.join("rootfs.json"))
            .map_err(|e| format!("apple: read rootfs.json for {name}: {e}"))?,
    )
    .map_err(|e| format!("apple: parse rootfs.json for {name}: {e}"))?;
    if Path::new(&rootfs.source) != disk || rootfs.destination != "/" {
        return Err("apple: unexpected root disk attachment".into());
    }
    Ok(disk)
}

/// Registers a new stopped Apple machine `name` and replaces its unbooted `rootfs.ext4` with
/// an APFS copy-on-write clone of `source_disk`. Rolls back the machine if cloning fails.
pub(crate) async fn copy_stored_seed(
    tools: &Tools,
    home: &Path,
    seed: &DiskSeed,
    source_disk: &Path,
    name: &str,
    cpus: Option<u32>,
    deadline: Option<Timestamp>,
) -> Result<(), ToolError> {
    let version = tools.version(deadline).await?;
    if !version.starts_with(&format!("container CLI version {RUNTIME_VERSION} ")) {
        return Err(ToolError::Unreadable {
            what: "version",
            detail: format!(
                "apple: disk templates require the verified container {RUNTIME_VERSION} bundle format"
            ),
        });
    }
    let dir = machine_directory(home, name).map_err(|detail| ToolError::Unreadable {
        what: "machine directory",
        detail,
    })?;
    if std::fs::symlink_metadata(&dir).is_ok() {
        return Err(ToolError::Unreadable {
            what: "machine directory",
            detail: format!("apple: destination {name} already exists"),
        });
    }
    tools.image(&seed.image).await?;
    tools
        .create_machine(name, &seed.image, cpus, deadline)
        .await?;
    let outcome: Result<(), ToolError> = async {
        let target_disk =
            verify_created_bundle(&dir, name, &seed.image_digest).map_err(|detail| {
                ToolError::Unreadable {
                    what: "bundle verification",
                    detail,
                }
            })?;
        let stage = dir.join("forge-rootfs.ext4");
        tools.clone_file(source_disk, &stage, deadline).await?;
        let replace = (|| -> Result<(), String> {
            std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", stage.display()))?;
            sw_store::durable::sync(&stage).map_err(|e| e.to_string())?;
            sw_store::durable::rename(&stage, &target_disk).map_err(|e| e.to_string())?;
            let meta_bytes = serde_json::to_vec(seed).map_err(|e| e.to_string())?;
            sw_store::durable::replace(&dir.join(SEED_RECEIPT), &meta_bytes)
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(detail) = replace {
            let _ = std::fs::remove_file(&stage);
            return Err(ToolError::Unreadable {
                what: "seed disk install",
                detail,
            });
        }
        Ok(())
    }
    .await;
    if outcome.is_err() {
        let _ = tools.delete_machine(name, None).await;
    }
    outcome
}
