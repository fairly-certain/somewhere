//! `Stage::Companion`: resolves the host's versioned guest companion binary, verifies its
//! ELF64 header against the guest architecture, streams it into `~/.local/bin/somewhere`
//! (with a `~/.local/bin/sw` symlink), and verifies `somewhere version -o json`.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, json};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::GuestProfile;
use crate::stages::{LifecycleRequest, Stage, StageReport};

const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

fn host_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// Pure-Rust ELF64 architecture check (`\x7fELF`, class=2 (64-bit), little-endian, expected `e_machine`).
pub(crate) fn verify_elf64_arch(bytes: &[u8], arch: &str) -> Result<(), String> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return Err("not an ELF binary".into());
    }
    if bytes[4] != 2 {
        return Err("not a 64-bit ELF binary".into());
    }
    let machine = match bytes[5] {
        1 => u16::from_le_bytes([bytes[18], bytes[19]]),
        2 => u16::from_be_bytes([bytes[18], bytes[19]]),
        _ => return Err("unknown ELF endianness".into()),
    };
    let want = match arch {
        "amd64" | "x86_64" => EM_X86_64,
        "arm64" | "aarch64" => EM_AARCH64,
        other => return Err(format!("unsupported guest arch {other}")),
    };
    if machine != want {
        return Err(format!("ELF machine {machine} does not match {arch}"));
    }
    Ok(())
}

enum CompanionLookup {
    Found { path: PathBuf, version: String },
    NotVersioned,
}

fn active_companion(home: &Path, guest_arch: &str) -> Result<CompanionLookup, String> {
    let active = home.join(".local/bin/somewhere");
    let Ok(target) = std::fs::canonicalize(&active) else {
        return Ok(CompanionLookup::NotVersioned);
    };
    let versions_root = home.join(".local/share/somewhere/versions");
    let Ok(resolved_root) = std::fs::canonicalize(&versions_root) else {
        return Ok(CompanionLookup::NotVersioned);
    };
    let Ok(relative) = target.strip_prefix(&resolved_root) else {
        return Ok(CompanionLookup::NotVersioned);
    };
    let parts: Vec<&str> = relative
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    if parts.len() != 3 || parts[1] != host_platform() || parts[2] != "somewhere" {
        return Ok(CompanionLookup::NotVersioned);
    }
    let install_version = parts[0];
    let guest_platform = format!("linux-{guest_arch}");
    let mut source = resolved_root
        .join(install_version)
        .join(&guest_platform)
        .join("somewhere-guest");
    if !source.exists() {
        source = resolved_root
            .join(install_version)
            .join(&guest_platform)
            .join("somewhere");
    }
    let meta = std::fs::symlink_metadata(&source).map_err(|_| {
        format!("active Somewhere version {install_version} has no {guest_platform} companion")
    })?;
    if !meta.file_type().is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!(
            "active Somewhere guest companion {} must be a managed executable regular file",
            source.display()
        ));
    }
    Ok(CompanionLookup::Found {
        path: source,
        version: install_version.to_owned(),
    })
}

#[derive(Deserialize)]
struct GuestVersion {
    #[serde(default)]
    version: String,
}

/// Runs `Stage::Companion` against `machine` whose guest platform arch is `guest_arch` (`"amd64"` or `"arm64"`).
pub(crate) async fn run_companion(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
    guest_arch: &str,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    let arch = if guest_arch.is_empty() {
        "amd64"
    } else {
        guest_arch
    };
    let (source, expected_version) = match active_companion(&profile.home_dir, arch) {
        Ok(CompanionLookup::Found { path, version }) => (path, version),
        Ok(CompanionLookup::NotVersioned) => {
            result.insert(
                "companion".into(),
                json!("skipped: host Somewhere is not a versioned installation"),
            );
            return Ok(StageReport {
                stage: Stage::Companion,
                ran: true,
                result,
            });
        }
        Err(why) => {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: why,
            });
        }
    };
    let bytes = std::fs::read(&source).map_err(|e| ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: format!("read companion {}: {e}", source.display()),
    })?;
    verify_elf64_arch(&bytes, arch).map_err(|why| ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!(
            "companion {} failed ELF verification: {why}",
            source.display()
        ),
    })?;
    let bin_dir = format!("{}/.local/bin", profile.guest_home());
    let remote = format!("{bin_dir}/somewhere");
    let sw_link = format!("{bin_dir}/sw");
    guest_io::push_file(executor, op, &request.machine, &remote, 0o755, bytes, false).await?;
    guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec!["ln".into(), "-sfn".into(), "somewhere".into(), sw_link],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(15),
        "link sw companion alias",
    )
    .await?;
    let verify = guest_io::run_checked(
        executor,
        op,
        &request.machine,
        vec![remote, "version".into(), "-o".into(), "json".into()],
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(30),
        "verify installed Somewhere companion",
    )
    .await?;
    let reported = serde_json::from_slice::<GuestVersion>(&verify.stdout)
        .ok()
        .map(|v| v.version)
        .filter(|v| !v.is_empty())
        .unwrap_or(expected_version);
    result.insert("companion".into(), json!(format!("synced {reported}")));
    Ok(StageReport {
        stage: Stage::Companion,
        ran: true,
        result,
    })
}
