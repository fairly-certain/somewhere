//! Linux Docker provider bundle preparation and verification beside the staged daemon.

use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::{ensure_dir, write_atomic};
use sw_client_cli_core::process::{CommandRunner, CommandSpec};
use sw_digest::{Bundle as BundleKind, digest};

use crate::layout::{MAX_STATE_FILE_BYTES, UpdaterClock, read_regular_nofollow_opt};
use crate::manifest::{MAX_BUNDLE_ARCHIVE_BYTES, is_valid_sha256_hex};
use crate::manifest_binary::file_sha256_and_size;
use crate::release_bundle_hello::{
    is_exec, is_prefixed_sha256, snapshot_bundle_dir, verify_bundle_dir_snapshot,
    verify_bundle_hello,
};

const DOCKER_PROVIDER_NAME: &str = "sw-kind-docker";
const BUNDLE_QUARANTINE_FILE: &str = ".quarantine.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineEntry {
    generation: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    crashes: i64,
    #[serde(default)]
    detail: String,
}

/// Prepares and verifies `<daemon_dir>/bundles/sw-kind-docker` from `<source_dir>/sw-kind-docker`.
///
/// Mirrors Go's `PrepareDockerBundle`: generates `manifest.json` and `schemas.json`, writes
/// `install.json`, checks `.quarantine.json`, runs a clean-env JSON-RPC `hello` handshake with
/// pre/post directory snapshot verification, and atomically commits the bundle directory.
pub fn prepare_docker_bundle(
    source_dir: &Path,
    daemon_dir: &Path,
    runner: &dyn CommandRunner,
    clock: &dyn UpdaterClock,
    require_confinement: bool,
) -> CliResult<()> {
    let source = source_dir.join(DOCKER_PROVIDER_NAME);
    let meta = match fs::symlink_metadata(&source) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("stat {}", source.display()),
            )
            .with_cause(e));
        }
    };
    if !meta.file_type().is_file() || !is_exec(&meta) {
        return Err(CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("{} is not a regular executable", source.display()),
        ));
    }

    let root = daemon_dir.join("bundles");
    ensure_dir(&root, 0o750)?;
    let root_meta = fs::symlink_metadata(&root).map_err(|e| {
        CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("stat release bundle root {}", root.display()),
        )
        .with_cause(e)
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("release bundle root {} is not a directory", root.display()),
        ));
    }

    let stage = tempfile::Builder::new()
        .prefix(".docker-")
        .tempdir_in(&root)
        .map_err(|e| {
            CliError::new("SW_UPDATE_BUNDLE_INVALID", "create docker bundle stage").with_cause(e)
        })?;
    let binary = stage.path().join(DOCKER_PROVIDER_NAME);
    let bin_bytes = fs::read(&source).map_err(|e| {
        CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("read {}", source.display()),
        )
        .with_cause(e)
    })?;
    write_atomic(&binary, &bin_bytes, 0o700, 0o750)?;
    drop(bin_bytes);

    run_docker_manifest(runner, clock, &binary, stage.path())?;
    for file in ["manifest.json", "schemas.json"] {
        let p = stage.path().join(file);
        let fi = fs::symlink_metadata(&p).map_err(|e| {
            CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("packaged Docker provider did not generate {file}"),
            )
            .with_cause(e)
        })?;
        if !fi.file_type().is_file() || fi.len() == 0 {
            return Err(CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("packaged Docker provider did not generate {file}"),
            ));
        }
    }

    let (exec_sha, _) = file_sha256_and_size(&binary)?;
    let manifest_bytes = read_regular_nofollow_opt(
        &stage.path().join("manifest.json"),
        MAX_BUNDLE_ARCHIVE_BYTES,
    )?
    .ok_or_else(|| {
        CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            "packaged Docker provider manifest.json missing",
        )
    })?;
    let manifest_text = std::str::from_utf8(&manifest_bytes).map_err(|e| {
        CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("Docker provider manifest.json is not valid UTF-8: {e}"),
        )
    })?;
    let manifest_digest = digest::<BundleKind>(manifest_text)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("digest packaged Docker provider manifest.json: {e}"),
            )
        })?
        .to_string();
    let gen_digest = bundle_generation_digest(&manifest_digest, &exec_sha)?;

    let install_json = format!(
        "{}\n",
        serde_json::json!({
            "executable": DOCKER_PROVIDER_NAME,
            "executable_sha256": exec_sha,
            "trust": "trusted",
        })
    );
    write_atomic(
        &stage.path().join("install.json"),
        install_json.as_bytes(),
        0o600,
        0o750,
    )?;

    let dest = root.join(DOCKER_PROVIDER_NAME);
    check_bundle_not_quarantined(&dest, &gen_digest)?;

    let pre_hashes = snapshot_bundle_dir(stage.path())?;
    verify_bundle_hello(
        runner,
        &binary,
        &manifest_bytes,
        &manifest_digest,
        require_confinement,
    )?;
    verify_bundle_dir_snapshot(stage.path(), &pre_hashes)?;

    let kept = stage.keep();
    if let Err(e) = rustix::fs::renameat(rustix::fs::CWD, &kept, rustix::fs::CWD, &dest) {
        let dest_ok = fs::symlink_metadata(&dest)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
        let check_res = if dest_ok {
            verify_reused_bundle_dir(&kept, &dest)
        } else {
            Err(CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!(
                    "commit docker bundle {}: {}",
                    dest.display(),
                    io::Error::from_raw_os_error(e.raw_os_error())
                ),
            ))
        };
        let _ = fs::remove_dir_all(&kept);
        return check_res;
    }
    Ok(())
}

fn verify_reused_bundle_dir(stage: &Path, dest: &Path) -> CliResult<()> {
    for file in [
        DOCKER_PROVIDER_NAME,
        "install.json",
        "manifest.json",
        "schemas.json",
    ] {
        let (want, _) = file_sha256_and_size(&stage.join(file))?;
        let p = dest.join(file);
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("installed Docker provider {file} is missing"),
            )
            .with_cause(e)
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("installed Docker provider {file} is not a regular file"),
            ));
        }
        let (got, _) = file_sha256_and_size(&p)?;
        if got != want {
            return Err(CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("installed Docker provider {file} differs from offered release"),
            ));
        }
    }
    Ok(())
}

fn run_docker_manifest(
    runner: &dyn CommandRunner,
    clock: &dyn UpdaterClock,
    binary: &Path,
    dir: &Path,
) -> CliResult<()> {
    let spec = CommandSpec::new(binary.display().to_string())
        .arg("manifest")
        .arg(dir);
    for retry in 0..=5 {
        match runner.run(&spec) {
            Ok(res) if res.success => return Ok(()),
            Ok(res) => {
                let stderr = String::from_utf8_lossy(&res.stderr);
                let busy = stderr.to_ascii_lowercase().contains("text file busy");
                if !busy || retry == 5 {
                    return Err(CliError::new(
                        "SW_UPDATE_BUNDLE_INVALID",
                        format!("prepare Docker provider manifest failed: {}", stderr.trim()),
                    ));
                }
            }
            Err(e) => {
                let busy = e
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("text file busy");
                if !busy || retry == 5 {
                    return Err(e);
                }
            }
        }
        clock.sleep_ms(10);
    }
    Ok(())
}

fn bundle_generation_digest(manifest_digest: &str, exec_sha256: &str) -> CliResult<String> {
    if !is_prefixed_sha256(manifest_digest) {
        return Err(CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("invalid manifest digest {manifest_digest:?}"),
        ));
    }
    let exe_hex = exec_sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(exec_sha256.trim())
        .to_ascii_lowercase();
    if !is_valid_sha256_hex(&exe_hex) {
        return Err(CliError::new(
            "SW_UPDATE_BUNDLE_INVALID",
            format!("invalid executable sha256 {exec_sha256:?}"),
        ));
    }
    let payload = serde_json::json!({
        "manifest": manifest_digest,
        "executable": exe_hex,
    })
    .to_string();
    digest::<BundleKind>(&payload)
        .map(|d| d.to_string())
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_BUNDLE_INVALID",
                format!("compute docker bundle generation digest: {e}"),
            )
        })
}

fn check_bundle_not_quarantined(bundle_root: &Path, generation: &str) -> CliResult<()> {
    let gen_hex = generation
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(generation.trim())
        .to_ascii_lowercase();
    if !is_valid_sha256_hex(&gen_hex) {
        return Err(CliError::new(
            "SW_BUNDLE_QUARANTINED",
            format!("invalid generation digest {generation:?}"),
        ));
    }
    let want = format!("sha256:{gen_hex}");
    match fs::symlink_metadata(bundle_root) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(CliError::new(
                "SW_BUNDLE_QUARANTINED",
                format!(
                    "refusing symlink or non-directory bundle root {}",
                    bundle_root.display()
                ),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::new(
                "SW_BUNDLE_QUARANTINED",
                format!("stat bundle root {}", bundle_root.display()),
            )
            .with_cause(e));
        }
    }
    let q_path = bundle_root.join(BUNDLE_QUARANTINE_FILE);
    let Some(data) = read_regular_nofollow_opt(&q_path, MAX_STATE_FILE_BYTES).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_QUARANTINED",
            format!("cannot read {}: {e}", q_path.display()),
        )
    })?
    else {
        return Ok(());
    };
    let entries: Vec<QuarantineEntry> = serde_json::from_slice(&data).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_QUARANTINED",
            format!("malformed {}: {e}", q_path.display()),
        )
    })?;
    for entry in entries {
        if !is_prefixed_sha256(&entry.generation) {
            return Err(CliError::new(
                "SW_BUNDLE_QUARANTINED",
                format!("invalid quarantined generation {:?}", entry.generation),
            ));
        }
        if entry.generation == want {
            return Err(CliError::new(
                "SW_BUNDLE_QUARANTINED",
                format!(
                    "bundle generation {want} is quarantined (reason={}, crashes={}): {}",
                    entry.reason, entry.crashes, entry.detail
                ),
            ));
        }
    }
    Ok(())
}
