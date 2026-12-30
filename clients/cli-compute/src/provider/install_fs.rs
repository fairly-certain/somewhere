//! Filesystem rotation and signature verification helpers for `sw provider install` / `update`.

use std::path::{Path, PathBuf};

use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::{rename_atomic, write_atomic};
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::random_hex_nonce;
use crate::provider::sign::{
    BUNDLE_NAMESPACE, BUNDLE_SIGNATURE, BUNDLE_SIGNERS, bundle_signer_principals, bundle_statement,
    config_dir_of, read_signers,
};

pub(crate) const BUNDLE_CURRENT_FILE: &str = ".current";
const BUNDLE_PREVIOUS_DIR: &str = ".previous";
const BUNDLE_PREVIOUS_NEXT: &str = ".previous.next";
const BUNDLE_PREVIOUS_OLD: &str = ".previous.old";

pub(crate) fn bundles_root(ctx: &CliCtx<'_>) -> PathBuf {
    ctx.daemon
        .store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("bundles"))
        .unwrap_or_else(|| ctx.daemon.state_dir.join("bundles"))
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn verify_bytes_signature(
    ctx: &CliCtx<'_>,
    payload: &[u8],
    sig_bytes: &[u8],
    label: &str,
) -> CliResult<String> {
    let signers_path = config_dir_of(ctx).join(BUNDLE_SIGNERS);
    let lines = read_signers(&signers_path)?;
    let principals = bundle_signer_principals(&lines);
    if principals.is_empty() {
        return Err(CliError::new(
            "SW_EXTENSION_SIGNATURE",
            format!(
                "no trusted signer for namespace {BUNDLE_NAMESPACE} found in {}; add one with sw provider signer add",
                signers_path.display()
            ),
        ));
    }
    let work =
        TempDirGuard(std::env::temp_dir().join(format!("sw-verify-{}", random_hex_nonce(16))));
    let tmp_sig = work.0.join(BUNDLE_SIGNATURE);
    write_atomic(&tmp_sig, sig_bytes, 0o600, 0o700)?;

    let mut last_err = String::new();
    for principal in principals {
        let spec = CommandSpec::new("ssh-keygen")
            .args(["-q", "-Y", "verify", "-f"])
            .arg(signers_path.as_os_str())
            .args(["-I", &principal, "-n", BUNDLE_NAMESPACE, "-s"])
            .arg(tmp_sig.as_os_str())
            .stdin(payload.to_vec());
        let out = ctx.runner.run(&spec)?;
        if out.success {
            return Ok(principal);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.trim().is_empty() {
            last_err = stderr.trim().to_owned();
        }
    }
    Err(CliError::new(
        "SW_EXTENSION_SIGNATURE",
        if last_err.is_empty() {
            format!(
                "{label} did not verify against any signer in {}",
                signers_path.display()
            )
        } else {
            format!("{label} verification failed: {last_err}")
        },
    ))
}

pub(crate) fn verify_bundle_signature(
    ctx: &CliCtx<'_>,
    source_dir: &Path,
    manifest_text: &str,
    schemas_text: &str,
    exe_sha: &str,
) -> CliResult<String> {
    let sig_path = source_dir.join(BUNDLE_SIGNATURE);
    let sig_bytes = std::fs::read(&sig_path).map_err(|e| {
        CliError::new(
            "SW_EXTENSION_SIGNATURE",
            format!(
                "untrusted bundle {} is missing readable {BUNDLE_SIGNATURE}: {e}",
                source_dir.display()
            ),
        )
    })?;
    let statement = bundle_statement(manifest_text, schemas_text, exe_sha)?;
    verify_bytes_signature(
        ctx,
        &statement,
        &sig_bytes,
        &format!("bundle signature {}", sig_path.display()),
    )
}

pub(crate) fn read_current_target(bundle_dir: &Path) -> Option<(String, PathBuf)> {
    let ptr = bundle_dir.join(BUNDLE_CURRENT_FILE);
    let meta = std::fs::symlink_metadata(&ptr).ok()?;
    let name = if meta.file_type().is_symlink() {
        let target = std::fs::read_link(&ptr).ok()?;
        let name = target.file_name()?.to_str()?.to_owned();
        if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
            return None;
        }
        name
    } else if meta.is_file() {
        let raw = std::fs::read_to_string(&ptr).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains(['/', '\\']) || trimmed == "." || trimmed == ".."
        {
            return None;
        }
        trimmed.to_owned()
    } else {
        return None;
    };
    let dir = bundle_dir.join(&name);
    std::fs::symlink_metadata(&dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        .then_some((name, dir))
}

fn remove_entry_any(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        let _ = std::fs::remove_dir_all(path);
    } else {
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn copy_generation_dir_files(src_dir: &Path, dst_dir: &Path) -> CliResult<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(dst_dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!("create {}: {e}", dst_dir.display()),
        )
    })?;
    let entries = std::fs::read_dir(src_dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!("read {}: {e}", src_dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_BUNDLE_INSTALL_FAILED",
                format!("read entry in {}: {e}", src_dir.display()),
            )
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| {
            CliError::new(
                "SW_BUNDLE_INSTALL_FAILED",
                format!("stat {}: {e}", path.display()),
            )
        })?;
        if !meta.file_type().is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            CliError::new(
                "SW_BUNDLE_INSTALL_FAILED",
                format!("read {}: {e}", path.display()),
            )
        })?;
        let mode = meta.permissions().mode() & 0o777;
        let file_mode = if mode & 0o111 != 0 { 0o700 } else { 0o600 };
        write_atomic(&dst_dir.join(entry.file_name()), &bytes, file_mode, 0o750)?;
    }
    Ok(())
}

/// Atomically rotates `bundle_dir/.previous` to hold a full directory copy of `prev_dir`.
pub(crate) fn rotate_previous_dir(bundle_dir: &Path, prev_dir: &Path) -> CliResult<()> {
    let previous = bundle_dir.join(BUNDLE_PREVIOUS_DIR);
    let prev_next = bundle_dir.join(BUNDLE_PREVIOUS_NEXT);
    let prev_old = bundle_dir.join(BUNDLE_PREVIOUS_OLD);
    remove_entry_any(&prev_next);
    if let Err(err) = copy_generation_dir_files(prev_dir, &prev_next) {
        remove_entry_any(&prev_next);
        return Err(err);
    }
    remove_entry_any(&prev_old);
    let had_prev = std::fs::symlink_metadata(&previous).is_ok();
    if had_prev {
        rename_atomic(&previous, &prev_old).map_err(|e| {
            remove_entry_any(&prev_next);
            CliError::new(
                "SW_BUNDLE_INSTALL_FAILED",
                format!("stash {}: {}", previous.display(), e.message),
            )
        })?;
    }
    if let Err(e) = rename_atomic(&prev_next, &previous) {
        if had_prev {
            let _ = rename_atomic(&prev_old, &previous);
        }
        remove_entry_any(&prev_next);
        return Err(CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!("rotate {}: {}", previous.display(), e.message),
        ));
    }
    if had_prev {
        remove_entry_any(&prev_old);
    }
    Ok(())
}
