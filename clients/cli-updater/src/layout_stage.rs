//! Release staging, atomic commit, and complete reuse verification (including detached signatures).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::{ensure_dir, write_atomic};

use crate::layout::{MAX_STATE_FILE_BYTES, read_regular_nofollow_opt, releases_dir};
use crate::manifest::{
    MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME, MAX_MANIFEST_BYTES, ReleaseManifest,
};
use crate::manifest_verify::{file_sha256_and_size, sha256_bytes_hex};

/// Stages and commits an immutable release directory under `<root>/releases/<dir_name>/`.
/// If already present and matching manifest/sig/component inventory, reuses it idempotently.
pub fn stage_and_commit_release(
    root: &Path,
    dir_name: &str,
    canonical_manifest: &[u8],
    sig_bytes: &[u8],
    manifest: &ReleaseManifest,
    source_dir: &Path,
) -> CliResult<PathBuf> {
    let releases = releases_dir(root);
    ensure_dir(&releases, 0o755)?;
    let dest = releases.join(dir_name);
    if fs::symlink_metadata(&dest).is_ok() {
        verify_staged_dir(
            root,
            dir_name,
            &dest,
            canonical_manifest,
            sig_bytes,
            manifest,
        )?;
        return Ok(dest);
    }
    let tmp = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(&releases)
        .map_err(|e| {
            CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot create stage directory").with_cause(e)
        })?;
    let tmp_path = tmp.path();
    write_atomic(
        &tmp_path.join(MANIFEST_FILENAME),
        canonical_manifest,
        0o644,
        0o755,
    )?;
    if !sig_bytes.is_empty() {
        write_atomic(
            &tmp_path.join(MANIFEST_SIGNATURE_FILENAME),
            sig_bytes,
            0o644,
            0o755,
        )?;
    }
    for (platform, plat) in &manifest.platforms {
        let plat_dir = tmp_path.join(platform);
        ensure_dir(&plat_dir, 0o755)?;
        for (name, comp) in &plat.components {
            let src = source_dir.join(platform).join(name);
            let dst = plat_dir.join(name);
            copy_verified_file(&src, &dst, &comp.binary_sha256, comp.size, 0o755)?;
        }
    }
    let kept = tmp.keep();
    if let Err(e) = rustix::fs::renameat(rustix::fs::CWD, &kept, rustix::fs::CWD, &dest) {
        let _ = fs::remove_dir_all(&kept);
        if fs::symlink_metadata(&dest).is_ok() {
            verify_staged_dir(
                root,
                dir_name,
                &dest,
                canonical_manifest,
                sig_bytes,
                manifest,
            )?;
            return Ok(dest);
        }
        return Err(CliError::new(
            "SW_UPDATE_INSTALL_FAILED",
            format!("cannot commit staged release {}", dest.display()),
        )
        .with_cause(io::Error::from_raw_os_error(e.raw_os_error())));
    }
    Ok(dest)
}

/// Verifies that an existing release directory is a real managed directory holding the exact
/// expected manifest, detached signature (presence + bytes), and regular executable components.
pub(crate) fn verify_staged_dir(
    root: &Path,
    dir_name: &str,
    dir: &Path,
    expected_canonical: &[u8],
    expected_sig: &[u8],
    manifest: &ReleaseManifest,
) -> CliResult<()> {
    let dir_meta = fs::symlink_metadata(dir).map_err(|e| {
        CliError::new(
            "SW_UPDATE_INSTALLED_MISMATCH",
            "cannot stat existing release",
        )
        .with_cause(e)
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            "refusing to reuse symlink or non-directory release path",
        ));
    }
    let real_root = fs::canonicalize(root).map_err(|e| {
        CliError::new("SW_UPDATE_COLLISION", "cannot resolve install root").with_cause(e)
    })?;
    let real_dir = fs::canonicalize(dir).map_err(|e| {
        CliError::new("SW_UPDATE_COLLISION", "cannot resolve release directory").with_cause(e)
    })?;
    if real_dir != real_root.join("releases").join(dir_name) {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            "existing release directory resolves outside managed releases/",
        ));
    }
    let existing = read_regular_nofollow_opt(&dir.join(MANIFEST_FILENAME), MAX_MANIFEST_BYTES)?
        .ok_or_else(|| {
            CliError::new(
                "SW_UPDATE_INSTALLED_MISMATCH",
                "existing release directory is missing release-manifest.json",
            )
        })?;
    if existing != expected_canonical {
        return Err(CliError::new(
            "SW_UPDATE_INSTALLED_MISMATCH",
            format!(
                "existing release {} holds a different manifest",
                dir.display()
            ),
        ));
    }
    let sig_path = dir.join(MANIFEST_SIGNATURE_FILENAME);
    if !expected_sig.is_empty() {
        let existing_sig =
            read_regular_nofollow_opt(&sig_path, MAX_STATE_FILE_BYTES)?.ok_or_else(|| {
                CliError::new(
                    "SW_UPDATE_SIGNATURE_MISSING",
                    "existing release directory is missing release-manifest.sig",
                )
            })?;
        if existing_sig != expected_sig {
            return Err(CliError::new(
                "SW_UPDATE_INSTALLED_MISMATCH",
                format!(
                    "existing release {} holds a different signature",
                    dir.display()
                ),
            ));
        }
    } else if fs::symlink_metadata(&sig_path).is_ok() {
        return Err(CliError::new(
            "SW_UPDATE_INSTALLED_MISMATCH",
            "existing release unexpectedly contains release-manifest.sig",
        ));
    }
    for (platform, plat) in &manifest.platforms {
        for (name, comp) in &plat.components {
            let path = dir.join(platform).join(name);
            let meta = fs::symlink_metadata(&path).map_err(|e| {
                CliError::new(
                    "SW_UPDATE_INSTALLED_MISMATCH",
                    format!("missing staged component {platform}/{name}"),
                )
                .with_cause(e)
            })?;
            #[cfg(unix)]
            let exec_ok = {
                use std::os::unix::fs::PermissionsExt as _;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let exec_ok = true;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() || !exec_ok {
                return Err(CliError::new(
                    "SW_UPDATE_COLLISION",
                    format!("staged component {platform}/{name} is not a regular executable"),
                ));
            }
            let (sha, size) = file_sha256_and_size(&path)?;
            if sha != comp.binary_sha256 || size != comp.size {
                return Err(CliError::new(
                    "SW_UPDATE_CHECKSUM_MISMATCH",
                    format!("staged component {platform}/{name} failed digest verification"),
                ));
            }
        }
    }
    Ok(())
}

fn copy_verified_file(
    src: &Path,
    dst: &Path,
    want_sha256: &str,
    want_size: i64,
    mode: u32,
) -> CliResult<()> {
    let bytes = fs::read(src).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ASSET_MISSING",
            format!("cannot read component {}", src.display()),
        )
        .with_cause(e)
    })?;
    let got_size = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    let got_sha = sha256_bytes_hex(&bytes);
    if got_size != want_size || got_sha != want_sha256 {
        return Err(CliError::new(
            "SW_UPDATE_CHECKSUM_MISMATCH",
            format!("component {} failed digest verification", src.display()),
        ));
    }
    write_atomic(dst, &bytes, mode, 0o755)
}
