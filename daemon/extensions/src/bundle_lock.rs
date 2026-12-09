//! Cross-process advisory bundle directory lock shared between Rust `swd` upgrades and Go `sw`
//! offline publishers (`<bundle_root>/.lock`), plus read-only payload mode verification.

use std::path::Path;

/// Acquires an exclusive cross-process OS advisory flock on `<bundle_root>/.lock`,
/// synchronizing online Rust upgrades and offline Go CLI publishes on the same inode.
#[allow(clippy::disallowed_methods)]
pub(crate) fn lock_bundle_dir(bundle_root: &Path) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(bundle_root)?;
    let lock_path = bundle_root.join(".lock");
    if std::fs::symlink_metadata(&lock_path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlink lock file {}", lock_path.display()),
        ));
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

/// Applies read-only committed payload permissions (`0o555` executable, `0o444` data).
pub(crate) fn set_payload_readonly(path: &Path, executable: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o555 } else { 0o444 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Enforces read-only permissions in-place on an unchanged verified target generation.
pub(crate) fn enforce_target_readonly(exe: &Path, metadata: &[std::path::PathBuf]) -> bool {
    set_payload_readonly(exe, true).is_ok()
        && metadata
            .iter()
            .all(|p| set_payload_readonly(p, false).is_ok())
}

/// Computes a deterministic SHA-256 fingerprint over all mutable/reinstallable inputs of `inst`
/// (including the actual on-disk executable bytes, trust, signer, conformance, `allowed_signers`
/// contents, and effective settings) so repairs to the executable or `allowed_signers` reset
/// deterministic suppression.
pub(crate) fn input_revision(
    inst: &crate::installed::Installed,
    settings: Option<&serde_json::Value>,
    config_dir: &Path,
) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(inst.generation.to_string().as_bytes());
    hasher.update(b"\0");
    match std::fs::read(&inst.executable) {
        Ok(bytes) => hasher.update(crate::upgrade_stage::sha256_hex(&bytes).as_bytes()),
        Err(_) => hasher.update(b"missing"),
    }
    hasher.update(b"\0");
    hasher.update(format!("{:?}", inst.trust).as_bytes());
    hasher.update(b"\0");
    if let Some(signer) = &inst.signer {
        hasher.update(signer.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(conf) = &inst.conformance {
        hasher.update(conf.as_bytes());
    }
    hasher.update(b"\0");
    let signers_path = crate::signature::signers_path(config_dir);
    match std::fs::read(&signers_path) {
        Ok(bytes) => hasher.update(crate::upgrade_stage::sha256_hex(&bytes).as_bytes()),
        Err(_) => hasher.update(b"no-signers"),
    }
    hasher.update(b"\0");
    if let Some(val) = settings
        && let Ok(text) = serde_json::to_string(val)
    {
        hasher.update(text.as_bytes());
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Checks read-only whether `bundle_dir` has any interrupted `.<hex>.tmp*` or `.<hex>.old*`
/// entries that require recovery mutation.
fn has_interrupted_generations(bundle_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(bundle_dir) else {
        return false;
    };
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix('.')
            && let Some((stem, suffix)) = rest.split_once('.')
            && crate::installed::is_digest_dir_name(stem)
            && (suffix == "tmp"
                || suffix.starts_with("tmp.")
                || suffix == "old"
                || suffix.starts_with("old."))
        {
            return true;
        }
    }
    false
}

/// Runs boot-time interrupted-generation recovery ONLY while holding `<bundle_dir>/.lock`.
/// Never mutates on disk if lock acquisition fails; returns `Ok(())` without locking when no
/// interrupted `.tmp`/`.old` artifacts exist (e.g. read-only bundle directories).
pub(crate) fn locked_recover_generations(bundle_dir: &Path) -> Result<(), String> {
    if !has_interrupted_generations(bundle_dir) {
        return Ok(());
    }
    let _lock = lock_bundle_dir(bundle_dir).map_err(|e| e.to_string())?;
    crate::installed::recover_interrupted_generations(bundle_dir);
    Ok(())
}

/// Returns whether `inst.executable` currently exists on disk and its SHA-256 matches
/// `inst.executable_sha256`.
pub(crate) fn actual_executable_matches(inst: &crate::installed::Installed) -> bool {
    std::fs::symlink_metadata(&inst.executable)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        && std::fs::read(&inst.executable)
            .is_ok_and(|bytes| crate::upgrade_stage::sha256_hex(&bytes) == inst.executable_sha256)
}

/// Whether `reason` is an unchanged deterministic refusal that must consume ZERO periodic
/// retry budget unless the underlying bundle inputs changed.
pub(crate) fn is_deterministic_refusal(reason: &str) -> bool {
    matches!(
        reason,
        "SW_EXTENSION_DIGEST"
            | "SW_EXTENSION_SIGNATURE"
            | "SW_MANIFEST_UNTRUSTED"
            | "SW_CONFIG_VALIDATION_FAILED"
            | "SW_EXTENSION_INSTALL"
    )
}

/// Resolves `<bundle_dir>`'s active generation or returns an error when `.current` exists on
/// disk and is unreadable/invalid/dangling, OR when digest subdirs exist with no `.current`
/// and no legacy flat `manifest.json`.
pub(crate) fn checked_current_dir(bundle_dir: &Path) -> Result<Option<std::path::PathBuf>, String> {
    let cur = crate::installed::current_dir(bundle_dir);
    let ptr = bundle_dir.join(crate::installed::CURRENT);
    if cur.is_none() && std::fs::symlink_metadata(&ptr).is_ok() {
        return Err(format!(
            "existing {} pointer is unreadable or invalid; refusing to overwrite",
            ptr.display()
        ));
    }
    if cur.is_none()
        && !bundle_dir.join(crate::installed::MANIFEST).is_file()
        && !crate::installed::digest_subdirs(bundle_dir).is_empty()
    {
        return Err(format!(
            "{} has content-addressed generations but is missing {}",
            bundle_dir.display(),
            crate::installed::CURRENT
        ));
    }
    Ok(cur)
}

/// Acquires the exclusive `<bundle_dir>/.lock` cross-process advisory flock and validates
/// `.current` while holding it, so the caller holds one lock across read, staging, commit,
/// and rollback cleanup.
pub(crate) fn lock_and_check_current(
    bundle_dir: &Path,
) -> Result<(std::fs::File, Option<std::path::PathBuf>), String> {
    let lock =
        lock_bundle_dir(bundle_dir).map_err(|e| format!("lock {}: {e}", bundle_dir.display()))?;
    let cur = checked_current_dir(bundle_dir)?;
    Ok((lock, cur))
}

/// Removes ONLY regular non-symlink payload files positively identified as belonging to the
/// outgoing legacy flat install (never deleting unrelated operator files, symlinks, or dirs).
pub(crate) fn clean_outgoing_flat_root(bundle_root: &Path) {
    let mut allow: Vec<String> = vec![
        crate::installed::MANIFEST.into(),
        crate::installed::SCHEMAS.into(),
        crate::installed::INSTALL.into(),
        crate::signature::SIGNATURE.into(),
        crate::class::CONFORMANCE.into(),
        crate::signature::CONFORMANCE_SIGNATURE.into(),
        crate::class::CLASS.into(),
    ];
    if let Ok(raw) = std::fs::read_to_string(bundle_root.join(crate::installed::INSTALL))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(exe) = val.get("executable").and_then(serde_json::Value::as_str)
        && !exe.is_empty()
        && !exe.starts_with('.')
        && !exe.contains(['/', '\\'])
    {
        allow.push(exe.to_owned());
    }
    for name in allow {
        let path = bundle_root.join(&name);
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Returns whether an outgoing active bundle directory is intact enough to back up over `.previous`
/// (valid `installed::read`, matching regular executable sha256, and non-empty regular `bundle.sig`
/// when signatures are required). Prevents a damaged active generation from clobbering `.previous`.
pub(crate) fn active_payload_intact(
    dir: &Path,
    expected: &crate::installed::Installed,
    require_sig: bool,
) -> bool {
    let Ok(re_read) = crate::installed::read(dir) else {
        return false;
    };
    if re_read.generation != expected.generation || !actual_executable_matches(&re_read) {
        return false;
    }
    if require_sig {
        let sig_path = dir.join(crate::signature::SIGNATURE);
        let sig_ok = std::fs::symlink_metadata(&sig_path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
            && std::fs::read_to_string(&sig_path).is_ok_and(|s| !s.trim().is_empty());
        if !sig_ok {
            return false;
        }
    }
    true
}

/// Retains an outgoing legacy flat-root generation in `<bundle_dir>/<old_hex>/` before flat
/// cleanup removes top-level files, so sibling Contexts pinned to the old generation survive restart.
pub(crate) fn retain_outgoing_flat_generation(
    bundle_dir: &Path,
    prev_src: &Path,
    cur_inst: &crate::installed::Installed,
    target_hex: &str,
) -> Result<(), sw_kernel::EffectError> {
    if prev_src != bundle_dir {
        return Ok(());
    }
    let old_hex = crate::installed::digest_dir_name(&cur_inst.generation);
    if old_hex == target_hex {
        return Ok(());
    }
    let old_gen_dir = bundle_dir.join(&old_hex);
    if old_gen_dir.join(crate::installed::MANIFEST).is_file() {
        return Ok(());
    }
    let old_gen_tmp = bundle_dir.join(format!(".{old_hex}.tmp"));
    crate::upgrade_stage::remove_entry_any(&old_gen_tmp);
    crate::upgrade_stage::copy_dir_filtered(
        prev_src,
        &old_gen_tmp,
        true,
        true,
        cur_inst.executable.file_name(),
    )?;
    if let Err(err) =
        crate::upgrade_stage::rename_dir(&old_gen_tmp, &old_gen_dir, "retain flat generation")
    {
        crate::upgrade_stage::remove_entry_any(&old_gen_tmp);
        return Err(err);
    }
    Ok(())
}

/// Stages `.previous.next` (and retains an outgoing flat-root generation dir) when upgrading
/// from an intact different generation; returns `(staged_backup, previous_preserved)`.
pub(crate) fn stage_upgrade_backup(
    bundle_dir: &Path,
    previous_dir: &Path,
    prev_next: &Path,
    current_dir: Option<&Path>,
    current_installed: Option<&crate::installed::Installed>,
    staged_installed: &crate::installed::Installed,
    target_hex: &str,
) -> Result<(bool, bool), sw_kernel::EffectError> {
    let same_gen = current_installed.is_some_and(|c| c.generation == staged_installed.generation);
    let intact = current_dir.is_some_and(|src| {
        current_installed.is_some_and(|c| {
            let require_sig = c.signer.is_some() || c.trust == crate::installed::Trust::Untrusted;
            active_payload_intact(src, c, require_sig)
        })
    });
    if let Some(prev_src) = current_dir
        && !same_gen
        && intact
    {
        crate::upgrade_stage::remove_entry_any(prev_next);
        let skip_digest_dirs = prev_src == bundle_dir;
        let preserve_exe = current_installed.and_then(|i| i.executable.file_name());
        crate::upgrade_stage::copy_dir_filtered(
            prev_src,
            prev_next,
            true,
            skip_digest_dirs,
            preserve_exe,
        )?;
        if let Some(cur_inst) = current_installed {
            retain_outgoing_flat_generation(bundle_dir, prev_src, cur_inst, target_hex)?;
        }
        return Ok((true, true));
    }
    let kept = std::fs::symlink_metadata(previous_dir)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        && crate::installed::read(previous_dir)
            .is_ok_and(|prev| prev.generation != staged_installed.generation);
    Ok((false, kept))
}

/// Recovers any content-addressed generation directory stashed at `.<digest>.old` (and removes
/// leftover `.<digest>.tmp` staging directories) using `.current` and full metadata verification.
pub fn recover_interrupted_generations(bundle_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(bundle_dir) else {
        return;
    };
    let active_dir = crate::installed::resolve_current_pointer_dir(bundle_dir);
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some((stem, suffix)) = name_str.strip_prefix('.').and_then(|r| r.split_once('.'))
        else {
            continue;
        };
        if !crate::installed::is_digest_dir_name(stem) {
            continue;
        }
        if suffix == "tmp" || suffix.starts_with("tmp.") {
            crate::upgrade_stage::remove_entry_any(&entry.path());
            continue;
        }
        if !(suffix == "old" || suffix.starts_with("old.")) {
            continue;
        }
        let stashed = entry.path();
        let dest = bundle_dir.join(stem);
        match std::fs::symlink_metadata(&dest) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let _ =
                    crate::upgrade_stage::rename_dir(&stashed, &dest, "recover stashed generation");
            }
            Ok(_) => {
                let is_active = active_dir
                    .as_ref()
                    .zip(std::fs::canonicalize(&dest).ok())
                    .is_some_and(|(a, d)| *a == d);
                let stashed_is_dir = std::fs::symlink_metadata(&stashed)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
                let dest_intact = crate::installed::generation_dir_intact(&dest);
                if (is_active && dest_intact)
                    || (dest_intact
                        && (!stashed_is_dir || !stashed.join(crate::installed::MANIFEST).is_file()))
                {
                    crate::upgrade_stage::remove_entry_any(&stashed);
                } else {
                    crate::upgrade_stage::remove_entry_any(&dest);
                    let _ = crate::upgrade_stage::rename_dir(
                        &stashed,
                        &dest,
                        "recover stashed generation",
                    );
                }
            }
            Err(_) => {}
        }
    }
}
