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
/// (including the actual on-disk executable bytes, trust, signer, conformance, and effective
/// settings) so same-digest repairs are distinguished from unchanged tampered binaries.
pub(crate) fn input_revision(
    inst: &crate::installed::Installed,
    settings: Option<&serde_json::Value>,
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

/// Runs boot-time interrupted-generation recovery while holding `<bundle_dir>/.lock` when writable.
pub(crate) fn locked_recover_generations(bundle_dir: &Path) {
    let _lock = lock_bundle_dir(bundle_dir).ok();
    crate::installed::recover_interrupted_generations(bundle_dir);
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
