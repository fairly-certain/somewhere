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

/// Resolves `<bundle_dir>`'s active generation or returns an error when `.current` exists on
/// disk but is unreadable, corrupt, dangling, or escapes `bundle_dir`.
pub(crate) fn checked_current_dir(bundle_dir: &Path) -> Result<Option<std::path::PathBuf>, String> {
    let cur = crate::installed::current_dir(bundle_dir);
    let ptr = bundle_dir.join(crate::installed::CURRENT);
    if cur.is_none() && std::fs::symlink_metadata(&ptr).is_ok() {
        return Err(format!(
            "existing {} pointer is unreadable or invalid; refusing to overwrite",
            ptr.display()
        ));
    }
    Ok(cur)
}
