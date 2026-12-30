//! Safe Linux `/etc/somewhere/role` inspection and installation backed by [`sw_hostfile`].

/// Canonical host role marker path.
pub(crate) const MARKER_PATH: &str = "/etc/somewhere/role";

/// Inspects `/etc/somewhere/role` without creating any directories or files.
#[cfg(target_os = "linux")]
pub(crate) fn inspect_host_marker() -> anyhow::Result<bool> {
    canonical_host_marker(false)
}

/// Installs `/etc/somewhere/role` as `"host\n"` (requires root, idempotent on valid host marker).
#[cfg(target_os = "linux")]
pub(crate) fn install_host_marker() -> anyhow::Result<()> {
    if !rustix::process::geteuid().is_root() {
        anyhow::bail!("host role installation requires root");
    }
    let _ = canonical_host_marker(true)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inspect_host_marker() -> anyhow::Result<bool> {
    anyhow::bail!("the Forge host runtime requires Linux")
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install_host_marker() -> anyhow::Result<()> {
    anyhow::bail!("the Forge host runtime requires Linux")
}

#[cfg(target_os = "linux")]
fn canonical_host_marker(apply: bool) -> anyhow::Result<bool> {
    use rustix::fs::{Mode, OFlags, openat};

    let root = openat(
        rustix::fs::CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| anyhow::anyhow!("open root directory: {err}"))?;
    host_marker_at(&root, apply, Some(0))
}

/// Fixture-testable host role check/install rooted at an opened directory fd.
///
/// When `required_uid` is `Some(0)`, enforces root ownership of directories and
/// the marker file; unit tests may pass `Some(current_uid)` to exercise symlink,
/// hardlink, FIFO, mode, and guest/unknown marker refusals without root.
#[cfg(target_os = "linux")]
pub(crate) fn host_marker_at(
    root: &rustix::fd::OwnedFd,
    apply: bool,
    required_uid: Option<u32>,
) -> anyhow::Result<bool> {
    use std::ffi::OsStr;

    let Some(etc) =
        sw_hostfile::open_or_create_dir_nofollow(root, OsStr::new("etc"), required_uid, false)
            .map_err(anyhow::Error::from)?
    else {
        anyhow::bail!("role directory etc not found");
    };
    let Some(dir) = sw_hostfile::open_or_create_dir_nofollow(
        &etc,
        OsStr::new("somewhere"),
        required_uid,
        apply,
    )
    .map_err(anyhow::Error::from)?
    else {
        return Ok(false);
    };
    if check_role_file(&dir, apply, required_uid)? || !apply {
        return check_role_file(&dir, false, required_uid);
    }
    let tmp_name = format!(".role-{}", sw_machined_core::fs::random_hex_id());
    if sw_hostfile::publish_no_replace_at(&dir, OsStr::new("role"), &tmp_name, b"host\n", 0o644)? {
        return Ok(true);
    }
    if check_role_file(&dir, true, required_uid)? {
        Ok(true)
    } else {
        anyhow::bail!("publish host role without replacement: target appeared concurrently")
    }
}

#[cfg(target_os = "linux")]
fn check_role_file(
    directory: &rustix::fd::OwnedFd,
    durable: bool,
    required_uid: Option<u32>,
) -> anyhow::Result<bool> {
    let Some(data) = sw_hostfile::read_root_regular_at(
        directory,
        std::ffi::OsStr::new("role"),
        required_uid,
        0o644,
        16,
        durable,
    )?
    else {
        return Ok(false);
    };
    let text = std::str::from_utf8(&data)
        .map_err(|_| anyhow::anyhow!("refusing to replace a guest or unknown role marker"))?;
    if !text.trim().eq_ignore_ascii_case("host") {
        anyhow::bail!("refusing to replace a guest or unknown role marker");
    }
    Ok(true)
}
