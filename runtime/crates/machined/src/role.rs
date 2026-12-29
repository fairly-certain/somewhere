//! Safe Linux `/etc/somewhere/role` inspection and installation.
//!
//! Mirrors `clients/cli/pkg/role/host_linux.go` with `O_NOFOLLOW`, root ownership
//! verification, mode `0644`, single-link regular-file check, `"host\n"` content
//! check, and atomic non-replacing publication.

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
    let etc = open_role_directory(root, "etc", false, required_uid)?;
    let dir = match open_role_directory(&etc, "somewhere", apply, required_uid) {
        Ok(fd) => fd,
        Err(err) if !apply && err.downcast_ref::<RoleNotFound>().is_some() => return Ok(false),
        Err(err) => return Err(err),
    };
    let present = inspect_role_file(&dir, apply, required_uid)?;
    if present || !apply {
        return Ok(present);
    }
    publish_host_marker(&dir, required_uid)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct RoleNotFound;

#[cfg(target_os = "linux")]
impl std::fmt::Display for RoleNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("role directory not found")
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for RoleNotFound {}

#[cfg(target_os = "linux")]
fn open_role_directory(
    parent: &rustix::fd::OwnedFd,
    name: &str,
    create: bool,
    required_uid: Option<u32>,
) -> anyhow::Result<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat};
    use rustix::io::Errno;

    let mut created = false;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if !create => return Err(anyhow::Error::new(RoleNotFound)),
        Err(Errno::NOENT) => {
            match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
                Ok(()) => created = true,
                Err(Errno::EXIST) => {}
                Err(err) => {
                    anyhow::bail!("create role directory {name}: {err}");
                }
            }
            openat(parent, name, flags, Mode::empty()).map_err(|err| {
                anyhow::anyhow!("open role directory {name} without redirection: {err}")
            })?
        }
        Err(err) => {
            anyhow::bail!("open role directory {name} without redirection: {err}");
        }
    };
    let info = fstat(&fd).map_err(|err| anyhow::anyhow!("stat role directory {name}: {err}"))?;
    if let Some(uid) = required_uid
        && info.st_uid != uid
    {
        anyhow::bail!(
            "role directory {name} must be root-owned and not writable by other accounts"
        );
    }
    if info.st_mode & 0o022 != 0 {
        anyhow::bail!(
            "role directory {name} must be root-owned and not writable by other accounts"
        );
    }
    if created {
        fchmod(&fd, Mode::from_raw_mode(0o755))
            .map_err(|err| anyhow::anyhow!("chmod role directory {name}: {err}"))?;
        fsync(parent)
            .map_err(|err| anyhow::anyhow!("sync parent of role directory {name}: {err}"))?;
    } else if info.st_mode & 0o111 != 0o111 {
        anyhow::bail!("role directory {name} must permit public traversal");
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn inspect_role_file(
    directory: &rustix::fd::OwnedFd,
    durable: bool,
    required_uid: Option<u32>,
) -> anyhow::Result<bool> {
    use std::io::Read as _;

    use rustix::fs::{Mode, OFlags, fstat, fsync, openat};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(directory, "role", flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(false),
        Err(err) => anyhow::bail!("inspect host role without redirection: {err}"),
    };
    let info = fstat(&fd).map_err(|err| anyhow::anyhow!("stat host role marker: {err}"))?;
    let is_regular = (info.st_mode & rustix::fs::FileType::RegularFile.as_raw_mode())
        == rustix::fs::FileType::RegularFile.as_raw_mode()
        && rustix::fs::FileType::from_raw_mode(info.st_mode) == rustix::fs::FileType::RegularFile;
    let uid_ok = required_uid.is_none_or(|uid| info.st_uid == uid);
    if !is_regular
        || !uid_ok
        || (info.st_mode & 0o7777) != 0o644
        || info.st_nlink != 1
        || info.st_size > 16
    {
        anyhow::bail!("host role marker must be a single regular root-owned file with mode 0644");
    }
    let file = std::fs::File::from(fd);
    let mut data = Vec::new();
    (&file)
        .take(17)
        .read_to_end(&mut data)
        .map_err(|err| anyhow::anyhow!("read host role marker: {err}"))?;
    if data.len() > 16 {
        anyhow::bail!("refusing to replace a guest or unknown role marker");
    }
    let text = std::str::from_utf8(&data)
        .map_err(|_| anyhow::anyhow!("refusing to replace a guest or unknown role marker"))?;
    if !text.trim().eq_ignore_ascii_case("host") {
        anyhow::bail!("refusing to replace a guest or unknown role marker");
    }
    if durable {
        file.sync_all()
            .map_err(|err| anyhow::anyhow!("sync host role marker: {err}"))?;
        fsync(directory).map_err(|err| anyhow::anyhow!("sync host role directory: {err}"))?;
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn publish_host_marker(
    directory: &rustix::fd::OwnedFd,
    required_uid: Option<u32>,
) -> anyhow::Result<()> {
    use std::io::Write as _;

    use rustix::fs::{Mode, OFlags, RenameFlags, fchmod, fsync, openat, renameat_with, unlinkat};
    use rustix::io::Errno;

    let name = format!(".role-{}", sw_machined_core::fs::random_hex_id());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(directory, &name, flags, Mode::from_raw_mode(0o600))
        .map_err(|err| anyhow::anyhow!("create temporary host role marker: {err}"))?;

    let mut file = std::fs::File::from(fd);
    let write_res = file
        .write_all(b"host\n")
        .and_then(|()| {
            fchmod(&file, Mode::from_raw_mode(0o644))
                .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))
        })
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = unlinkat(directory, &name, rustix::fs::AtFlags::empty());
        anyhow::bail!("write host role marker: {err}");
    }

    match renameat_with(directory, &name, directory, "role", RenameFlags::NOREPLACE) {
        Ok(()) => {
            fsync(directory).map_err(|err| anyhow::anyhow!("sync host role directory: {err}"))?;
            Ok(())
        }
        Err(Errno::EXIST) => {
            let _ = unlinkat(directory, &name, rustix::fs::AtFlags::empty());
            let present = inspect_role_file(directory, true, required_uid)?;
            if present {
                Ok(())
            } else {
                anyhow::bail!("publish host role without replacement: target appeared concurrently")
            }
        }
        Err(err) => {
            let _ = unlinkat(directory, &name, rustix::fs::AtFlags::empty());
            anyhow::bail!("publish host role without replacement: {err}");
        }
    }
}
