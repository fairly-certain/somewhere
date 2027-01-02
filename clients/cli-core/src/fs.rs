//! Crash-safe atomic file writes, safe `O_NOFOLLOW` bounded reads, and `flock` helpers.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::Path;

use tempfile::Builder;

use crate::error::{CliError, CliResult};

/// Ensures `dir` exists, setting permissions `dir_mode` on newly created leaf directories.
pub fn ensure_dir(dir: &Path, dir_mode: u32) -> CliResult<()> {
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|e| CliError::new("SW_FS_IO", format!("mkdir {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode))
            .map_err(|e| CliError::new("SW_FS_IO", format!("chmod {}: {e}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir_mode;
    Ok(())
}

/// Writes `bytes` atomically to `path` via temp file + `sync_all` + chmod + rename + dir sync.
pub fn write_atomic(path: &Path, bytes: &[u8], file_mode: u32, dir_mode: u32) -> CliResult<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let mut tmp = Builder::new()
        .prefix(".sw-tmp-")
        .tempfile_in(parent)
        .map_err(|e| {
            CliError::new(
                "SW_FS_IO",
                format!("temp file in {}: {e}", parent.display()),
            )
        })?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|e| CliError::new("SW_FS_IO", format!("write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(file_mode))
            .map_err(|e| CliError::new("SW_FS_IO", format!("chmod {}: {e}", path.display())))?;
    }
    #[cfg(not(unix))]
    let _ = file_mode;
    tmp.persist(path).map_err(|e| {
        CliError::new(
            "SW_FS_IO",
            format!("persist {}: {}", path.display(), e.error),
        )
    })?;
    if let Ok(dir) = File::open(parent) {
        // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort parent dir sync after atomic persist
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Atomically renames `from` to `to` (directory, file, or symlink) using `renameat` on Unix
/// and fsyncs the destination parent directory.
#[cfg(unix)]
pub fn rename_atomic(from: &Path, to: &Path) -> CliResult<()> {
    rustix::fs::renameat(rustix::fs::CWD, from, rustix::fs::CWD, to).map_err(|e| {
        CliError::new(
            "SW_FS_IO",
            format!(
                "rename {} -> {}: {}",
                from.display(),
                to.display(),
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ),
        )
    })?;
    if let Some(parent) = to.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort parent dir sync after atomic rename
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Opens (creating if missing, never replacing an existing inode) a lock file at `path`.
#[cfg(unix)]
pub fn open_lock_file(path: &Path, file_mode: u32, dir_mode: u32) -> CliResult<File> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let flags = rustix::fs::OFlags::CREATE | rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC;
    let mode = rustix::fs::Mode::from_raw_mode(file_mode as _);
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, mode).map_err(|e| {
        CliError::new(
            "SW_FS_LOCK",
            format!(
                "open lock {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ),
        )
    })?;
    Ok(File::from(fd))
}

/// Acquires an exclusive advisory `flock` on `file`.
#[cfg(unix)]
pub fn flock_exclusive(file: &File, non_blocking: bool) -> CliResult<bool> {
    use rustix::fs::{FlockOperation, flock};
    let op = if non_blocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    match flock(file, op) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) if non_blocking => Ok(false),
        Err(e) => Err(CliError::new(
            "SW_FS_LOCK",
            format!(
                "flock: {}",
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ),
        )),
    }
}

/// Releases an advisory `flock` on `file`.
#[cfg(unix)]
pub fn flock_unlock(file: &File) -> CliResult<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock).map_err(|e| {
        CliError::new(
            "SW_FS_LOCK",
            format!(
                "funlock: {}",
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ),
        )
    })
}

/// Reads a regular file safely with `O_NOFOLLOW` and a strict byte limit.
#[cfg(unix)]
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> CliResult<Vec<u8>> {
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, rustix::fs::Mode::empty()).map_err(
        |e| {
            CliError::new(
                "SW_FS_READ",
                format!(
                    "open {}: {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(e.raw_os_error())
                ),
            )
        },
    )?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| CliError::new("SW_FS_READ", format!("stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(CliError::new(
            "SW_FS_NOT_REGULAR",
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::new("SW_FS_READ", format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(CliError::new(
            "SW_FS_TOO_LARGE",
            format!("{} exceeds {max_bytes} byte limit", path.display()),
        ));
    }
    Ok(buf)
}

/// Returns free bytes available to unprivileged users on the filesystem containing `path`.
#[cfg(unix)]
pub fn free_bytes(path: &Path) -> CliResult<u64> {
    let st = rustix::fs::statvfs(path).map_err(|e| {
        CliError::new(
            "SW_FS_STATVFS",
            format!(
                "statvfs {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(e.raw_os_error())
            ),
        )
    })?;
    let block = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    Ok(st.f_bavail.saturating_mul(block))
}

/// Checks whether the current effective user has read and write permission on `path`
/// (honouring POSIX ACLs via `faccessat(AT_EACCESS)` without opening a device fd).
#[cfg(unix)]
pub fn probe_rw_access(path: &Path) -> std::io::Result<()> {
    rustix::fs::accessat(
        rustix::fs::CWD,
        path,
        rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
        rustix::fs::AtFlags::EACCESS,
    )
    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
}
