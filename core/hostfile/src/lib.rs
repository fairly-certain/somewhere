//! Runtime-free privileged host-file primitives (`O_NOFOLLOW`, UID/mode/nlink checks,
//! `RENAME_NOREPLACE` atomic publish) shared by `sw-machined` and `sw-client-cli-core`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests create temporary files and directories"
    )
)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path};

use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat, unlinkat,
};
use rustix::io::Errno;

/// Error returned by privileged host-file operations.
#[derive(Debug)]
pub enum HostFileError {
    /// Target or parent directory did not exist.
    NotFound,
    /// A symlink was encountered where redirection is forbidden (`ELOOP`).
    Symlink(String),
    /// Ownership, permissions, link count, file type, or size violated policy.
    Invalid(String),
    /// Underlying OS error during a privileged file operation.
    Io { context: String, source: io::Error },
}

impl std::fmt::Display for HostFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("file or directory not found"),
            Self::Symlink(msg) | Self::Invalid(msg) => f.write_str(msg),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for HostFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(context: impl Into<String>, err: Errno) -> HostFileError {
    HostFileError::Io {
        context: context.into(),
        source: io::Error::from_raw_os_error(err.raw_os_error()),
    }
}

fn to_io(err: Errno) -> io::Error {
    io::Error::from_raw_os_error(err.raw_os_error())
}

/// Opens directory `name` relative to `parent` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
pub fn open_dir_nofollow(parent: &OwnedFd, name: &OsStr) -> Result<OwnedFd, Errno> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    openat(parent, name, flags, Mode::empty())
}

/// Opens or creates a directory entry `name` relative to `parent` without following symlinks,
/// verifying optional `required_uid`, non-group/other writability (`& 0o022 == 0`), and
/// public traversal (`& 0o111 == 0o111` for pre-existing dirs; `fchmod(0o755)` + `fsync(parent)`
/// for newly created dirs).
pub fn open_or_create_dir_nofollow(
    parent: &OwnedFd,
    name: &OsStr,
    required_uid: Option<u32>,
    create: bool,
) -> Result<Option<OwnedFd>, HostFileError> {
    let mut created = false;
    let label = name.to_string_lossy();
    let fd = match open_dir_nofollow(parent, name) {
        Ok(fd) => fd,
        Err(Errno::NOENT) if !create => return Ok(None),
        Err(Errno::NOENT) => {
            match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
                Ok(()) => created = true,
                Err(Errno::EXIST) => {}
                Err(err) => {
                    return Err(io_err(format!("create role directory {label}"), err));
                }
            }
            open_dir_nofollow(parent, name).map_err(|err| {
                HostFileError::Invalid(format!(
                    "open role directory {label} without redirection: {err}"
                ))
            })?
        }
        Err(err) => {
            return Err(HostFileError::Invalid(format!(
                "open role directory {label} without redirection: {err}"
            )));
        }
    };
    let info = fstat(&fd).map_err(|err| io_err(format!("stat role directory {label}"), err))?;
    if required_uid.is_some_and(|uid| info.st_uid != uid) || (info.st_mode & 0o022) != 0 {
        return Err(HostFileError::Invalid(format!(
            "role directory {label} must be root-owned and not writable by other accounts"
        )));
    }
    if created {
        fchmod(&fd, Mode::from_raw_mode(0o755))
            .map_err(|err| io_err(format!("chmod role directory {label}"), err))?;
        fsync(parent)
            .map_err(|err| io_err(format!("sync parent of role directory {label}"), err))?;
    } else if (info.st_mode & 0o111) != 0o111 {
        return Err(HostFileError::Invalid(format!(
            "role directory {label} must permit public traversal"
        )));
    }
    Ok(Some(fd))
}

/// Walks an absolute directory path from `/` using `open_or_create_dir_nofollow` for every
/// normal component, creating only the leaf directory when `create_leaf` is true.
pub fn open_dir_chain_nofollow(
    dir: &Path,
    required_uid: Option<u32>,
    create_leaf: bool,
) -> Result<Option<OwnedFd>, HostFileError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur = openat(rustix::fs::CWD, "/", flags, Mode::empty())
        .map_err(|err| io_err("open root directory", err))?;
    let components: Vec<&OsStr> = dir
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    for (idx, name) in components.iter().enumerate() {
        let allow_create = create_leaf && idx + 1 == components.len();
        let Some(next) = open_or_create_dir_nofollow(&cur, name, required_uid, allow_create)?
        else {
            return Ok(None);
        };
        cur = next;
    }
    Ok(Some(cur))
}

/// Reads a regular file `name` relative to `dir` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
/// refusing non-regular files (including FIFOs without blocking) and payloads larger than
/// `max_bytes`.
pub fn read_regular_nofollow_at(
    dir: &OwnedFd,
    name: &OsStr,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dir, name, flags, Mode::empty()).map_err(to_io)?;
    let info = fstat(&fd).map_err(to_io)?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file is not a regular file",
        ));
    }
    read_bounded_file(File::from(fd), max_bytes)
}

/// Reads a regular file at `path` safely on Unix without blocking on FIFOs or following a
/// symlink leaf (and without following intermediate directory symlinks on Linux).
pub fn read_regular_nofollow_path(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        let file_name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        let root = if parent.is_absolute() { "/" } else { "." };
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(rustix::fs::CWD, root, flags, Mode::empty()).map_err(to_io)?;
        for component in parent.components() {
            if let Component::Normal(name) = component {
                dir_fd = open_dir_nofollow(&dir_fd, name).map_err(to_io)?;
            }
        }
        read_regular_nofollow_at(&dir_fd, file_name, max_bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(rustix::fs::CWD, path, flags, Mode::empty()).map_err(to_io)?;
        let info = fstat(&fd).map_err(to_io)?;
        if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file is not a regular file",
            ));
        }
        read_bounded_file(File::from(fd), max_bytes)
    }
}

/// Opens and reads a privileged regular file `name` inside `dir` with
/// `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`.
///
/// Enforces:
/// - regular file (never follows symlinks or blocks on FIFOs)
/// - `st_uid == uid` when `required_uid` is `Some(uid)`
/// - `(st_mode & 0o7777) == mode`
/// - `st_nlink == 1`
/// - `st_size <= max_bytes`
///
/// Returns `Ok(None)` when `name` does not exist. When `durable` is true, `sync_all()`s both
/// the file and parent directory.
pub fn read_root_regular_at(
    dir: &OwnedFd,
    name: &OsStr,
    required_uid: Option<u32>,
    mode: u32,
    max_bytes: usize,
    durable: bool,
) -> Result<Option<Vec<u8>>, HostFileError> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(HostFileError::Symlink(format!(
                "{} must not be a symlink",
                name.to_string_lossy()
            )));
        }
        Err(err) => {
            return Err(io_err(
                format!("inspect {} without redirection", name.to_string_lossy()),
                err,
            ));
        }
    };
    let info = fstat(&fd).map_err(|err| io_err("stat privileged file", err))?;
    let is_regular = FileType::from_raw_mode(info.st_mode) == FileType::RegularFile;
    let uid_ok = required_uid.is_none_or(|uid| info.st_uid == uid);
    let size_ok = u64::try_from(info.st_size).is_ok_and(|sz| sz <= max_bytes as u64);
    #[allow(
        clippy::useless_conversion,
        reason = "rustix st_mode is u16 on macOS and u32 on Linux"
    )]
    let actual_mode = u32::from(info.st_mode & 0o7777);
    if !is_regular || !uid_ok || actual_mode != mode || info.st_nlink != 1 || !size_ok {
        return Err(HostFileError::Invalid(format!(
            "{} must be a single regular root-owned file with mode {mode:04o}",
            name.to_string_lossy()
        )));
    }
    let file = File::from(fd);
    let data = read_bounded_file_ref(&file, max_bytes).map_err(|source| HostFileError::Io {
        context: "read privileged file".to_owned(),
        source,
    })?;
    if durable {
        file.sync_all().map_err(|source| HostFileError::Io {
            context: "sync privileged file".to_owned(),
            source,
        })?;
        fsync(dir).map_err(|err| io_err("sync privileged directory", err))?;
    }
    Ok(Some(data))
}

/// Atomically publishes `bytes` to `name` inside `dir` without replacing any existing entry.
///
/// Writes to `tmp_name` opened with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` at
/// mode `0o600`, `fchmod`s to `mode`, `sync_all()`s the temporary file, publishes without
/// replacement (`renameat2(RENAME_NOREPLACE)` on Linux, atomic `linkat`+`unlinkat` on other
/// Unix targets), and `fsync()`s `dir`.
///
/// Returns `Ok(true)` if this call published `name`, or `Ok(false)` if an entry already
/// existed (after removing `tmp_name`).
pub fn publish_no_replace_at(
    dir: &OwnedFd,
    name: &OsStr,
    tmp_name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<bool, HostFileError> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dir, tmp_name, flags, Mode::from_raw_mode(0o600))
        .map_err(|err| io_err("create temporary file", err))?;
    let mut file = File::from(fd);
    let write_res = file
        .write_all(bytes)
        .and_then(|()| {
            fchmod(&file, Mode::from_raw_mode(mode as rustix::fs::RawMode)).map_err(to_io)
        })
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = write_res {
        let _ = unlinkat(dir, tmp_name, AtFlags::empty());
        return Err(HostFileError::Io {
            context: "write temporary file".to_owned(),
            source,
        });
    }

    match rename_noreplace_at(dir, tmp_name, name) {
        Ok(()) => {
            fsync(dir).map_err(|err| io_err("sync parent directory", err))?;
            Ok(true)
        }
        Err(Errno::EXIST) => {
            let _ = unlinkat(dir, tmp_name, AtFlags::empty());
            Ok(false)
        }
        Err(err) => {
            let _ = unlinkat(dir, tmp_name, AtFlags::empty());
            Err(io_err("publish file without replacement", err))
        }
    }
}

#[cfg(target_os = "linux")]
fn rename_noreplace_at(dir: &OwnedFd, from: &str, to: &OsStr) -> Result<(), Errno> {
    rustix::fs::renameat_with(dir, from, dir, to, rustix::fs::RenameFlags::NOREPLACE)
}

#[cfg(not(target_os = "linux"))]
fn rename_noreplace_at(dir: &OwnedFd, from: &str, to: &OsStr) -> Result<(), Errno> {
    rustix::fs::linkat(dir, from, dir, to, AtFlags::empty())?;
    let _ = unlinkat(dir, from, AtFlags::empty());
    Ok(())
}

fn read_bounded_file(file: File, max_bytes: usize) -> io::Result<Vec<u8>> {
    read_bounded_file_ref(&file, max_bytes)
}

fn read_bounded_file_ref(mut file: &File, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    (&mut file).take(limit).read_to_end(&mut data)?;
    if data.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} bytes"),
        ));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn open_temp_dir(path: &Path) -> OwnedFd {
        openat(
            rustix::fs::CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn publish_no_replace_and_read_root_regular_enforce_invariants() {
        let tmp = tempfile::tempdir().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let dir = open_temp_dir(tmp.path());

        assert_eq!(
            read_root_regular_at(&dir, OsStr::new("role"), Some(uid), 0o644, 16, false).unwrap(),
            None
        );

        assert!(
            publish_no_replace_at(&dir, OsStr::new("role"), ".tmp-1", b"host\n", 0o644).unwrap()
        );
        assert_eq!(
            read_root_regular_at(&dir, OsStr::new("role"), Some(uid), 0o644, 16, true).unwrap(),
            Some(b"host\n".to_vec())
        );

        // Second non-replacing publish refuses and cleans up temp file.
        assert!(
            !publish_no_replace_at(&dir, OsStr::new("role"), ".tmp-2", b"guest\n", 0o644).unwrap()
        );
        assert!(!tmp.path().join(".tmp-2").exists());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("role")).unwrap(),
            "host\n"
        );

        // Hardlink refused.
        std::fs::hard_link(tmp.path().join("role"), tmp.path().join("role-hl")).unwrap();
        assert!(
            read_root_regular_at(&dir, OsStr::new("role"), Some(uid), 0o644, 16, false).is_err()
        );
        std::fs::remove_file(tmp.path().join("role-hl")).unwrap();

        // Wrong mode refused.
        std::fs::set_permissions(
            tmp.path().join("role"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            read_root_regular_at(&dir, OsStr::new("role"), Some(uid), 0o644, 16, false).is_err()
        );
        std::fs::set_permissions(
            tmp.path().join("role"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // Wrong UID refused.
        assert!(
            read_root_regular_at(
                &dir,
                OsStr::new("role"),
                Some(uid.wrapping_add(1)),
                0o644,
                16,
                false
            )
            .is_err()
        );

        // Symlink refused.
        std::fs::remove_file(tmp.path().join("role")).unwrap();
        std::fs::write(tmp.path().join("real"), b"host\n").unwrap();
        std::os::unix::fs::symlink(tmp.path().join("real"), tmp.path().join("role")).unwrap();
        assert!(matches!(
            read_root_regular_at(&dir, OsStr::new("role"), Some(uid), 0o644, 16, false),
            Err(HostFileError::Symlink(_))
        ));
    }

    #[test]
    fn fifo_is_refused_without_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("role");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let err = read_regular_nofollow_path(&fifo, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn open_or_create_dir_checks_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let root = open_temp_dir(tmp.path());

        assert!(
            open_or_create_dir_nofollow(&root, OsStr::new("sub"), Some(uid), false)
                .unwrap()
                .is_none()
        );
        assert!(
            open_or_create_dir_nofollow(&root, OsStr::new("sub"), Some(uid), true)
                .unwrap()
                .is_some()
        );
        std::fs::set_permissions(
            tmp.path().join("sub"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(open_or_create_dir_nofollow(&root, OsStr::new("sub"), Some(uid), false).is_err());
    }
}
