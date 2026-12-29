//! Crash-safe atomic files, `flock` helpers, SHA-256/ID helpers, and `strictfile`.

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path};

use rand::RngExt as _;
use sha2::{Digest as _, Sha256};
use tempfile::Builder;

use crate::error::{CoreError, CoreResult};

/// Ensures `dir` exists, setting permissions `dir_mode` when newly created.
pub fn ensure_dir(dir: &Path, dir_mode: u32) -> CoreResult<()> {
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|err| CoreError::fs("SW_FS_IO", format!("mkdir {}: {err}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(dir_mode))
            .map_err(|err| CoreError::fs("SW_FS_IO", format!("chmod {}: {err}", dir.display())))?;
    }
    #[cfg(not(unix))]
    let _ = dir_mode;
    Ok(())
}

/// Writes `bytes` atomically via temp file + `sync_all` + chmod + persist + dir sync.
pub fn write_atomic(path: &Path, bytes: &[u8], file_mode: u32, dir_mode: u32) -> CoreResult<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let mut tmp = Builder::new()
        .prefix(".sw-tmp-")
        .tempfile_in(parent)
        .map_err(|err| {
            CoreError::fs(
                "SW_FS_IO",
                format!("temp file in {}: {err}", parent.display()),
            )
        })?;
    tmp.write_all(bytes)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|err| CoreError::fs("SW_FS_IO", format!("write {}: {err}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(file_mode))
            .map_err(|err| CoreError::fs("SW_FS_IO", format!("chmod {}: {err}", path.display())))?;
    }
    #[cfg(not(unix))]
    let _ = file_mode;
    tmp.persist(path).map_err(|err| {
        CoreError::fs(
            "SW_FS_IO",
            format!("persist {}: {}", path.display(), err.error),
        )
    })?;
    sync_parent_dir(parent);
    Ok(())
}

/// Atomically renames `from` to `to` using `renameat` and syncs the destination parent.
#[cfg(unix)]
pub fn rename_atomic(from: &Path, to: &Path) -> CoreResult<()> {
    rustix::fs::renameat(rustix::fs::CWD, from, rustix::fs::CWD, to).map_err(|err| {
        CoreError::fs(
            "SW_FS_IO",
            format!(
                "rename {} -> {}: {}",
                from.display(),
                to.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    if let Some(parent) = to.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent);
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn rename_atomic(_from: &Path, _to: &Path) -> CoreResult<()> {
    Err(CoreError::Unsupported("rename_atomic requires Unix"))
}

fn sync_parent_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// Opens (creating if missing, refusing symlinks) a private file at `path`.
#[cfg(unix)]
pub fn open_private_file(path: &Path, mode: u32, write: bool, truncate: bool) -> CoreResult<File> {
    use rustix::fs::{Mode, OFlags};
    let mut flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::CREATE;
    flags |= if write { OFlags::RDWR } else { OFlags::RDONLY };
    if truncate && write {
        flags |= OFlags::TRUNC;
    }
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, Mode::from_raw_mode(mode as _))
        .map_err(|err| {
            CoreError::fs(
                "SW_FS_OPEN",
                format!(
                    "open {}: {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        })?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
pub fn open_private_file(
    _path: &Path,
    _mode: u32,
    _write: bool,
    _truncate: bool,
) -> CoreResult<File> {
    Err(CoreError::Unsupported("open_private_file requires Unix"))
}

/// Opens (creating if missing, never replacing an existing inode) a lock file.
#[cfg(unix)]
pub fn open_lock_file(path: &Path, file_mode: u32, dir_mode: u32) -> CoreResult<File> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let flags = rustix::fs::OFlags::CREATE
        | rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NOFOLLOW;
    let mode = rustix::fs::Mode::from_raw_mode(file_mode as _);
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, mode).map_err(|err| {
        CoreError::fs(
            "SW_FS_LOCK",
            format!(
                "open lock {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
pub fn open_lock_file(_path: &Path, _file_mode: u32, _dir_mode: u32) -> CoreResult<File> {
    Err(CoreError::Unsupported("open_lock_file requires Unix"))
}

/// Acquires an exclusive advisory `flock` on `file`.
#[cfg(unix)]
pub fn flock_exclusive(file: &File, non_blocking: bool) -> CoreResult<bool> {
    use rustix::fs::{FlockOperation, flock};
    let op = if non_blocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    match flock(file, op) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) if non_blocking => Ok(false),
        Err(err) => Err(CoreError::fs(
            "SW_FS_LOCK",
            format!(
                "flock: {}",
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )),
    }
}

#[cfg(not(unix))]
pub fn flock_exclusive(_file: &File, _non_blocking: bool) -> CoreResult<bool> {
    Err(CoreError::Unsupported("flock_exclusive requires Unix"))
}

/// Releases an advisory `flock` on `file`.
#[cfg(unix)]
pub fn flock_unlock(file: &File) -> CoreResult<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock).map_err(|err| {
        CoreError::fs(
            "SW_FS_LOCK",
            format!(
                "funlock: {}",
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })
}

#[cfg(not(unix))]
pub fn flock_unlock(_file: &File) -> CoreResult<()> {
    Err(CoreError::Unsupported("flock_unlock requires Unix"))
}

/// Validates that `dir` is a real directory (not a symlink) with exact mode `expected_mode`
/// and optional owner UID check.
pub fn check_private_dir(
    dir: &Path,
    expected_mode: u32,
    expected_uid: Option<u32>,
) -> CoreResult<()> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|err| CoreError::fs("SW_FS_STAT", format!("lstat {}: {err}", dir.display())))?;
    if !meta.is_dir() {
        return Err(CoreError::fs(
            "SW_FS_NOT_DIR",
            format!("{} must be a directory and not a symlink", dir.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode() & 0o777;
        if mode != expected_mode {
            return Err(CoreError::fs(
                "SW_FS_MODE",
                format!(
                    "{} has mode {mode:o}, expected {expected_mode:o}",
                    dir.display()
                ),
            ));
        }
        if let Some(uid) = expected_uid
            && meta.uid() != uid
        {
            return Err(CoreError::fs(
                "SW_FS_OWNER",
                format!(
                    "{} is owned by uid {}, expected {uid}",
                    dir.display(),
                    meta.uid()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (expected_mode, expected_uid);
    }
    Ok(())
}

/// Reads a regular file safely with `O_NOFOLLOW` and a strict byte limit.
#[cfg(unix)]
pub fn read_regular_bounded(path: &Path, max_bytes: usize) -> CoreResult<Vec<u8>> {
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, rustix::fs::Mode::empty()).map_err(
        |err| {
            CoreError::fs(
                "SW_FS_READ",
                format!(
                    "open {}: {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        },
    )?;
    read_file_bounded(File::from(fd), path, max_bytes)
}

#[cfg(not(unix))]
pub fn read_regular_bounded(_path: &Path, _max_bytes: usize) -> CoreResult<Vec<u8>> {
    Err(CoreError::Unsupported("read_regular_bounded requires Unix"))
}

fn read_file_bounded(file: File, label: &Path, max_bytes: usize) -> CoreResult<Vec<u8>> {
    let meta = file
        .metadata()
        .map_err(|err| CoreError::fs("SW_FS_READ", format!("stat {}: {err}", label.display())))?;
    if !meta.is_file() {
        return Err(CoreError::fs(
            "SW_FS_NOT_REGULAR",
            format!("{} is not a regular file", label.display()),
        ));
    }
    let mut buf = Vec::new();
    let cap = (max_bytes as u64).saturating_add(1);
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|err| CoreError::fs("SW_FS_READ", format!("read {}: {err}", label.display())))?;
    if buf.len() > max_bytes {
        return Err(CoreError::fs(
            "SW_FS_TOO_LARGE",
            format!("{} exceeds {max_bytes} byte limit", label.display()),
        ));
    }
    Ok(buf)
}

/// Returns free bytes available to unprivileged users on the filesystem containing `path`.
#[cfg(unix)]
pub fn free_bytes(path: &Path) -> CoreResult<u64> {
    let st = rustix::fs::statvfs(path).map_err(|err| {
        CoreError::fs(
            "SW_FS_STATVFS",
            format!(
                "statvfs {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err.raw_os_error())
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

#[cfg(not(unix))]
pub fn free_bytes(_path: &Path) -> CoreResult<u64> {
    Err(CoreError::Unsupported("free_bytes requires Unix"))
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_lower(&digest)
}

/// Generates a random 32-character lowercase hexadecimal resource/request ID.
pub fn random_hex_id() -> String {
    let random: u128 = rand::make_rng::<rand::rngs::StdRng>().random();
    format!("{random:032x}")
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict root-confined file operations refusing symlinks, escapes, and unsafe modes.
pub mod strictfile {
    use super::*;

    /// Validates that `rel_name` is a clean relative path without `..`, `.`, or root prefixes.
    pub fn validate_relative_name(rel_name: &str) -> CoreResult<()> {
        if rel_name.is_empty() || rel_name.contains('\0') {
            return Err(CoreError::fs(
                "SW_STRICT_NAME",
                "strict file name must be non-empty and NUL-free",
            ));
        }
        let path = Path::new(rel_name);
        if path.is_absolute() {
            return Err(CoreError::fs(
                "SW_STRICT_NAME",
                format!("strict file name must be relative: {rel_name}"),
            ));
        }
        for comp in path.components() {
            match comp {
                Component::Normal(_) => {}
                _ => {
                    return Err(CoreError::fs(
                        "SW_STRICT_NAME",
                        format!("strict file name contains forbidden component: {rel_name}"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Reads a regular file beneath `root` without following any symlink component.
    #[cfg(target_os = "linux")]
    pub fn read_strict_file(
        root: &Path,
        rel_name: &str,
        max_bytes: usize,
        expected_uid: Option<u32>,
    ) -> CoreResult<Vec<u8>> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat, openat2};
        validate_relative_name(rel_name)?;
        let dir_fd = openat(
            rustix::fs::CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            CoreError::fs(
                "SW_STRICT_OPEN",
                format!(
                    "open root {}: {}",
                    root.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        })?;
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let resolve =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let file_fd = openat2(&dir_fd, rel_name, flags, Mode::empty(), resolve).map_err(|err| {
            CoreError::fs(
                "SW_STRICT_OPEN",
                format!(
                    "strict-open {rel_name} in {}: {}",
                    root.display(),
                    std::io::Error::from_raw_os_error(err.raw_os_error())
                ),
            )
        })?;
        let file = File::from(file_fd);
        check_file_safety(&file, rel_name, expected_uid)?;
        read_file_bounded(file, Path::new(rel_name), max_bytes)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_strict_file(
        root: &Path,
        rel_name: &str,
        max_bytes: usize,
        expected_uid: Option<u32>,
    ) -> CoreResult<Vec<u8>> {
        validate_relative_name(rel_name)?;
        let full = root.join(rel_name);
        let meta = fs::symlink_metadata(&full)
            .map_err(|err| CoreError::fs("SW_STRICT_OPEN", format!("lstat {rel_name}: {err}")))?;
        if !meta.is_file() {
            return Err(CoreError::fs(
                "SW_STRICT_NOT_REGULAR",
                format!("{rel_name} must be a regular file and not a symlink"),
            ));
        }
        let _ = expected_uid;
        read_regular_bounded(&full, max_bytes)
    }

    /// Writes `bytes` strictly beneath `root`, refusing symlinks and unsafe target modes.
    pub fn write_strict_file(
        root: &Path,
        rel_name: &str,
        bytes: &[u8],
        mode: u32,
        expected_uid: Option<u32>,
    ) -> CoreResult<()> {
        validate_relative_name(rel_name)?;
        check_dir_no_symlink(root, expected_uid)?;
        let target = root.join(rel_name);
        let parent = target.parent().unwrap_or(root);
        let mut cursor = root.to_path_buf();
        if let Ok(rel_parent) = parent.strip_prefix(root) {
            for comp in rel_parent.components() {
                if let Component::Normal(seg) = comp {
                    cursor.push(seg);
                    if !cursor.exists() {
                        ensure_dir(&cursor, 0o700)?;
                    }
                    check_dir_no_symlink(&cursor, expected_uid)?;
                }
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&target)
            && !meta.is_file()
        {
            return Err(CoreError::fs(
                "SW_STRICT_NOT_REGULAR",
                format!("{} exists and is not a regular file", target.display()),
            ));
        }
        write_atomic(&target, bytes, mode, 0o700)
    }

    fn check_dir_no_symlink(dir: &Path, expected_uid: Option<u32>) -> CoreResult<()> {
        let meta = fs::symlink_metadata(dir).map_err(|err| {
            CoreError::fs("SW_STRICT_STAT", format!("lstat {}: {err}", dir.display()))
        })?;
        if !meta.is_dir() {
            return Err(CoreError::fs(
                "SW_STRICT_SYMLINK",
                format!("{} must be a directory and not a symlink", dir.display()),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(CoreError::fs(
                    "SW_STRICT_MODE",
                    format!("{} must not be group/world writable", dir.display()),
                ));
            }
            if let Some(uid) = expected_uid
                && meta.uid() != uid
            {
                return Err(CoreError::fs(
                    "SW_STRICT_OWNER",
                    format!(
                        "{} is owned by uid {}, expected {uid}",
                        dir.display(),
                        meta.uid()
                    ),
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = expected_uid;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn check_file_safety(file: &File, label: &str, expected_uid: Option<u32>) -> CoreResult<()> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let meta = file
            .metadata()
            .map_err(|err| CoreError::fs("SW_STRICT_STAT", format!("fstat {label}: {err}")))?;
        if !meta.is_file() {
            return Err(CoreError::fs(
                "SW_STRICT_NOT_REGULAR",
                format!("{label} is not a regular file"),
            ));
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(CoreError::fs(
                "SW_STRICT_MODE",
                format!("{label} must not be group/world writable"),
            ));
        }
        if let Some(uid) = expected_uid
            && meta.uid() != uid
        {
            return Err(CoreError::fs(
                "SW_STRICT_OWNER",
                format!("{label} is owned by uid {}, expected {uid}", meta.uid()),
            ));
        }
        Ok(())
    }
}
