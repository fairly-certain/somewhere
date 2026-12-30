//! The `*at` file calls the workspace worker confines paths with: every name is one
//! component opened or examined relative to a directory descriptor, never a path the kernel
//! walks for us. Every descriptor is opened close-on-exec.

use crate::sys::check;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// One component as a C string: no `/`, no NUL, not empty.
fn component(name: &str) -> io::Result<CString> {
    if name.is_empty() || name.contains('/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// What `lstat` reports of one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stat {
    pub(crate) mode: u32,
    pub(crate) size: u64,
    pub(crate) mtime_ms: i64,
    pub(crate) mtime_ns: i128,
    pub(crate) ctime_ns: i128,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// The device and inode: the file's identity whatever name reaches it.
    pub(crate) id: (u64, u64),
}

impl Stat {
    fn from(raw: &libc::stat) -> Self {
        Self {
            mode: raw.st_mode,
            size: raw.st_size as u64,
            mtime_ms: raw.st_mtime * 1000 + raw.st_mtime_nsec / 1_000_000,
            mtime_ns: i128::from(raw.st_mtime) * 1_000_000_000 + i128::from(raw.st_mtime_nsec),
            ctime_ns: i128::from(raw.st_ctime) * 1_000_000_000 + i128::from(raw.st_ctime_nsec),
            uid: raw.st_uid,
            gid: raw.st_gid,
            id: (raw.st_dev, raw.st_ino),
        }
    }

    fn format(&self) -> u32 {
        self.mode & libc::S_IFMT
    }

    pub(crate) fn is_dir(&self) -> bool {
        self.format() == libc::S_IFDIR
    }

    pub(crate) fn is_file(&self) -> bool {
        self.format() == libc::S_IFREG
    }

    pub(crate) fn is_symlink(&self) -> bool {
        self.format() == libc::S_IFLNK
    }

    /// The permission bits, as `chmod` takes them.
    pub(crate) fn permissions(&self) -> u32 {
        self.mode & 0o7777
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self.format() {
            libc::S_IFREG => "file",
            libc::S_IFDIR => "directory",
            libc::S_IFLNK => "symlink",
            libc::S_IFIFO => "fifo",
            libc::S_IFSOCK => "socket",
            libc::S_IFCHR => "char_device",
            libc::S_IFBLK => "block_device",
            _ => "other",
        }
    }
}

/// Opens a directory by absolute path; a non-directory fails without blocking.
pub(crate) fn open_dir_path(path: &str) -> io::Result<OwnedFd> {
    let path = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: the path is a live NUL-terminated string and the flags take no mode.
    let fd = check(unsafe { libc::open(path.as_ptr(), flags) })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens one entry of `dir`. `O_CLOEXEC` is always added.
pub(crate) fn openat(
    dir: &OwnedFd,
    name: &str,
    flags: libc::c_int,
    mode: u32,
) -> io::Result<OwnedFd> {
    let name = component(name)?;
    // SAFETY: the name is a live NUL-terminated string, the directory descriptor is owned by the
    // caller, and the mode is passed as the unsigned int openat reads for O_CREAT.
    let fd = check(unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens the regular file `name` of `dir` for reading without opening anything else: the entry
/// is first held with `O_PATH | O_NOFOLLOW`, which never runs a device's or FIFO's open, and
/// only a regular file is then opened for I/O, through that descriptor, and checked to be the
/// same inode. `Ok(Err(stat))` describes an entry that is not a regular file.
pub(crate) fn open_regular(dir: &OwnedFd, name: &str) -> io::Result<Result<(OwnedFd, Stat), Stat>> {
    let held = openat(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    let stat = fstat(&held)?;
    if !stat.is_file() {
        return Ok(Err(stat));
    }
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;
    let path = CString::new(format!("/proc/self/fd/{}", held.as_raw_fd()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the path is a live NUL-terminated string and the flags take no mode.
    let fd = match check(unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) }) {
        // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
        Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
        // Without /proc the name is opened again, non-blocking, and checked below.
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            openat(dir, name, flags | libc::O_NOFOLLOW, 0)?
        }
        Err(e) => return Err(e),
    };
    let opened = fstat(&fd)?;
    if opened.id != stat.id || !opened.is_file() {
        return Ok(Err(opened));
    }
    Ok(Ok((fd, opened)))
}

/// Opens an existing regular file `name` of `dir` for read/write without ever running open on
/// a FIFO, device, or symlink: first holds `O_PATH | O_NOFOLLOW`, verifies regular, then
/// reopens via `/proc/self/fd` with `O_RDWR | O_NONBLOCK | O_NOCTTY` and re-verifies inode.
pub(crate) fn open_regular_rw(
    dir: &OwnedFd,
    name: &str,
) -> io::Result<Result<(OwnedFd, Stat), Stat>> {
    let held = openat(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    let stat = fstat(&held)?;
    if !stat.is_file() {
        return Ok(Err(stat));
    }
    let flags = libc::O_RDWR | libc::O_NONBLOCK | libc::O_NOCTTY;
    let path = CString::new(format!("/proc/self/fd/{}", held.as_raw_fd()))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the path is a live NUL-terminated string and the flags take no mode.
    let fd = match check(unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) }) {
        // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
        Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            openat(dir, name, flags | libc::O_NOFOLLOW, 0)?
        }
        Err(e) => return Err(e),
    };
    let opened = fstat(&fd)?;
    if opened.id != stat.id || !opened.is_file() {
        return Ok(Err(opened));
    }
    Ok(Ok((fd, opened)))
}

/// `lstat` of one entry of `dir`: a symbolic link is described, not followed.
pub(crate) fn lstat_at(dir: &OwnedFd, name: &str) -> io::Result<Stat> {
    let name = component(name)?;
    // SAFETY: an all-zero stat is a valid value of this plain C struct.
    let mut raw: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: the name is a live C string and fstatat writes one live stat.
    check(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut raw,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(Stat::from(&raw))
}

pub(crate) fn fstat(fd: impl std::os::fd::AsFd) -> io::Result<Stat> {
    // SAFETY: an all-zero stat is a valid value of this plain C struct.
    let mut raw: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes one live stat for a descriptor the caller borrows.
    check(unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut raw) })?;
    Ok(Stat::from(&raw))
}

/// The target of the symbolic link `name` in `dir`.
pub(crate) fn readlinkat(dir: &OwnedFd, name: &str) -> io::Result<Vec<u8>> {
    let name = component(name)?;
    let mut buffer = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the pointer and length describe the live buffer, and the name is a live C string.
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(n as usize);
    Ok(buffer)
}

/// Renames `from` to `to`, both entries of `dir`, replacing `to` atomically.
pub(crate) fn renameat(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    let (from, to) = (component(from)?, component(to)?);
    // SAFETY: both names are live C strings relative to a directory the caller owns.
    check(unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) })?;
    Ok(())
}

/// Renames `from` to `to`, both entries of `dir`, failing with `EEXIST` rather than replace an
/// entry: `renameat2(RENAME_NOREPLACE)`, or where the file system lacks it a hard link, which
/// never replaces either, and an unlink of `from`.
pub(crate) fn rename_noreplace(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    const RENAME_NOREPLACE: libc::c_uint = 1;
    let (from_c, to_c) = (component(from)?, component(to)?);
    let fd = dir.as_raw_fd();
    // SAFETY: renameat2 takes two live C strings relative to a directory the caller owns.
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            from_c.as_ptr(),
            fd,
            to_c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
        return Err(error);
    }
    // SAFETY: linkat takes two live C strings relative to a directory the caller owns.
    check(unsafe { libc::linkat(fd, from_c.as_ptr(), fd, to_c.as_ptr(), 0) })?;
    unlinkat(dir, from)
}

/// Explicit durability choice for atomic temporary-file publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    /// Do not fsync before rename (used for rollback or non-durable patch commits).
    None,
    /// Flush file contents and size (`sync_data`) before rename; skips directory fsync.
    /// Appropriate for rebuildable content-addressed cache entries verified by digest.
    SyncData,
    /// Flush file data and metadata (`sync_all`) before rename.
    SyncAll,
}

/// Writes `data` to a fresh temporary file `temp_name` in `dir` opened with
/// `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` at mode `0o600`, runs `prepare` (e.g.
/// group/mode settlement), flushes per `durability`, and returns `(st_dev, st_ino)`.
/// Unlinks `temp_name` on any error.
pub(crate) fn stage_atomic_temp(
    dir: &OwnedFd,
    temp_name: &str,
    data: &[u8],
    durability: Durability,
    prepare: impl FnOnce(&std::fs::File, &OwnedFd) -> io::Result<()>,
) -> io::Result<(u64, u64)> {
    use std::io::Write as _;

    struct TempGuard<'a> {
        dir: &'a OwnedFd,
        name: &'a str,
        armed: bool,
    }
    impl Drop for TempGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = unlinkat(self.dir, self.name);
            }
        }
    }

    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = openat(dir, temp_name, flags, 0o600)?;
    let mut guard = TempGuard {
        dir,
        name: temp_name,
        armed: true,
    };
    let mut file = std::fs::File::from(fd.try_clone()?);
    file.write_all(data)?;
    prepare(&file, &fd)?;
    match durability {
        Durability::None => {}
        Durability::SyncData => file.sync_data()?,
        Durability::SyncAll => file.sync_all()?,
    }
    let stat = fstat(&fd)?;
    drop(file);
    guard.armed = false;
    Ok(stat.id)
}

/// Atomically renames a staged temporary file `temp_name` to `name` in `dir`, unlinking
/// `temp_name` if the rename fails.
pub(crate) fn commit_atomic_temp(
    dir: &OwnedFd,
    temp_name: &str,
    name: &str,
    replace: bool,
) -> io::Result<()> {
    let renamed = if replace {
        renameat(dir, temp_name, name)
    } else {
        rename_noreplace(dir, temp_name, name)
    };
    if let Err(e) = renamed {
        let _ = unlinkat(dir, temp_name);
        return Err(e);
    }
    Ok(())
}

/// Writes `data` to `temp_name` and atomically publishes it as `name` in `dir` with an
/// explicit `replace` and `durability` contract.
pub(crate) fn publish_atomic(
    dir: &OwnedFd,
    temp_name: &str,
    name: &str,
    data: &[u8],
    replace: bool,
    durability: Durability,
    prepare: impl FnOnce(&std::fs::File, &OwnedFd) -> io::Result<()>,
) -> io::Result<(u64, u64)> {
    let id = stage_atomic_temp(dir, temp_name, data, durability, prepare)?;
    commit_atomic_temp(dir, temp_name, name, replace)?;
    Ok(id)
}

/// Removes the empty directory `name` of `dir`.
pub(crate) fn rmdirat(dir: &OwnedFd, name: &str) -> io::Result<()> {
    let name = component(name)?;
    // SAFETY: the name is a live C string relative to a directory the caller owns.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) })?;
    Ok(())
}

/// Changes an open file's owner and group; `u32::MAX` leaves one as it is.
pub(crate) fn fchown(fd: &OwnedFd, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: fchown takes only integers, on a descriptor the caller owns.
    check(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })?;
    Ok(())
}

/// Removes the non-directory entry `name` of `dir`.
pub(crate) fn unlinkat(dir: &OwnedFd, name: &str) -> io::Result<()> {
    let name = component(name)?;
    // SAFETY: the name is a live C string relative to a directory the caller owns.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })?;
    Ok(())
}

pub(crate) fn mkdirat(dir: &OwnedFd, name: &str, mode: u32) -> io::Result<()> {
    let name = component(name)?;
    // SAFETY: the name is a live C string relative to a directory the caller owns.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) })?;
    Ok(())
}

/// Sends `signal` to process group `group`; a vanished group is not an error.
pub(crate) fn kill_group(group: libc::pid_t, signal: libc::c_int) {
    if group > 1 {
        // SAFETY: kill takes only integers. The group is one a warm step started and its leader
        // is not reaped while this may be called, so the group ID names that step's processes.
        unsafe { libc::kill(-group, signal) };
    }
}

/// Waits until child `pid` has exited, without reaping it, so its process group ID stays
/// valid for [`kill_group`] until the caller reaps it.
pub(crate) fn await_exit(pid: libc::pid_t) -> io::Result<()> {
    loop {
        // SAFETY: an all-zero siginfo_t is a valid value of this plain C struct.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid writes one live siginfo_t.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// The calling process's effective user ID.
pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components_refuse_separators_and_nul() {
        assert!(component("a").is_ok());
        assert!(component("").is_err());
        assert!(component("a/b").is_err());
        assert!(component("a\0b").is_err());
    }

    #[test]
    fn only_regular_files_are_opened_for_io() {
        let base = std::env::temp_dir().join(format!("sw-guestd-regular-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = open_dir_path(base.to_str().unwrap()).unwrap();
        drop(openat(&dir, "f", libc::O_WRONLY | libc::O_CREAT, 0o600).unwrap());
        let (_, stat) = open_regular(&dir, "f").unwrap().unwrap();
        assert!(stat.is_file());
        // A FIFO with no writer would block a plain open; it is described, never opened.
        let fifo = std::ffi::CString::new(base.join("p").to_str().unwrap()).unwrap();
        // SAFETY: the path is a live C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(open_regular(&dir, "p").unwrap().unwrap_err().kind(), "fifo");
        std::os::unix::fs::symlink("f", base.join("l")).unwrap();
        assert_eq!(
            open_regular(&dir, "l").unwrap().unwrap_err().kind(),
            "symlink"
        );
        let dev = open_dir_path("/dev").unwrap();
        assert_eq!(
            open_regular(&dev, "null").unwrap().unwrap_err().kind(),
            "char_device"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn calls_work_relative_to_a_directory() {
        let base = std::env::temp_dir().join(format!("sw-guestd-fsys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dir = open_dir_path(base.to_str().unwrap()).unwrap();
        mkdirat(&dir, "sub", 0o755).unwrap();
        assert!(lstat_at(&dir, "sub").unwrap().is_dir());
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        drop(openat(&dir, "f", flags, 0o600).unwrap());
        renameat(&dir, "f", "g").unwrap();
        let stat = lstat_at(&dir, "g").unwrap();
        assert!(stat.is_file() && stat.permissions() == 0o600 && stat.kind() == "file");
        std::os::unix::fs::symlink("g", base.join("link")).unwrap();
        assert!(lstat_at(&dir, "link").unwrap().is_symlink());
        assert_eq!(readlinkat(&dir, "link").unwrap(), b"g");
        assert!(openat(&dir, "link", libc::O_RDONLY | libc::O_NOFOLLOW, 0).is_err());
        // A no-replace rename refuses an existing name and keeps both files.
        drop(openat(&dir, "h", flags, 0o600).unwrap());
        let refused = rename_noreplace(&dir, "h", "g").unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EEXIST));
        rename_noreplace(&dir, "h", "i").unwrap();
        assert!(lstat_at(&dir, "h").is_err() && lstat_at(&dir, "i").is_ok());
        unlinkat(&dir, "g").unwrap();
        assert!(lstat_at(&dir, "g").is_err());
        rmdirat(&dir, "sub").unwrap();
        assert!(lstat_at(&dir, "sub").is_err());
        assert!(open_dir_path(base.join("link").to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
