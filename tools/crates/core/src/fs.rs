//! Filesystem queries, safe lock/append opening, and process-group liveness built on `rustix`.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use crate::ToolsError;
use crate::atomic::ensure_dir;
use crate::time::{monotonic_elapsed, sleep_blocking};

/// Returns the free bytes available to unprivileged users on the filesystem holding `path`.
#[cfg(unix)]
pub fn free_bytes(path: &Path) -> Result<u64, ToolsError> {
    let st = rustix::fs::statvfs(path)
        .map_err(|e| ToolsError::io(path, std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    let block_size = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    Ok(st.f_bavail.saturating_mul(block_size))
}

/// Non-Unix stub returning zero.
#[cfg(not(unix))]
pub fn free_bytes(_path: &Path) -> Result<u64, ToolsError> {
    Ok(0)
}

/// Opens (creating if missing, never replacing an existing inode) a lock file at `path`.
///
/// Using `O_CREAT | O_RDWR | O_CLOEXEC` directly eliminates the TOCTOU race where two
/// callers create and rename different inodes before calling `flock`.
#[cfg(unix)]
pub fn open_lock_file(path: &Path, file_mode: u32, dir_mode: u32) -> Result<File, ToolsError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let flags = rustix::fs::OFlags::CREATE | rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC;
    let mode = rustix::fs::Mode::from_raw_mode(file_mode as _);
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, mode)
        .map_err(|e| ToolsError::io(path, std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    Ok(File::from(fd))
}

/// Opens (creating if missing, never replacing an existing inode) a file in `O_APPEND` mode.
#[cfg(unix)]
pub fn open_append_file(path: &Path, file_mode: u32, dir_mode: u32) -> Result<File, ToolsError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;
    let flags = rustix::fs::OFlags::CREATE
        | rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::APPEND
        | rustix::fs::OFlags::CLOEXEC;
    let mode = rustix::fs::Mode::from_raw_mode(file_mode as _);
    let fd = rustix::fs::openat(rustix::fs::CWD, path, flags, mode)
        .map_err(|e| ToolsError::io(path, std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    Ok(File::from(fd))
}

/// Acquires an exclusive advisory flock on `file` (blocking or non-blocking).
#[cfg(unix)]
pub fn flock_exclusive(file: &File, non_blocking: bool) -> Result<bool, ToolsError> {
    use rustix::fs::{FlockOperation, flock};
    let op = if non_blocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    match flock(file, op) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) if non_blocking => Ok(false),
        Err(e) => Err(ToolsError::Message(format!(
            "flock failed: {}",
            std::io::Error::from_raw_os_error(e.raw_os_error())
        ))),
    }
}

/// Acquires a shared advisory flock on `file` (blocking or non-blocking).
#[cfg(unix)]
pub fn flock_shared(file: &File, non_blocking: bool) -> Result<bool, ToolsError> {
    use rustix::fs::{FlockOperation, flock};
    let op = if non_blocking {
        FlockOperation::NonBlockingLockShared
    } else {
        FlockOperation::LockShared
    };
    match flock(file, op) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::WOULDBLOCK) if non_blocking => Ok(false),
        Err(e) => Err(ToolsError::Message(format!(
            "flock shared failed: {}",
            std::io::Error::from_raw_os_error(e.raw_os_error())
        ))),
    }
}

/// Releases an advisory flock on `file`.
#[cfg(unix)]
pub fn flock_unlock(file: &File) -> Result<(), ToolsError> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::Unlock).map_err(|e| {
        ToolsError::Message(format!(
            "funlock failed: {}",
            std::io::Error::from_raw_os_error(e.raw_os_error())
        ))
    })
}

/// Checks whether a process with `pid` is currently alive on Unix.
#[cfg(unix)]
pub fn process_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(p) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    match rustix::process::test_kill_process(p) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => true,
        Err(_) => false,
    }
}

/// Checks whether any process in Unix process group `pgid` is currently alive.
#[cfg(unix)]
pub fn group_alive(pgid: i32) -> bool {
    if pgid <= 0 {
        return false;
    }
    let Some(p) = rustix::process::Pid::from_raw(pgid) else {
        return false;
    };
    match rustix::process::test_kill_process_group(p) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => true,
        Err(_) => false,
    }
}

/// Sends `SIGTERM` to Unix process group `pgid`, waits up to `grace` for all processes in the
/// group to exit, and escalates to `SIGKILL` if any process remains alive.
#[cfg(unix)]
pub fn terminate_pgid(pgid: i32, grace: Duration) -> bool {
    if pgid <= 0 {
        return false;
    }
    let Some(p) = rustix::process::Pid::from_raw(pgid) else {
        return false;
    };
    if !group_alive(pgid) {
        return false;
    }
    let _ = rustix::process::kill_process_group(p, rustix::process::Signal::TERM);
    let deadline = monotonic_elapsed().saturating_add(grace);
    while monotonic_elapsed() < deadline {
        if !group_alive(pgid) {
            return true;
        }
        sleep_blocking(Duration::from_millis(20));
    }
    if group_alive(pgid) {
        let _ = rustix::process::kill_process_group(p, rustix::process::Signal::KILL);
        let kill_deadline = monotonic_elapsed().saturating_add(Duration::from_millis(500));
        while monotonic_elapsed() < kill_deadline && group_alive(pgid) {
            sleep_blocking(Duration::from_millis(10));
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_bytes_returns_nonzero_for_tempdir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bytes = free_bytes(dir.path()).expect("free_bytes");
        assert!(bytes > 0);
    }

    #[cfg(unix)]
    #[test]
    fn process_alive_detects_self() {
        assert!(process_alive(std::process::id()));
    }

    #[cfg(unix)]
    #[test]
    fn open_lock_file_preserves_existing_inode() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sub").join("shared.lock");
        let f1 = open_lock_file(&path, 0o600, 0o700).expect("open 1");
        let f2 = open_lock_file(&path, 0o600, 0o700).expect("open 2");
        assert_eq!(
            f1.metadata().expect("m1").ino(),
            f2.metadata().expect("m2").ino()
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_alive_rejects_nonpositive_and_detects_current_pgid() {
        assert!(!group_alive(0));
        assert!(!group_alive(-1));
        let cur = rustix::process::getpgrp().as_raw_nonzero().get();
        assert!(group_alive(cur));
    }
}
