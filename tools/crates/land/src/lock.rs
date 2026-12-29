//! Advisory flock-based locks backed by `sw_tools_core::fs`.

use std::fmt::Write as _;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sw_tools_core::fs::{flock_exclusive, flock_shared, flock_unlock};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};

use crate::LandError;
use crate::state::{BRANCH_LOCKS_DIR, LOCK_FILE, State};

/// Held exclusive advisory flock. Released automatically on drop.
#[derive(Debug)]
pub(crate) struct Lock {
    file: Option<File>,
}

impl Lock {
    /// Releases the lock and closes the file descriptor.
    pub(crate) fn release(mut self) -> Result<(), LandError> {
        self.release_inner()
    }

    fn release_inner(&mut self) -> Result<(), LandError> {
        if let Some(file) = self.file.take() {
            flock_unlock(&file)?;
        }
        Ok(())
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.release_inner();
    }
}

impl State {
    pub(crate) fn queue_lock(&self) -> PathBuf {
        self.path(LOCK_FILE)
    }

    pub(crate) fn branch_lock(&self, branch: &str) -> PathBuf {
        let stripped = branch.strip_prefix("refs/heads/").unwrap_or(branch);
        let name = path_escape(stripped);
        self.dir.join(BRANCH_LOCKS_DIR).join(format!("{name}.lock"))
    }
}

/// Percent-encodes `s` matching Go's `url.PathEscape` for safe lock filenames.
pub(crate) fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b'=' | b':' | b'@'
            )
        {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Opens or creates a lock file without replacing an existing file's inode.
fn open_lock_file(path: &Path) -> Result<File, LandError> {
    Ok(sw_tools_core::fs::open_lock_file(path, 0o644, 0o755)?)
}

/// Attempts to acquire an exclusive lock without blocking.
pub(crate) fn try_lock(path: &Path) -> Result<Option<Lock>, LandError> {
    let file = open_lock_file(path)?;
    if flock_exclusive(&file, true)? {
        Ok(Some(Lock { file: Some(file) }))
    } else {
        Ok(None)
    }
}

/// Acquires a shared lock, polling with `cancel` support when contended.
pub(crate) fn take_shared_lock(
    path: &Path,
    cancel: Option<&Arc<AtomicBool>>,
    waiting: impl FnOnce(),
) -> Result<(Lock, Duration), LandError> {
    let file = open_lock_file(path)?;
    if flock_shared(&file, true)? {
        return Ok((Lock { file: Some(file) }, Duration::ZERO));
    }
    waiting();
    let began = monotonic_elapsed();
    let step = Duration::from_millis(15);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(LandError::Message("interrupted".to_owned()));
        }
        if flock_shared(&file, true)? {
            return Ok((
                Lock { file: Some(file) },
                monotonic_elapsed().saturating_sub(began),
            ));
        }
        sleep_blocking(step);
    }
}

/// Acquires an exclusive lock, trying non-blocking first and polling with `cancel` support.
///
/// Calls `waiting()` once if the lock is initially contended. Returns the lock and the
/// monotonic elapsed wait duration.
pub(crate) fn take_lock(
    path: &Path,
    cancel: Option<&Arc<AtomicBool>>,
    waiting: impl FnOnce(),
) -> Result<(Lock, Duration), LandError> {
    if let Some(lock) = try_lock(path)? {
        return Ok((lock, Duration::ZERO));
    }
    let file = open_lock_file(path)?;
    waiting();
    let began = monotonic_elapsed();
    let step = Duration::from_millis(15);
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(LandError::Message("interrupted".to_owned()));
        }
        if flock_exclusive(&file, true)? {
            return Ok((
                Lock { file: Some(file) },
                monotonic_elapsed().saturating_sub(began),
            ));
        }
        sleep_blocking(step);
    }
}
