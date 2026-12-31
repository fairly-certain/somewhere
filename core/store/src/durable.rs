//! Files beside a store that must survive a power loss but are not SQLite's: a daemon's
//! identity, a restore's marker, a store renamed aside. SQLite syncs its own files. A file
//! written with `std::fs` is not on stable storage until it is synced, and a new name, a
//! rename or a removal is not until its folder is synced.
//!
//! - [`replace`] writes a temporary sibling, syncs it, renames it over the target and syncs
//!   the folder. A power loss leaves the old file or the new one whole, never a part.
//! - [`create`] writes a new file and syncs it, [`create_private`] opens a new `0600` file
//!   for a caller to stream into, [`replace_private`] publishes `0600` state files through
//!   an exclusive sibling temp file, and [`read_bounded_nofollow`] reads a bounded regular
//!   file while refusing symlinks.
//! - [`sync`] syncs a file someone else wrote, such as a checkpoint export's capture.
//! - [`rename`] and [`remove`] sync the folder after the change.
//! - [`sync_folder`] syncs a folder, which `File::sync_all` on its handle does on Linux and the
//!   Mac without unsafe code.
//!
//! Under the `faults` feature each sync and rename is reported to an observer
//! ([`crate::faults::observe`]), so the power-loss model knows what reached stable storage, and
//! a planted bug can skip the syncs ([`crate::faults::skip_durable_syncs`]).

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::StoreError;

static PRIVATE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The folder a path lives in: its parent, or the current folder for a bare name.
pub(crate) fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Stage at which [`replace_staged`] failed.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError {
    /// Failed before `rename` published the new file; the previous file remains on disk.
    #[error(transparent)]
    BeforePublish(StoreError),
    /// `rename` succeeded and the new file is already published on disk, but syncing its
    /// parent folder failed.
    #[error(transparent)]
    AfterPublish(StoreError),
}

/// Writes `bytes` to `path` so a power loss leaves either the old file or the new one.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    replace_staged(path, bytes).map_err(|err| match err {
        ReplaceError::BeforePublish(source) | ReplaceError::AfterPublish(source) => source,
    })
}

/// Writes `bytes` to `path` via a synced sibling temp file, `rename`, and parent-folder sync,
/// distinguishing failures before `rename` from failures of the post-rename directory sync.
pub fn replace_staged(path: &Path, bytes: &[u8]) -> Result<(), ReplaceError> {
    if let Some(err) = report::take_next_error(path) {
        return Err(ReplaceError::BeforePublish(StoreError::io(path, err)));
    }
    let temporary = crate::sibling(path, ".tmp");
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): durable's replace writes its temporary file"
        )]
        let mut file = File::create(&temporary)
            .map_err(|e| ReplaceError::BeforePublish(StoreError::io(&temporary, e)))?;
        file.write_all(bytes)
            .map_err(|e| ReplaceError::BeforePublish(StoreError::io(&temporary, e)))?;
        sync_file(&file, &temporary).map_err(ReplaceError::BeforePublish)?;
    }
    if let Some(err) = report::take_next_error(&temporary) {
        return Err(ReplaceError::BeforePublish(StoreError::io(&temporary, err)));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): durable's rename, then the folder's sync"
    )]
    std::fs::rename(&temporary, path)
        .map_err(|e| ReplaceError::BeforePublish(StoreError::io(&temporary, e)))?;
    report::renamed(&temporary, path);
    sync_folder(folder_of(path)).map_err(ReplaceError::AfterPublish)
}

/// Writes `bytes` to `path`, which must not exist yet, and syncs the file. Its name is durable
/// only once its folder is synced.
pub fn create(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(err) = report::take_next_error(path) {
        return Err(StoreError::io(path, err));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): durable's create makes a new file"
    )]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| StoreError::io(path, e))?;
    file.write_all(bytes).map_err(|e| StoreError::io(path, e))?;
    sync_file(&file, path)
}

/// Creates a new file at `path`, which must not exist yet, readable and writable by its owner
/// alone (mode `0600` on Unix), and answers it open for writing. The caller syncs what it
/// writes, and its name is durable only once its folder is synced, as [`rename`] does.
pub fn create_private(path: &Path) -> Result<File, StoreError> {
    if let Some(err) = report::take_next_error(path) {
        return Err(StoreError::io(path, err));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): durable's create_private makes a new 0600 file"
    )]
    let file = options.open(path).map_err(|e| StoreError::io(path, e))?;
    Ok(file)
}

/// Atomically and durably replaces `path` with `bytes` through a fresh `0600` sibling temp file
/// created with `O_CREAT | O_EXCL` (`create_new`), refusing an existing symlink or non-regular
/// target. Writes all bytes, syncs the file, atomically renames it over `path`, and syncs the
/// parent directory.
pub fn replace_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    check_private_target(path, false)?;
    let parent = folder_of(path);
    std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent, e))?;
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let pid = std::process::id();
    let mut tmp = None;
    for _ in 0..1024 {
        let seq = PRIVATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{base}.{pid}.{seq}.tmp"));
        match create_private(&candidate) {
            Ok(file) => {
                tmp = Some((candidate, file));
                break;
            }
            Err(StoreError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    let Some((tmp_path, file)) = tmp else {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not allocate a unique private temp file",
            ),
        ));
    };
    let mut cleanup = TempCleanup(Some(tmp_path.clone()));
    let result = finish_private_replace(path, &tmp_path, file, bytes);
    if result.is_ok() {
        cleanup.0 = None;
    }
    result
}

/// Like [`replace_private`], staging through an explicit sibling temporary path `tmp`.
///
/// Used by lock-exclusive state-file publication so stale regular temp files from a prior crash
/// are cleaned up safely while non-regular obstacles (directories, symlinks) fail closed via
/// `create_new`.
pub fn replace_private_with_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    check_private_target(path, false)?;
    let parent = folder_of(path);
    std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent, e))?;
    clear_stale_regular_tmp(tmp)?;
    let file = create_private(tmp)?;
    let mut cleanup = TempCleanup(Some(tmp.to_path_buf()));
    let result = finish_private_replace(path, tmp, file, bytes);
    if result.is_ok() {
        cleanup.0 = None;
    }
    result
}

/// Atomically replaces `path` with `bytes` through an explicit sibling temporary path `tmp`,
/// permitting an existing symlink entry at `path` only after the caller has validated it is a
/// safe contained pointer target.
///
/// Still refuses non-regular non-symlink obstacles (such as directories) at `path`, creates
/// `tmp` exclusively with `O_CREAT | O_EXCL` (`0600`), syncs, atomically renames over `path`
/// without following any symlink at `path`, and syncs the parent directory.
pub fn replace_pointer_with_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    check_private_target(path, true)?;
    let parent = folder_of(path);
    std::fs::create_dir_all(parent).map_err(|e| StoreError::io(parent, e))?;
    clear_stale_regular_tmp(tmp)?;
    let file = create_private(tmp)?;
    let mut cleanup = TempCleanup(Some(tmp.to_path_buf()));
    let result = finish_private_replace(path, tmp, file, bytes);
    if result.is_ok() {
        cleanup.0 = None;
    }
    result
}

fn clear_stale_regular_tmp(tmp: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(tmp) {
        Ok(meta) if meta.file_type().is_file() => {
            std::fs::remove_file(tmp).map_err(|e| StoreError::io(tmp, e))
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(StoreError::io(
            tmp,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink temp file: {}", tmp.display()),
            ),
        )),
        Ok(_) => Err(StoreError::io(
            tmp,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular temp file: {}", tmp.display()),
            ),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io(tmp, err)),
    }
}

struct TempCleanup(Option<PathBuf>);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn check_private_target(path: &Path, allow_symlink: bool) -> Result<(), StoreError> {
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state file");
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if allow_symlink {
                Ok(())
            } else {
                Err(StoreError::io(
                    path,
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("refusing symlink {label}: {}", path.display()),
                    ),
                ))
            }
        }
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular {label}: {}", path.display()),
            ),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io(path, err)),
    }
}

fn finish_private_replace(
    path: &Path,
    tmp: &Path,
    mut file: File,
    bytes: &[u8],
) -> Result<(), StoreError> {
    file.write_all(bytes).map_err(|e| StoreError::io(tmp, e))?;
    sync_file(&file, tmp)?;
    drop(file);
    rename(tmp, path)
}

/// Reads `path` safely with a hard upper bound of `max` bytes, returning `Ok(None)` when absent.
///
/// Refuses symlinks (via `symlink_metadata` and `O_NOFOLLOW`), non-regular files, concurrent
/// file replacement (via dev/ino re-check), and files larger than `max`.
pub fn read_bounded_nofollow(path: &Path, max: u64) -> Result<Option<Vec<u8>>, StoreError> {
    use std::io::Read as _;

    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state file");
    let pre = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(StoreError::io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing symlink {label}: {}", path.display()),
                ),
            ));
        }
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(StoreError::io(path, err)),
    };
    if !pre.file_type().is_file() {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing non-regular {label}: {}", path.display()),
            ),
        ));
    }
    if pre.len() > max {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{label} exceeds {max} bytes: {}", path.display()),
            ),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if O_NOFOLLOW != 0 {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(O_NOFOLLOW);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): bounded state-file reader opens with O_NOFOLLOW and verifies regular-file dev/ino"
    )]
    let file = opts.open(path).map_err(|err| StoreError::io(path, err))?;
    let post = file.metadata().map_err(|err| StoreError::io(path, err))?;
    if !post.file_type().is_file() || !same_file(&pre, &post) {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing changed or non-regular {label}: {}",
                    path.display()
                ),
            ),
        ));
    }
    if post.len() > max {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{label} exceeds {max} bytes: {}", path.display()),
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(post.len()).unwrap_or(0));
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| StoreError::io(path, err))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{label} exceeds {max} bytes: {}", path.display()),
            ),
        ));
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.file_type() == b.file_type()
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0x20000;

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "linux"
)))]
const O_NOFOLLOW: i32 = 0;

/// Syncs the file at `path`, which someone else wrote, and answers its size in bytes. Its
/// name is durable only once its folder is synced.
pub fn sync(path: &Path) -> Result<u64, StoreError> {
    let file = File::open(path).map_err(|e| StoreError::io(path, e))?;
    sync_file(&file, path)?;
    Ok(file.metadata().map_err(|e| StoreError::io(path, e))?.len())
}

/// Renames `from` to `to` in one folder and syncs the folder.
pub fn rename(from: &Path, to: &Path) -> Result<(), StoreError> {
    if let Some(err) = report::take_next_error(from) {
        return Err(StoreError::io(from, err));
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "home(files): durable's rename, then the folder's sync"
    )]
    std::fs::rename(from, to).map_err(|e| StoreError::io(from, e))?;
    report::renamed(from, to);
    sync_folder(folder_of(to))
}

/// Removes `path`, if it is there, and syncs its folder.
pub fn remove(path: &Path) -> Result<(), StoreError> {
    if let Some(err) = report::take_next_error(path) {
        return Err(StoreError::io(path, err));
    }
    match std::fs::remove_file(path) {
        Ok(()) => sync_folder(folder_of(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(path, e)),
    }
}

/// Removes a rebuildable cache database along with its `-wal`, `-shm` and `-journal` sidecars.
pub(crate) fn remove_with_sidecars(path: &Path) -> Result<(), StoreError> {
    for extra in ["-wal", "-shm", "-journal"] {
        remove(&crate::sibling(path, extra))?;
    }
    remove(path)
}

/// Reads the SQLite header's `application_id` (offset 68..72, big-endian) directly from disk
/// so `open_rebuildable` still refuses a foreign SQLite database even when a corrupt hot
/// journal prevents SQLite from opening it.
pub(crate) fn foreign_sqlite_header(path: &Path, expected_id: i32) -> Option<i32> {
    use std::io::Read as _;
    let mut file = File::open(path).ok()?;
    let mut header = [0u8; 72];
    file.read_exact(&mut header).ok()?;
    if header.get(..16)? != b"SQLite format 3\0" {
        return None;
    }
    let id_bytes: [u8; 4] = header.get(68..72)?.try_into().ok()?;
    let app_id = i32::from_be_bytes(id_bytes);
    (app_id != 0 && app_id != expected_id).then_some(app_id)
}

/// Syncs `folder`, so the names it holds now survive a power loss.
pub fn sync_folder(folder: &Path) -> Result<(), StoreError> {
    if report::skips_syncs(folder) {
        return Ok(());
    }
    if let Some(err) =
        report::take_next_folder_sync_error(folder).or_else(|| report::take_next_sync_error(folder))
    {
        return Err(StoreError::io(folder, err));
    }
    File::open(folder)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| StoreError::io(folder, e))?;
    report::folder_synced(folder);
    Ok(())
}

fn sync_file(file: &File, path: &Path) -> Result<(), StoreError> {
    if report::skips_syncs(path) {
        return Ok(());
    }
    if let Some(err) = report::take_next_sync_error(path) {
        return Err(StoreError::io(path, err));
    }
    file.sync_all().map_err(|e| StoreError::io(path, e))?;
    report::file_synced(path);
    Ok(())
}

#[cfg(feature = "faults")]
pub use crate::faults::{
    clear_injected_errors, inject_next_error, inject_next_error_under,
    inject_next_folder_sync_error_under, inject_next_io_error, inject_next_io_error_under,
    inject_next_sync_error, inject_next_sync_error_under,
};

#[cfg(all(test, not(feature = "faults")))]
pub use report::{
    clear_injected_errors, inject_next_error, inject_next_error_under,
    inject_next_folder_sync_error_under, inject_next_io_error, inject_next_io_error_under,
    inject_next_sync_error, inject_next_sync_error_under,
};

#[cfg(feature = "faults")]
mod report {
    pub(super) use crate::faults::{
        file_synced, folder_synced, renamed, skips_syncs, take_next_error,
        take_next_folder_sync_error, take_next_sync_error,
    };
}

#[cfg(all(test, not(feature = "faults")))]
mod report {
    use std::collections::VecDeque;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static NEXT_ERRORS: Mutex<VecDeque<(Option<PathBuf>, io::Error)>> = Mutex::new(VecDeque::new());
    static NEXT_SYNC_ERRORS: Mutex<VecDeque<(Option<PathBuf>, io::Error)>> =
        Mutex::new(VecDeque::new());
    static NEXT_FOLDER_SYNC_ERRORS: Mutex<VecDeque<(Option<PathBuf>, io::Error)>> =
        Mutex::new(VecDeque::new());

    fn push_error(
        queue: &Mutex<VecDeque<(Option<PathBuf>, io::Error)>>,
        folder: Option<PathBuf>,
        err: io::Error,
    ) {
        queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back((folder, err));
    }

    fn take_matching_error(
        queue: &Mutex<VecDeque<(Option<PathBuf>, io::Error)>>,
        path: &Path,
    ) -> Option<io::Error> {
        let mut entries = queue.lock().unwrap_or_else(PoisonError::into_inner);
        let idx = entries
            .iter()
            .position(|(folder, _)| folder.as_deref().is_none_or(|f| path.starts_with(f)))?;
        entries.remove(idx).map(|(_, err)| err)
    }

    /// Queues an `io::ErrorKind` for the next durable operation in unit tests.
    pub fn inject_next_error(kind: io::ErrorKind) {
        inject_next_io_error(io::Error::from(kind));
    }

    /// Queues an `io::ErrorKind` for the next durable operation under `folder` in unit tests.
    pub fn inject_next_error_under(folder: &Path, kind: io::ErrorKind) {
        inject_next_io_error_under(folder, io::Error::from(kind));
    }

    /// Queues an exact `io::Error` for the next durable operation in unit tests.
    pub fn inject_next_io_error(err: io::Error) {
        push_error(&NEXT_ERRORS, None, err);
    }

    /// Queues an exact `io::Error` for the next durable operation under `folder` in unit tests.
    pub fn inject_next_io_error_under(folder: &Path, err: io::Error) {
        push_error(&NEXT_ERRORS, Some(folder.to_path_buf()), err);
    }

    /// Queues an `io::Error` for the next file or folder sync in unit tests.
    pub fn inject_next_sync_error(err: io::Error) {
        push_error(&NEXT_SYNC_ERRORS, None, err);
    }

    /// Queues an `io::Error` for the next file or folder sync under `folder` in unit tests.
    pub fn inject_next_sync_error_under(folder: &Path, err: io::Error) {
        push_error(&NEXT_SYNC_ERRORS, Some(folder.to_path_buf()), err);
    }

    /// Queues an `io::Error` specifically for the next directory `sync_folder` under `folder`.
    pub fn inject_next_folder_sync_error_under(folder: &Path, err: io::Error) {
        push_error(&NEXT_FOLDER_SYNC_ERRORS, Some(folder.to_path_buf()), err);
    }

    /// Clears queued error injections in unit tests.
    pub fn clear_injected_errors() {
        NEXT_ERRORS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        NEXT_SYNC_ERRORS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        NEXT_FOLDER_SYNC_ERRORS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub(super) fn file_synced(_: &Path) {}
    pub(super) fn folder_synced(_: &Path) {}
    pub(super) fn renamed(_: &Path, _: &Path) {}
    pub(super) fn skips_syncs(_: &Path) -> bool {
        false
    }
    pub(super) fn take_next_error(path: &Path) -> Option<io::Error> {
        take_matching_error(&NEXT_ERRORS, path)
    }
    pub(super) fn take_next_sync_error(path: &Path) -> Option<io::Error> {
        take_matching_error(&NEXT_SYNC_ERRORS, path)
    }
    pub(super) fn take_next_folder_sync_error(folder: &Path) -> Option<io::Error> {
        take_matching_error(&NEXT_FOLDER_SYNC_ERRORS, folder)
    }
}

#[cfg(test)]
mod private_replace_tests {
    use super::*;

    #[test]
    fn replace_private_writes_0600_atomically_without_leaking_temps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret.conf");
        replace_private(&path, b"first").expect("first replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        replace_private(&path, b"second").expect("second replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"second");
        let temps: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(temps.is_empty(), "temp files leaked: {temps:?}");
    }

    #[cfg(unix)]
    #[test]
    fn replace_private_with_tmp_recovers_stale_regular_tmp_but_refuses_symlink_tmp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        let tmp = dir.path().join(".state.upgrade.tmp");
        std::fs::write(&tmp, b"stale from a crash").expect("write stale tmp");

        replace_private_with_tmp(&path, &tmp, b"fresh").expect("stale regular tmp recovers");
        assert_eq!(std::fs::read(&path).expect("read"), b"fresh");
        assert!(!tmp.exists(), "temp must be renamed away");

        let target = dir.path().join("target");
        std::fs::write(&target, b"outside").expect("write target");
        std::os::unix::fs::symlink(&target, &tmp).expect("symlink tmp");
        let err = replace_private_with_tmp(&path, &tmp, b"overwrite")
            .expect_err("symlink tmp must be refused");
        assert!(
            err.to_string().contains("refusing symlink temp file"),
            "{err}"
        );
        assert_eq!(std::fs::read(&target).expect("read"), b"outside");

        std::fs::remove_file(&tmp).expect("rm symlink");
        std::fs::create_dir(&tmp).expect("mkdir tmp");
        let err = replace_private_with_tmp(&path, &tmp, b"overwrite")
            .expect_err("directory tmp must be refused");
        assert!(
            err.to_string().contains("refusing non-regular temp file"),
            "{err}"
        );
        assert!(tmp.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn replace_private_refuses_symlinks_but_pointer_replace_replaces_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        std::fs::write(&target, b"secret").expect("write target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let err = replace_private(&link, b"overwrite").expect_err("must refuse symlink");
        assert!(err.to_string().contains("refusing symlink"), "{err}");
        assert_eq!(std::fs::read(&target).expect("read"), b"secret");

        let tmp = dir.path().join("ptr.tmp");
        replace_pointer_with_tmp(&link, &tmp, b"next").expect("pointer replace");
        assert!(
            std::fs::symlink_metadata(&link)
                .expect("meta")
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read(&link).expect("read"), b"next");
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_nofollow_refuses_symlinks_and_oversized_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"secret").expect("write");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        let err = read_bounded_nofollow(&link, 64).expect_err("must refuse symlink");
        assert!(err.to_string().contains("refusing symlink"), "{err}");
        assert_eq!(
            read_bounded_nofollow(&dir.path().join("missing"), 64).expect("missing"),
            None
        );
        let big = dir.path().join("big");
        std::fs::write(&big, vec![b'x'; 129]).expect("write big");
        let err = read_bounded_nofollow(&big, 128).expect_err("must enforce bound");
        assert!(err.to_string().contains("exceeds 128 bytes"), "{err}");
        assert_eq!(
            read_bounded_nofollow(&outside, 64)
                .expect("read")
                .as_deref(),
            Some(b"secret".as_slice())
        );
    }
}

#[cfg(all(not(test), not(feature = "faults")))]
mod report {
    use std::io;
    use std::path::Path;

    pub(super) fn file_synced(_: &Path) {}
    pub(super) fn folder_synced(_: &Path) {}
    pub(super) fn renamed(_: &Path, _: &Path) {}
    pub(super) fn skips_syncs(_: &Path) -> bool {
        false
    }
    pub(super) fn take_next_error(_: &Path) -> Option<io::Error> {
        None
    }
    pub(super) fn take_next_sync_error(_: &Path) -> Option<io::Error> {
        None
    }
    pub(super) fn take_next_folder_sync_error(_: &Path) -> Option<io::Error> {
        None
    }
}
