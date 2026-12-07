//! Files beside a store that must survive a power loss but are not SQLite's: a daemon's
//! identity, a restore's marker, a store renamed aside. SQLite syncs its own files. A file
//! written with `std::fs` is not on stable storage until it is synced, and a new name, a
//! rename or a removal is not until its folder is synced.
//!
//! - [`replace`] writes a temporary sibling, syncs it, renames it over the target and syncs
//!   the folder. A power loss leaves the old file or the new one whole, never a part.
//! - [`create`] writes a new file and syncs it, [`create_private`] opens a new `0600` file
//!   for a caller to stream into, and [`sync`] syncs a file someone else wrote,
//!   such as a checkpoint export's capture.
//! - [`rename`] and [`remove`] sync the folder after the change.
//! - [`sync_folder`] syncs a folder, which `File::sync_all` on its handle does on Linux and the
//!   Mac without unsafe code.
//!
//! Under the `faults` feature each sync and rename is reported to an observer
//! ([`crate::faults::observe`]), so the power-loss model knows what reached stable storage, and
//! a planted bug can skip the syncs ([`crate::faults::skip_durable_syncs`]).

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use crate::StoreError;

/// The folder a path lives in: its parent, or the current folder for a bare name.
pub(crate) fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Writes `bytes` to `path` so a power loss leaves either the old file or the new one.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let temporary = crate::sibling(path, ".tmp");
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "home(files): durable's replace writes its temporary file"
        )]
        let mut file = File::create(&temporary).map_err(|e| StoreError::io(&temporary, e))?;
        file.write_all(bytes)
            .map_err(|e| StoreError::io(&temporary, e))?;
        sync_file(&file, &temporary)?;
    }
    rename(&temporary, path)
}

/// Writes `bytes` to `path`, which must not exist yet, and syncs the file. Its name is durable
/// only once its folder is synced.
pub fn create(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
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

/// Syncs the file at `path`, which someone else wrote, and answers its size in bytes. Its
/// name is durable only once its folder is synced.
pub fn sync(path: &Path) -> Result<u64, StoreError> {
    let file = File::open(path).map_err(|e| StoreError::io(path, e))?;
    sync_file(&file, path)?;
    Ok(file.metadata().map_err(|e| StoreError::io(path, e))?.len())
}

/// Renames `from` to `to` in one folder and syncs the folder.
pub fn rename(from: &Path, to: &Path) -> Result<(), StoreError> {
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
    file.sync_all().map_err(|e| StoreError::io(path, e))?;
    report::file_synced(path);
    Ok(())
}

#[cfg(feature = "faults")]
mod report {
    pub(super) use crate::faults::{file_synced, folder_synced, renamed, skips_syncs};
}

#[cfg(not(feature = "faults"))]
mod report {
    use std::path::Path;

    pub(super) fn file_synced(_: &Path) {}
    pub(super) fn folder_synced(_: &Path) {}
    pub(super) fn renamed(_: &Path, _: &Path) {}
    pub(super) fn skips_syncs(_: &Path) -> bool {
        false
    }
}
