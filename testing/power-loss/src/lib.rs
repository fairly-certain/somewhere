//! A power-loss model for SQLite stores in tests (finding F80). It is a VFS that wraps the
//! platform's default VFS (`unix`) and passes every call through to it, so SQLite behaves as
//! it always does. Beside that, it records each write, truncate and sync SQLite makes on the
//! database, WAL and rollback journal files under an enrolled folder. A power loss then puts
//! those files back to what stable storage could hold: every change since a file's last sync
//! is lost ([`Loss::Unsynced`]), or a seeded subset survives ([`Loss::Reordered`]).
//!
//! The sequence a test follows:
//!
//! 1. [`install`] makes the VFS the process's default, once.
//! 2. [`enroll`] a folder before the store in it is created.
//! 3. At the moment of the power loss, [`cut`] the store. What the dying process writes from
//!    then on, such as the checkpoint its connection runs as it closes, never reaches the disk
//!    in the model.
//! 4. Close every connection to the store, then [`restore`] it: the files on disk become
//!    what the power loss left, and the shared-memory index is removed.
//!
//! What the model covers, and what it does not, is in
//! `docs/proposals/forge/core-platform/durability/storage-loss.md`. In short: lost unsynced
//! writes and truncates, and their reordering at write granularity, are covered. A torn write
//! within one `xWrite` and a failed or lying `fsync` are not. A store's names in its folder,
//! and the files a store writes beside it, are covered as far as their syncs are reported.
//!
//! A tree of plain files, such as the folder checkpoint exports are written into, is enrolled
//! apart ([`enroll_tree`]) and modelled by [`tree`]: its folders and files go back to their
//! last reported syncs at a power loss, and [`arm_tree`] cuts the power before one of its
//! reported events.
//!
//! This crate is test-only. `forged` never links it, and the boundary check enforces that.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod directory;
mod model;
pub mod tree;
mod vfs;

use std::ffi::OsString;

use directory::Directory;
pub use directory::{DirSync, EntriesLost};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use model::{Change, FileModel, Power};
pub use model::{ErrorKind, InjectedError, Left, Loss, Syncs};

/// Why the model cannot do what a test asked.
#[derive(Debug, thiserror::Error)]
pub enum PowerLossError {
    #[error("SQLite has no default VFS to wrap")]
    NoDefaultVfs,
    #[error("registering the power-loss VFS failed with SQLite code {code}")]
    Register { code: i32 },
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is not under an enrolled folder")]
    NotEnrolled { path: PathBuf },
    #[error("{path} still has {handles} open handles: close every connection before a restore")]
    StillOpen { path: PathBuf, handles: usize },
    #[error("the model could not follow {folder}: {}", faults.join("; "))]
    Unfollowed {
        folder: PathBuf,
        faults: Vec<String>,
    },
}

impl PowerLossError {
    fn io(path: &Path, source: std::io::Error) -> Self {
        PowerLossError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Which of a store's files a call changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Database,
    Wal,
    Journal,
}

/// What a call asked of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallKind {
    Write,
    Truncate,
    Sync,
}

/// One call SQLite made that changes a store file under an enrolled folder, in the order the
/// folder's stores made them. A cut can fall before any of them ([`arm`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The store's database file, by canonical path.
    pub database: PathBuf,
    pub file: FileKind,
    pub kind: CallKind,
}

/// What the VFS does with a call that changes a followed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// The power is on: the call goes to the wrapped VFS.
    Proceed,
    /// The power is cut, now or earlier: the call fails, as a process that lost its host
    /// never makes it.
    Refuse,
    /// An injected error fails this one call with a SQLite error code without cutting power.
    Fail(i32),
}

/// Where a folder's numbered cut stands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CutAt {
    /// No cut is armed.
    #[default]
    Unarmed,
    /// The power goes before this call.
    Armed(usize),
    /// The power went before this call.
    Fired(usize),
}

/// One enrolled folder: every changing call its stores made, where a cut stands, any
/// injected runtime errors, and its entries as a power loss would leave them.
#[derive(Debug, Default)]
struct Folder {
    calls: Vec<Call>,
    cut: CutAt,
    injected: Vec<InjectedError>,
    fired_errors: Vec<InjectedError>,
    directory: Directory,
    /// Why the model could not follow an event for this folder, reported by the next restore.
    faults: Vec<String>,
}

/// The files the model follows, by the full path SQLite opens them with.
#[derive(Debug, Default)]
struct Registry {
    folders: BTreeMap<PathBuf, Folder>,
    files: BTreeMap<PathBuf, FileModel>,
    /// The trees of plain files, by their canonical root.
    trees: BTreeMap<PathBuf, tree::Tree>,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    folders: BTreeMap::new(),
    files: BTreeMap::new(),
    trees: BTreeMap::new(),
});

impl Registry {
    /// The enrolled folder a file lies in: its own folder, not one further up, so a store in a
    /// folder under an enrolled one, such as a checkpoint export's snapshot, is not followed.
    fn folder_of(&mut self, path: &Path) -> Option<&mut Folder> {
        self.folders.get_mut(path.parent()?)
    }

    /// The tree that holds `path`, with `path` relative to its root.
    fn tree_of(&mut self, path: &Path) -> Option<(&mut tree::Tree, PathBuf)> {
        self.trees.iter_mut().find_map(|(root, tree)| {
            let relative = path.strip_prefix(root).ok()?.to_path_buf();
            Some((tree, relative))
        })
    }
}

/// The database a store file belongs to, and which of its files it is.
fn database_of(path: &Path) -> (PathBuf, FileKind) {
    let text = path.to_string_lossy();
    for (suffix, kind) in [("-wal", FileKind::Wal), ("-journal", FileKind::Journal)] {
        if let Some(main) = text.strip_suffix(suffix) {
            return (PathBuf::from(main), kind);
        }
    }
    (path.to_path_buf(), FileKind::Database)
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

static INSTALLED: OnceLock<Result<(), InstallFailure>> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
enum InstallFailure {
    NoDefaultVfs,
    Register(i32),
}

/// Makes the power-loss VFS the process's default SQLite VFS. It is idempotent. Every
/// connection opened afterwards goes through it, and a file outside every enrolled folder
/// passes straight through without being recorded.
pub fn install() -> Result<(), PowerLossError> {
    match INSTALLED.get_or_init(vfs::register) {
        Ok(()) => Ok(()),
        Err(InstallFailure::NoDefaultVfs) => Err(PowerLossError::NoDefaultVfs),
        Err(InstallFailure::Register(code)) => Err(PowerLossError::Register { code: *code }),
    }
}

/// A folder whose stores the model follows. Dropping it forgets the folder and its files.
#[derive(Debug)]
pub struct Enrolled {
    folder: PathBuf,
}

impl Drop for Enrolled {
    fn drop(&mut self) {
        let mut registry = registry();
        registry.folders.remove(&self.folder);
        let folder = self.folder.clone();
        registry.files.retain(|path, _| !path.starts_with(&folder));
    }
}

/// Follows every store created under `folder` from now on, with SQLite's own folder syncs
/// ([`DirSync::Sqlite`]). The folder must exist, and what it holds now is taken as durable.
pub fn enroll(folder: &Path) -> Result<Enrolled, PowerLossError> {
    enroll_with(folder, DirSync::Sqlite)
}

/// [`enroll`], saying whether SQLite's first sync of a new WAL or journal syncs the folder.
pub fn enroll_with(folder: &Path, dirsync: DirSync) -> Result<Enrolled, PowerLossError> {
    let folder = std::fs::canonicalize(folder).map_err(|e| PowerLossError::io(folder, e))?;
    let directory =
        Directory::snapshot(&folder, dirsync).map_err(|e| PowerLossError::io(&folder, e))?;
    registry().folders.insert(
        folder.clone(),
        Folder {
            directory,
            ..Folder::default()
        },
    );
    Ok(Enrolled { folder })
}

/// `path` with its folder made canonical, so a file that no longer exists still matches the
/// paths SQLite gives.
fn canonical(path: &Path) -> Option<(PathBuf, OsString)> {
    let folder = std::fs::canonicalize(path.parent()?).ok()?;
    Some((folder, path.file_name()?.to_owned()))
}

/// Applies `f` to the enrolled folder that holds `folder`, recording a failure for the next
/// restore to report.
fn follow(folder: &Path, f: impl FnOnce(&mut Directory, &Path) -> std::io::Result<()>) {
    let mut registry = registry();
    if let Some(entry) = registry.folders.get_mut(folder)
        && let Err(e) = f(&mut entry.directory, folder)
    {
        entry.faults.push(format!("{}: {e}", folder.display()));
    }
}

/// The store synced `folder`: every name it holds now, and every rename so far, survives a
/// power loss. For `sw_store::faults::observe`.
pub fn folder_synced(folder: &Path) {
    if let Ok(folder) = std::fs::canonicalize(folder) {
        follow(&folder, |directory, folder| directory.synced(folder));
        let held = tree_names(&folder);
        if let Some((tree, relative)) = registry().tree_of(&folder) {
            tree.folder_synced(&relative, held);
        }
    }
}

/// The names `folder` holds now, or none when it cannot be read.
fn tree_names(folder: &Path) -> std::collections::BTreeSet<OsString> {
    std::fs::read_dir(folder)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.file_name()))
                .collect()
        })
        .unwrap_or_default()
}

/// The store synced the file at `path`, which SQLite does not write: its content as it is now
/// survives a power loss. For `sw_store::faults::observe`.
pub fn file_synced(path: &Path) {
    let Some((folder, name)) = canonical(path) else {
        return;
    };
    let content = std::fs::read(path);
    let full = folder.join(&name);
    if let (Some((tree, relative)), Ok(content)) = (registry().tree_of(&full), &content) {
        tree.file_synced(&relative, content.clone());
    }
    follow(&folder, |directory, _| {
        directory.file_synced(&name, content?);
        Ok(())
    });
}

/// The store renamed `from` to `to` in one folder: the rename survives a power loss only once
/// the folder is synced. For `sw_store::faults::observe`.
pub fn renamed(from: &Path, to: &Path) {
    let (Some((folder, from)), Some((_, to))) = (canonical(from), canonical(to)) else {
        return;
    };
    if let Some((tree, relative)) = registry().tree_of(&folder) {
        tree.renamed(&relative, &from, &to);
    }
    follow(&folder, |directory, _| {
        directory.renamed(&from, &to);
        Ok(())
    });
}

/// The file at `path` stands for a file on another host, such as the backup copy of a store a
/// scenario keeps beside it: a power loss under this folder's stores leaves its name alone.
pub fn elsewhere(path: &Path) {
    let Some((folder, name)) = canonical(path) else {
        return;
    };
    follow(&folder, |directory, _| {
        directory.elsewhere(&name);
        Ok(())
    });
}

/// SQLite's `unix` VFS synced the folder of `path` on the first sync of a new WAL or journal.
fn sqlite_synced_folder(path: &Path) {
    let Some(folder) = path.parent() else {
        return;
    };
    follow(folder, |directory, folder| match directory.dirsync {
        DirSync::Sqlite => directory.synced(folder),
        DirSync::Ignored => Ok(()),
    });
}

fn enrolled(folder: &Path) -> Result<PathBuf, PowerLossError> {
    std::fs::canonicalize(folder).map_err(|e| PowerLossError::io(folder, e))
}

/// Arms a cut before call `at` (counted from zero) of the stores under `folder`: that call
/// and every later change to the same store fail, and the store's power is cut, as if its
/// host lost power just before the call. The world then stops the daemon and restores the
/// store.
pub fn arm(folder: &Path, at: usize) -> Result<(), PowerLossError> {
    let folder = enrolled(folder)?;
    match registry().folders.get_mut(&folder) {
        Some(f) => {
            f.cut = CutAt::Armed(at);
            Ok(())
        }
        None => Err(PowerLossError::NotEnrolled { path: folder }),
    }
}

/// Arms an injected runtime error (`EIO`, `ENOSPC`, or failed `fsync`) at changing-call
/// index `at` under `folder`. Multiple faults can be queued in one run; power stays on.
pub fn inject_error(folder: &Path, fault: InjectedError) -> Result<(), PowerLossError> {
    let folder = enrolled(folder)?;
    match registry().folders.get_mut(&folder) {
        Some(f) => {
            f.injected.push(fault);
            Ok(())
        }
        None => Err(PowerLossError::NotEnrolled { path: folder }),
    }
}

/// Convenience wrapper for arming [`Loss::Failed`] or [`Loss::Full`] on `folder`.
/// [`Loss::Unsynced`] and [`Loss::Reordered`] are restore-time losses and are no-ops here.
pub fn arm_loss(folder: &Path, loss: Loss) -> Result<(), PowerLossError> {
    match loss {
        Loss::Failed { at, errno } => inject_error(
            folder,
            InjectedError {
                at,
                kind: ErrorKind::Io { errno },
            },
        ),
        Loss::Full { at } => inject_error(
            folder,
            InjectedError {
                at,
                kind: ErrorKind::Full,
            },
        ),
        Loss::Unsynced | Loss::Reordered { .. } => Ok(()),
    }
}

/// Returns every injected runtime error that actually fired under `folder`, in firing order.
pub fn injected_errors_fired(folder: &Path) -> Result<Vec<InjectedError>, PowerLossError> {
    let folder = enrolled(folder)?;
    registry()
        .folders
        .get(&folder)
        .map(|f| f.fired_errors.clone())
        .ok_or(PowerLossError::NotEnrolled { path: folder })
}

/// Clears any pending and recorded injected errors under `folder`.
pub fn clear_injected_errors(folder: &Path) -> Result<(), PowerLossError> {
    let folder = enrolled(folder)?;
    match registry().folders.get_mut(&folder) {
        Some(f) => {
            f.injected.clear();
            f.fired_errors.clear();
            Ok(())
        }
        None => Err(PowerLossError::NotEnrolled { path: folder }),
    }
}

/// Every changing call the stores under `folder` made so far, in order.
pub fn calls(folder: &Path) -> Result<Vec<Call>, PowerLossError> {
    let folder = enrolled(folder)?;
    registry()
        .folders
        .get(&folder)
        .map(|f| f.calls.clone())
        .ok_or(PowerLossError::NotEnrolled { path: folder })
}

/// Where the numbered cut under `folder` stands.
pub fn cut_at(folder: &Path) -> Result<CutAt, PowerLossError> {
    let folder = enrolled(folder)?;
    registry()
        .folders
        .get(&folder)
        .map(|f| f.cut)
        .ok_or(PowerLossError::NotEnrolled { path: folder })
}

/// Whether the power under the store at `database` is cut and not yet restored.
pub fn is_cut(database: &Path) -> bool {
    let Ok(files) = store_files(database) else {
        return false;
    };
    let registry = registry();
    files.iter().any(|path| {
        registry
            .files
            .get(path)
            .is_some_and(|f| f.power == Power::Cut)
    })
}

/// The database file and the two journals a power loss acts on, by canonical path.
fn store_files(database: &Path) -> Result<[PathBuf; 3], PowerLossError> {
    let parent = database.parent().unwrap_or(Path::new("."));
    let parent = std::fs::canonicalize(parent).map_err(|e| PowerLossError::io(parent, e))?;
    let name = database
        .file_name()
        .ok_or_else(|| PowerLossError::NotEnrolled {
            path: database.to_path_buf(),
        })?;
    let main = parent.join(name);
    let with = |suffix: &str| {
        let mut joined = main.clone().into_os_string();
        joined.push(suffix);
        PathBuf::from(joined)
    };
    Ok([with(""), with("-wal"), with("-journal")])
}

/// Cuts the power under the store at `database`: from now on nothing the process does to
/// its database or journals reaches stable storage.
pub fn cut(database: &Path) -> Result<(), PowerLossError> {
    let files = store_files(database)?;
    let mut registry = registry();
    if registry.folder_of(&files[0]).is_none() {
        return Err(PowerLossError::NotEnrolled {
            path: database.to_path_buf(),
        });
    }
    cut_files(&mut registry, &files);
    Ok(())
}

fn cut_files(registry: &mut Registry, files: &[PathBuf]) {
    for path in files {
        if let Some(file) = registry.files.get_mut(path) {
            file.power = Power::Cut;
        }
    }
}

/// What a restore did to one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub path: PathBuf,
    /// The file's length after the power loss.
    pub length: usize,
    /// Unsynced changes that survived.
    pub kept: usize,
    /// Unsynced changes that were lost.
    pub lost: usize,
}

/// What a power loss left of a store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restoration {
    /// The database and its journals.
    pub files: Vec<Restored>,
    /// The store's names in its folder: every name that begins with the database's name up
    /// to its first dot, such as `swd.db`, `swd.db-wal` and `swd.id`.
    pub entries: EntriesLost,
}

impl Restoration {
    /// Unsynced changes the power loss dropped from the database and its journals.
    pub fn lost(&self) -> usize {
        self.files.iter().map(|r| r.lost).sum()
    }
}

/// Writes to disk what the power loss of kind `loss` left of the store at `database`: the
/// database and its journals as they were at their last syncs, and the store's names in its
/// folder as they were at the folder's last sync. It removes the shared-memory index, which
/// SQLite rebuilds from the WAL. Every connection to the store must be closed. The power is
/// on again afterwards.
pub fn restore(database: &Path, loss: Loss) -> Result<Restoration, PowerLossError> {
    let files = store_files(database)?;
    let restored = restore_files(&files, loss)?;
    let Some((folder, name)) = canonical(&files[0]) else {
        return Err(PowerLossError::NotEnrolled {
            path: database.to_path_buf(),
        });
    };
    let mut prefix = name
        .to_string_lossy()
        .split('.')
        .next()
        .unwrap_or_default()
        .to_owned();
    prefix.push('.');
    let mut registry = registry();
    let Some(entry) = registry.folders.get_mut(&folder) else {
        return Err(PowerLossError::NotEnrolled { path: folder });
    };
    if !entry.faults.is_empty() {
        return Err(PowerLossError::Unfollowed {
            folder,
            faults: std::mem::take(&mut entry.faults),
        });
    }
    let entries = entry
        .directory
        .lose(&folder, std::ffi::OsStr::new(&prefix))
        .map_err(|e| PowerLossError::io(&folder, e))?;
    // A file that vanished or moved no longer matches its model: the next open reads it again.
    let moved = entries
        .vanished
        .iter()
        .chain(entries.unrenamed.iter().flat_map(|(from, to)| [from, to]));
    for name in moved {
        registry.files.remove(&folder.join(name));
    }
    Ok(Restoration {
        files: restored,
        entries,
    })
}

fn restore_files(files: &[PathBuf; 3], loss: Loss) -> Result<Vec<Restored>, PowerLossError> {
    let mut registry = registry();
    for path in files {
        if let Some(file) = registry.files.get(path)
            && file.handles > 0
        {
            return Err(PowerLossError::StillOpen {
                path: path.clone(),
                handles: file.handles,
            });
        }
    }
    let mut restored = Vec::new();
    for path in files {
        let Some(file) = registry.files.get_mut(path) else {
            continue;
        };
        let left = file.lose(loss);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(files): the power loss restores a file's synced image"
        )]
        std::fs::write(path, &left.image).map_err(|e| PowerLossError::io(path, e))?;
        restored.push(Restored {
            path: path.clone(),
            length: left.image.len(),
            kept: left.kept,
            lost: left.lost,
        });
    }
    let mut shm = files[0].clone().into_os_string();
    shm.push("-shm");
    let shm = PathBuf::from(shm);
    match std::fs::remove_file(&shm) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PowerLossError::io(&shm, e)),
    }
    Ok(restored)
}

/// What the sync requests on the file at `path` asked for since the model first saw it.
pub fn syncs(path: &Path) -> Option<Syncs> {
    let path = std::fs::canonicalize(path).ok()?;
    registry().files.get(&path).map(|f| f.syncs)
}

// The VFS's side: every call names the file by the full path SQLite opened it with.

/// A handle on `path` is opening. It answers whether the model follows the file. A file the
/// model already holds, with no handle open on it, is read again from disk when its contents
/// differ from the model's, since something outside SQLite changed it.
fn opening(path: &Path) -> bool {
    let mut registry = registry();
    if registry.folder_of(path).is_none() {
        return false;
    }
    let on_disk = || std::fs::read(path).unwrap_or_default();
    match registry.files.get_mut(path) {
        Some(file) if file.handles == 0 && file.power == Power::On => {
            let disk = on_disk();
            if file.current() != disk {
                let syncs = file.syncs;
                *file = FileModel::new(disk);
                file.syncs = syncs;
            }
            file.handles += 1;
        }
        Some(file) => file.handles += 1,
        None => {
            let mut file = FileModel::new(on_disk());
            file.handles = 1;
            registry.files.insert(path.to_path_buf(), file);
        }
    }
    true
}

fn closed(path: &Path) {
    if let Some(file) = registry().files.get_mut(path) {
        file.handles = file.handles.saturating_sub(1);
    }
}

/// A changing call on a followed file is about to go to the wrapped VFS. It is numbered in
/// its folder's log, checked against injected runtime errors, and refused when the power is
/// cut or the cut is armed at it.
fn before(path: &Path, kind: CallKind) -> Gate {
    let mut registry = registry();
    if registry
        .files
        .get(path)
        .is_some_and(|f| f.power == Power::Cut)
    {
        return Gate::Refuse;
    }
    let (database, file) = database_of(path);
    let Some(folder) = registry.folder_of(path) else {
        return Gate::Proceed;
    };
    let index = folder.calls.len();
    let fire = folder.cut == CutAt::Armed(index);
    folder.calls.push(Call {
        database: database.clone(),
        file,
        kind,
    });
    if !fire {
        if let Some(pos) = folder.injected.iter().position(|f| f.at == index) {
            let fault = folder.injected.remove(pos);
            folder.fired_errors.push(fault);
            return Gate::Fail(fault.sqlite_code(kind));
        }
        return Gate::Proceed;
    }
    folder.cut = CutAt::Fired(index);
    let mut files = [database.clone(), database.clone(), database];
    for (path, suffix) in files.iter_mut().zip(["", "-wal", "-journal"]) {
        let mut joined = path.clone().into_os_string();
        joined.push(suffix);
        *path = PathBuf::from(joined);
    }
    cut_files(&mut registry, &files);
    Gate::Refuse
}

fn changed(path: &Path, change: Change) {
    if let Some(file) = registry().files.get_mut(path) {
        file.change(change);
    }
}

fn synced(path: &Path, flags: i32) {
    if let Some(file) = registry().files.get_mut(path) {
        file.sync(flags);
    }
}

/// A file was deleted. With the power on, the model takes the deletion as durable at once:
/// it does not model a lost directory entry. After a cut the deletion never happened.
fn deleted(path: &Path) {
    let mut registry = registry();
    if registry
        .files
        .get(path)
        .is_some_and(|f| f.power == Power::On && f.handles == 0)
    {
        registry.files.remove(path);
    }
}

/// A tree of plain files the model follows. Dropping it forgets the tree.
#[derive(Debug)]
pub struct EnrolledTree {
    root: PathBuf,
}

impl Drop for EnrolledTree {
    fn drop(&mut self) {
        registry().trees.remove(&self.root);
    }
}

/// Follows the tree of plain files at `root` from now on: every file sync, folder sync and
/// rename reported under it through `sw_store::faults::observe`. What it holds now is taken
/// as synced. The root must exist and must not lie under another enrolled tree.
pub fn enroll_tree(root: &Path) -> Result<EnrolledTree, PowerLossError> {
    let root = enrolled(root)?;
    let tree = tree::Tree::snapshot(&root).map_err(|e| PowerLossError::io(&root, e))?;
    registry().trees.insert(root.clone(), tree);
    Ok(EnrolledTree { root })
}

fn with_tree<T>(root: &Path, f: impl FnOnce(&mut tree::Tree) -> T) -> Result<T, PowerLossError> {
    let root = enrolled(root)?;
    match registry().trees.get_mut(&root) {
        Some(tree) => Ok(f(tree)),
        None => Err(PowerLossError::NotEnrolled { path: root }),
    }
}

/// Arms a cut before event `at` (counted from zero) under the tree at `root`: from that event
/// on no sync reaches the disk, as if the tree's host lost power just before it.
pub fn arm_tree(root: &Path, at: usize) -> Result<(), PowerLossError> {
    with_tree(root, |tree| tree.cut = CutAt::Armed(at))
}

/// Every event reported under the tree at `root` so far, in order.
pub fn tree_events(root: &Path) -> Result<Vec<tree::TreeEvent>, PowerLossError> {
    with_tree(root, |tree| tree.events.clone())
}

/// Where the numbered cut under the tree at `root` stands.
pub fn tree_cut_at(root: &Path) -> Result<CutAt, PowerLossError> {
    with_tree(root, |tree| tree.cut)
}

/// Whether a cut fired under the tree at `root` and the tree is not yet restored.
pub fn is_tree_cut(root: &Path) -> bool {
    with_tree(root, |tree| tree.is_cut()).unwrap_or(false)
}

/// Writes to disk what a power loss left of the tree at `root`: each folder's names and each
/// file's content as at their last reported syncs ([`tree`]). The power is on again
/// afterwards, and what is left counts as synced. Nothing may be writing into the tree.
pub fn restore_tree(root: &Path) -> Result<tree::TreeLoss, PowerLossError> {
    let canonical = enrolled(root)?;
    with_tree(root, |tree| tree.lose(&canonical))?.map_err(|e| PowerLossError::io(&canonical, e))
}
