//! Durability bugs planted to prove the power-loss tests catch them (findings F80, F79 and the
//! identity and folder syncs), and the observer of the store's durable files. Only the
//! `faults` feature builds this module, and nothing `forged` links enables it.
//!
//! - [`commit_full_unsynced`] makes every [`Full`](crate::Full) transaction of a store under
//!   a folder commit under `synchronous=NORMAL`: the commit survives a killed process, and a
//!   power loss may take it. It is the bug the typed durability exists to prevent.
//! - [`skip_durable_syncs`] makes the [`durable`](crate::durable) writes under a folder skip
//!   every file and folder sync, as code written with plain `std::fs` would.
//!   [`skip_file_syncs_named`] skips only the syncs of files with one name, such as the
//!   capture a checkpoint export writes.
//! - [`observe`] names the functions told of each sync and rename the durable writes make,
//!   which the power-loss model provides.
//!
//! The plants are keyed by folder, so tests that run beside each other in one process do not
//! see each other's.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::Durability as _;

static PLANTED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// While it lives, every `Full` transaction of a store under its folder commits under
/// `synchronous=NORMAL`.
#[derive(Debug)]
pub struct UnsyncedFull {
    folder: PathBuf,
}

impl Drop for UnsyncedFull {
    fn drop(&mut self) {
        let mut planted = PLANTED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = planted.iter().position(|f| *f == self.folder) {
            planted.remove(i);
        }
    }
}

/// Plants unsynced `Full` commits in every store opened under `folder`, by the path the
/// store is opened with.
pub fn commit_full_unsynced(folder: &Path) -> UnsyncedFull {
    PLANTED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(folder.to_path_buf());
    UnsyncedFull {
        folder: folder.to_path_buf(),
    }
}

/// One planted skip: the folder it covers, and the one file name it is limited to, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Skip {
    folder: PathBuf,
    named: Option<OsString>,
}

static SKIPPED: Mutex<Vec<Skip>> = Mutex::new(Vec::new());

/// While it lives, the durable writes under its folder skip every sync, or every sync of the
/// files it names.
#[derive(Debug)]
pub struct SkippedSyncs {
    skip: Skip,
}

impl Drop for SkippedSyncs {
    fn drop(&mut self) {
        let mut skipped = SKIPPED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = skipped.iter().position(|s| *s == self.skip) {
            skipped.remove(i);
        }
    }
}

fn plant(skip: Skip) -> SkippedSyncs {
    SKIPPED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(skip.clone());
    SkippedSyncs { skip }
}

/// Plants durable writes that sync nothing under `folder`, by the paths they are given.
pub fn skip_durable_syncs(folder: &Path) -> SkippedSyncs {
    plant(Skip {
        folder: folder.to_path_buf(),
        named: None,
    })
}

/// Plants a missing sync of every file named `name` under `folder`, such as a checkpoint
/// export's `capture.bin`: [`crate::durable::sync`] and [`crate::durable::create`] skip that
/// file's sync, and every other sync, of a file or a folder, still happens.
pub fn skip_file_syncs_named(folder: &Path, name: &OsStr) -> SkippedSyncs {
    plant(Skip {
        folder: folder.to_path_buf(),
        named: Some(name.to_owned()),
    })
}

pub(crate) fn skips_syncs(path: &Path) -> bool {
    SKIPPED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(|s| {
            path.starts_with(&s.folder)
                && s.named
                    .as_deref()
                    .is_none_or(|name| path.file_name() == Some(name))
        })
}

/// Who is told of each sync and rename the durable writes make. Plain function pointers over
/// standard types, so the store needs no edge to the model that provides them.
#[derive(Debug, Clone, Copy)]
pub struct Observer {
    /// A file written outside SQLite was synced.
    pub file_synced: fn(&Path),
    /// A file was renamed, before its folder is synced.
    pub renamed: fn(&Path, &Path),
    /// A folder was synced.
    pub folder_synced: fn(&Path),
}

static OBSERVER: Mutex<Option<Observer>> = Mutex::new(None);

/// Tells `observer` of every sync and rename the durable writes make from now on, in every
/// folder. The last call wins.
pub fn observe(observer: Observer) {
    *OBSERVER.lock().unwrap_or_else(PoisonError::into_inner) = Some(observer);
}

fn observer() -> Option<Observer> {
    *OBSERVER.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn file_synced(path: &Path) {
    if let Some(o) = observer() {
        (o.file_synced)(path);
    }
}

pub(crate) fn renamed(from: &Path, to: &Path) {
    if let Some(o) = observer() {
        (o.renamed)(from, to);
    }
}

pub(crate) fn folder_synced(folder: &Path) {
    if let Some(o) = observer() {
        (o.folder_synced)(folder);
    }
}

/// The environment variable that makes every `Full` commit take this many milliseconds longer
/// (F164), as a commit with `F_FULLFSYNC` on the Mac does: about 6. Tests that wait on real
/// time rather than on what happened fail under it, as they did on the Mac.
///
/// It is an environment variable, not a reason, so its name is built in two parts: forged's
/// reason scan reads every whole `FORGE_` word in the crates' code as a reason that needs a
/// hint.
pub const COMMIT_DELAY_VARIABLE: &str = "SOMEWHERE_TEST_COMMIT_DELAY_MS";

static COMMIT_DELAY: std::sync::OnceLock<Option<std::time::Duration>> = std::sync::OnceLock::new();

/// The delay [`COMMIT_DELAY_VARIABLE`] asks for, read once per process.
pub fn commit_delay() -> Option<std::time::Duration> {
    *COMMIT_DELAY.get_or_init(|| {
        std::env::var(COMMIT_DELAY_VARIABLE)
            .ok()
            .and_then(|ms| ms.trim().parse::<u64>().ok())
            .filter(|ms| *ms > 0)
            .map(std::time::Duration::from_millis)
    })
}

/// Holds the writer after a commit under `synchronous`, for as long as
/// [`COMMIT_DELAY_VARIABLE`] says when the commit was `Full`.
pub(crate) fn slow_commit(synchronous: &str) {
    if synchronous == crate::Full::SYNCHRONOUS
        && let Some(delay) = commit_delay()
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the slow-commit fault holds the writer for its delay"
        )]
        std::thread::sleep(delay);
    }
}

/// The `synchronous` value a transaction of the store at `path` that wants `wanted` runs
/// under.
pub(crate) fn synchronous(path: &Path, wanted: &'static str) -> &'static str {
    let planted = PLANTED.lock().unwrap_or_else(PoisonError::into_inner);
    if wanted == crate::Full::SYNCHRONOUS && planted.iter().any(|f| path.starts_with(f)) {
        crate::Normal::SYNCHRONOUS
    } else {
        wanted
    }
}
