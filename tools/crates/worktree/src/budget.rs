//! Cargo target directory budgets, incremental folder aging, and advisory locking.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sw_tools_core::fs::{flock_exclusive, flock_unlock};
use walkdir::WalkDir;

use crate::WorktreeError;
use crate::list::disk_usage;
use crate::worktree::exists;

/// Default GiB a linked worktree's Cargo target directory may hold.
pub const DEFAULT_TARGET_BUDGET_GIB: u64 = 25;

/// Default GiB the primary checkout's Cargo target directory may hold.
pub const DEFAULT_PRIMARY_TARGET_BUDGET_GIB: u64 = 60;

/// Default GiB all linked worktrees' Cargo target directories may hold together.
pub const DEFAULT_TOTAL_TARGET_BUDGET_GIB: u64 = 80;

/// Default days past which an unused incremental crate folder is removed.
pub const DEFAULT_INCREMENTAL_DAYS: u64 = 3;

/// Action taken (or planned in dry run) on one worktree's target directory.
#[derive(Debug, Clone)]
pub struct TargetAction {
    /// Path of the target directory.
    pub target: PathBuf,
    /// Size in bytes before the action.
    pub bytes: i64,
    /// Bytes freed (or to be freed) by the action.
    pub freed: i64,
    /// One of `"incremental"`, `"target"`, `"debug"`, or `"locked"`.
    pub action: String,
}

/// Action taken (or planned) on stale incremental crate folders of one target.
#[derive(Debug, Clone)]
pub struct AgedAction {
    /// Path of the target directory.
    pub target: PathBuf,
    /// Number of stale crate folders.
    pub folders: usize,
    /// Total bytes in those folders.
    pub freed: i64,
    /// True when a Cargo process held a lock in the target.
    pub locked: bool,
}

/// Bounds one Cargo target directory: first removes stale incremental crate folders, then trims
/// if over `budget`. Never modifies a target while a Cargo holds any `.cargo-lock` inside it.
pub(crate) fn bound_target(
    target: &Path,
    cutoff: Option<Timestamp>,
    budget: i64,
    primary: bool,
    dry_run: bool,
) -> Result<(Option<AgedAction>, Option<TargetAction>), WorktreeError> {
    if !is_real_dir(target) {
        return Ok((None, None));
    }
    let stale = stale_incremental(target, cutoff)?;
    let mut size = if budget > 0 {
        disk_usage(target, &[])
    } else {
        0
    };
    let over = budget > 0 && size > budget;
    if stale.is_empty() && !over {
        return Ok((None, None));
    }
    let (guard, held) = lock_target(target)?;
    let mut aged = (!stale.is_empty()).then(|| AgedAction {
        target: target.to_path_buf(),
        folders: stale.len(),
        freed: 0,
        locked: held.is_some(),
    });
    let mut trim = over.then(|| TargetAction {
        target: target.to_path_buf(),
        bytes: size,
        freed: 0,
        action: String::new(),
    });
    if held.is_some() {
        if let Some(t) = &mut trim {
            t.action = "locked".to_owned();
        }
        drop(guard);
        return Ok((aged, trim));
    }
    if let Some(a) = &mut aged {
        for dir in &stale {
            a.freed += disk_usage(dir, &[]);
            if !dry_run {
                fs::remove_dir_all(dir).map_err(|e| {
                    WorktreeError::Message(format!("remove {}: {e}", dir.display()))
                })?;
            }
        }
        size -= a.freed;
    }
    if !over || size <= budget {
        drop(guard);
        return Ok((aged, None));
    }
    let Some(mut trim_action) = trim else {
        drop(guard);
        return Ok((aged, None));
    };
    let debug = target.join("debug");
    let incremental = debug.join("incremental");
    let real_debug = is_real_dir(&debug);
    let real_inc = real_debug && is_real_dir(&incremental);
    let mut victim = incremental.clone();
    trim_action.action = "incremental".to_owned();
    trim_action.freed = if real_inc {
        disk_usage(&incremental, &stale)
    } else {
        0
    };
    if real_inc && size - trim_action.freed <= budget {
        // Removing debug/incremental alone is enough.
    } else if primary && real_debug {
        victim = debug;
        trim_action.action = "debug".to_owned();
        trim_action.freed = disk_usage(&victim, &stale);
    } else if primary {
        drop(guard);
        return Ok((aged, None));
    } else {
        victim = target.to_path_buf();
        trim_action.action = "target".to_owned();
        trim_action.freed = size;
    }
    if !dry_run && is_real_dir(&victim) {
        fs::remove_dir_all(&victim)
            .map_err(|e| WorktreeError::Message(format!("remove {}: {e}", victim.display())))?;
    }
    drop(guard);
    Ok((aged, Some(trim_action)))
}

/// Returns true only when `path` is a real directory (not a symlink).
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

/// Lists crate folders inside `<target>/debug/incremental` and `<target>/*/debug/incremental`
/// whose mtime is strictly before `cutoff`, skipping symlinks at every level.
fn stale_incremental(
    target: &Path,
    cutoff: Option<Timestamp>,
) -> Result<Vec<PathBuf>, WorktreeError> {
    let Some(cutoff) = cutoff else {
        return Ok(Vec::new());
    };
    if !is_real_dir(target) {
        return Ok(Vec::new());
    }
    let mut dirs = Vec::new();
    let root_debug = target.join("debug");
    if is_real_dir(&root_debug) {
        let root_inc = root_debug.join("incremental");
        if is_real_dir(&root_inc) {
            dirs.push(root_inc);
        }
    }
    if let Ok(entries) = fs::read_dir(target) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if !is_real_dir(&entry_path) {
                continue;
            }
            let debug = entry_path.join("debug");
            if !is_real_dir(&debug) {
                continue;
            }
            let candidate = debug.join("incremental");
            if is_real_dir(&candidate) {
                dirs.push(candidate);
            }
        }
    }
    let mut stale = Vec::new();
    for dir in dirs {
        let children = match fs::read_dir(&dir) {
            Ok(c) => c,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "read {}: {e}",
                    dir.display()
                )));
            }
        };
        for child in children {
            let child = match child {
                Ok(c) => c,
                Err(_) => continue,
            };
            let child_path = child.path();
            let Ok(meta) = fs::symlink_metadata(&child_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if let Ok(mtime) = meta.modified()
                && let Ok(ts) = Timestamp::try_from(mtime)
                && ts < cutoff
            {
                stale.push(child_path);
            }
        }
    }
    Ok(stale)
}

struct LockGuard {
    files: Vec<File>,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        for f in &self.files {
            #[cfg(unix)]
            let _ = flock_unlock(f);
        }
    }
}

/// Acquires non-blocking exclusive locks on `<target>/*/.cargo-lock` and `<target>/*/*/.cargo-lock`.
/// Returns `(guard, first_lock_held_by_another_process)`.
fn lock_target(target: &Path) -> Result<(LockGuard, Option<PathBuf>), WorktreeError> {
    let mut lock_paths = Vec::new();
    if let Ok(level1) = fs::read_dir(target) {
        for e1 in level1.flatten() {
            let p1 = e1.path();
            if !is_real_dir(&p1) {
                continue;
            }
            let direct = p1.join(".cargo-lock");
            if exists(&direct) {
                lock_paths.push(direct);
            }
            if let Ok(level2) = fs::read_dir(&p1) {
                for e2 in level2.flatten() {
                    let p2 = e2.path();
                    if !is_real_dir(&p2) {
                        continue;
                    }
                    let nested = p2.join(".cargo-lock");
                    if exists(&nested) {
                        lock_paths.push(nested);
                    }
                }
            }
        }
    }
    let mut files = Vec::with_capacity(lock_paths.len());
    for lock in lock_paths {
        let f = File::open(&lock)
            .map_err(|e| WorktreeError::Message(format!("open {}: {e}", lock.display())))?;
        #[cfg(unix)]
        let acquired = flock_exclusive(&f, true)
            .map_err(|e| WorktreeError::Message(format!("locking {}: {e}", lock.display())))?;
        #[cfg(not(unix))]
        let acquired = true;
        files.push(f);
        if !acquired {
            return Ok((LockGuard { files }, Some(lock)));
        }
    }
    Ok((LockGuard { files }, None))
}

fn target_newest(dir: &Path) -> Option<Timestamp> {
    let mut latest: Option<Timestamp> = None;
    for entry in WalkDir::new(dir).into_iter().flatten() {
        if let Ok(meta) = entry.metadata()
            && let Ok(mtime) = meta.modified()
            && let Ok(ts) = Timestamp::try_from(mtime)
            && latest.is_none_or(|cur| ts > cur)
        {
            latest = Some(ts);
        }
    }
    latest
}

/// Bounds the combined size of linked worktree targets to `total_budget` bytes by evicting
/// the least recently modified unlocked targets first.
pub(crate) fn bound_total_targets(
    targets: &[PathBuf],
    total_budget: i64,
    dry_run: bool,
    skip_targets: &std::collections::BTreeSet<PathBuf>,
    dry_freed: &std::collections::BTreeMap<PathBuf, i64>,
) -> Result<Vec<TargetAction>, WorktreeError> {
    if total_budget <= 0 || targets.is_empty() {
        return Ok(Vec::new());
    }
    struct Candidate {
        target: PathBuf,
        bytes: i64,
        newest: Option<Timestamp>,
    }
    let mut candidates = Vec::new();
    let mut total: i64 = 0;
    for target in targets {
        if skip_targets.contains(target) || !is_real_dir(target) {
            continue;
        }
        let mut sz = disk_usage(target, &[]);
        if dry_run {
            let already = dry_freed.get(target).copied().unwrap_or(0);
            sz = (sz - already).max(0);
        }
        if sz == 0 {
            continue;
        }
        candidates.push(Candidate {
            target: target.clone(),
            bytes: sz,
            newest: target_newest(target),
        });
        total = total.saturating_add(sz);
    }
    if total <= total_budget {
        return Ok(Vec::new());
    }
    candidates.sort_by(|a, b| match (a.newest, b.newest) {
        (Some(ta), Some(tb)) if ta != tb => ta.cmp(&tb),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        _ => a.target.cmp(&b.target),
    });
    let mut actions = Vec::new();
    for c in candidates {
        if total <= total_budget {
            break;
        }
        let (guard, held) = lock_target(&c.target)?;
        if held.is_some() {
            drop(guard);
            actions.push(TargetAction {
                target: c.target,
                bytes: c.bytes,
                freed: 0,
                action: "locked".to_owned(),
            });
            continue;
        }
        let debug = c.target.join("debug");
        let incremental = debug.join("incremental");
        let mut inc_size = if is_real_dir(&debug) && is_real_dir(&incremental) {
            disk_usage(&incremental, &[])
        } else {
            0
        };
        if dry_run && dry_freed.get(&c.target).copied().unwrap_or(0) > 0 {
            inc_size = 0;
        }
        let (victim, action_name, freed) = if inc_size > 0 && total - inc_size <= total_budget {
            (incremental, "incremental".to_owned(), inc_size)
        } else {
            (c.target.clone(), "target".to_owned(), c.bytes)
        };
        if !dry_run && is_real_dir(&victim) {
            fs::remove_dir_all(&victim)
                .map_err(|e| WorktreeError::Message(format!("remove {}: {e}", victim.display())))?;
        }
        drop(guard);
        total = (total - freed).max(0);
        actions.push(TargetAction {
            target: c.target,
            bytes: c.bytes,
            freed,
            action: action_name,
        });
    }
    Ok(actions)
}
