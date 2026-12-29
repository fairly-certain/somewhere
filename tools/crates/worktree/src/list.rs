//! Worktree listing and disk usage calculation (`sw-worktree list`).

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::WorktreeError;
use crate::worktree::{Env, LANE_FILE, exists, git, hook_key, open};

/// One worktree row returned by [`list`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Row {
    /// Display name (`(primary)` for the primary checkout, else directory basename).
    pub name: String,
    /// Full filesystem path.
    pub path: String,
    /// Checked-out branch name, or empty when detached.
    pub branch: String,
    /// Recorded lane name, or empty if unset.
    pub lane: String,
    /// Commits ahead of `main`.
    pub ahead: i64,
    /// Commits behind `main`.
    pub behind: i64,
    /// True when the working tree has uncommitted changes.
    pub dirty: bool,
    /// True for the primary checkout.
    pub primary: bool,
    /// True when the worktree folder no longer exists on disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missing: bool,
    /// Total bytes on disk (including `target_bytes`, excluding nested worktrees).
    pub bytes: i64,
    /// Bytes inside the worktree's Cargo `target/` directory.
    pub target_bytes: i64,
    /// Bytes inside the pre-commit hook cache for this worktree.
    pub hook_cache_bytes: i64,
}

/// Describes every worktree, with the primary checkout first.
pub fn list(env: &Env) -> Result<Vec<Row>, WorktreeError> {
    let repo = open(env)?;
    let entries = repo.entries()?;
    let skip: Vec<PathBuf> = entries
        .get(1..)
        .unwrap_or(&[])
        .iter()
        .map(|e| e.path.clone())
        .collect();
    let mut rows = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let primary = i == 0;
        let name = if primary {
            "(primary)".to_owned()
        } else {
            e.path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let mut row = Row {
            name,
            path: e.path.to_string_lossy().into_owned(),
            branch: e.branch.clone(),
            lane: String::new(),
            ahead: 0,
            behind: 0,
            dirty: false,
            primary,
            missing: false,
            bytes: 0,
            target_bytes: 0,
            hook_cache_bytes: 0,
        };
        if !exists(&e.path) {
            row.missing = true;
            rows.push(row);
            continue;
        }
        let git_dir_str = git(&e.path, &["rev-parse", "--absolute-git-dir"])?;
        if let Ok(lane_text) = std::fs::read_to_string(Path::new(&git_dir_str).join(LANE_FILE)) {
            row.lane = lane_text.trim().to_owned();
        }
        let counts = git(
            &e.path,
            &["rev-list", "--left-right", "--count", "main...HEAD"],
        )?;
        let mut fields = counts.split_whitespace();
        if let (Some(b), Some(a)) = (fields.next(), fields.next()) {
            row.behind = b.parse().unwrap_or(0);
            row.ahead = a.parse().unwrap_or(0);
        }
        let status = git(&e.path, &["status", "--porcelain"])?;
        row.dirty = !status.is_empty();
        let target = e.path.join("target");
        row.target_bytes = disk_usage(&target, &[]);
        let mut entry_skip = skip.clone();
        entry_skip.push(target);
        row.bytes = disk_usage(&e.path, &entry_skip) + row.target_bytes;
        let key = hook_key(&git_dir_str);
        row.hook_cache_bytes = disk_usage(&env.cache_root.join(&key), &[])
            + disk_usage(&env.cache_root.join(format!("{key}-cargo-target")), &[]);
        rows.push(row);
    }
    Ok(rows)
}

/// Space taken on disk by files under `path`, skipping directories listed in `skip`.
pub fn disk_usage(path: &Path, skip: &[PathBuf]) -> i64 {
    if !exists(path) {
        return 0;
    }
    let mut total: i64 = 0;
    let walker = WalkDir::new(path).into_iter().filter_entry(|entry| {
        if entry.file_type().is_dir() && entry.path() != path {
            return !skip.iter().any(|s| s == entry.path());
        }
        true
    });
    for entry in walker.flatten() {
        total = total.saturating_add(entry_size(&entry));
    }
    total
}

fn entry_size(entry: &walkdir::DirEntry) -> i64 {
    let Ok(meta) = entry.metadata() else {
        return 0;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        i64::try_from(meta.blocks().saturating_mul(512)).unwrap_or(i64::MAX)
    }
    #[cfg(not(unix))]
    {
        i64::try_from(meta.len()).unwrap_or(i64::MAX)
    }
}
