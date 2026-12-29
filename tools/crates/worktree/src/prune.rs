//! Hook cache, pre-push tree, target budget, Go cache, Docker volume, and sccache pruning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};

use crate::WorktreeError;
use crate::budget::{
    AgedAction, DEFAULT_INCREMENTAL_DAYS, DEFAULT_PRIMARY_TARGET_BUDGET_GIB,
    DEFAULT_TARGET_BUDGET_GIB, DEFAULT_TOTAL_TARGET_BUDGET_GIB, TargetAction, bound_target,
    bound_total_targets,
};
use crate::caches::{
    DEFAULT_GO_CACHE_BUDGET_GIB, DEFAULT_GO_MOD_CACHE_BUDGET_GIB, DockerAction, GoCacheAction,
    bound_go_cache, bound_go_mod_cache, prune_docker_volumes,
};
use crate::list::disk_usage;
use crate::worktree::{Env, GIB, Repo, exists, git, hook_key, open, say};

/// Options controlling what [`prune`] may delete.
#[derive(Debug, Clone, Default)]
pub struct PruneOptions {
    /// Print what would be removed without deleting anything.
    pub dry_run: bool,
    /// When set and positive, remove unowned hook cache entries older than this duration.
    pub legacy_older_than: Option<Duration>,
    /// Reference timestamp used for age comparisons.
    pub now: Option<Timestamp>,
    /// Max bytes for each linked worktree's Cargo target directory (`0` disables).
    pub target_budget: i64,
    /// Max bytes for the primary checkout's Cargo target directory (`0` disables).
    pub primary_target_budget: i64,
    /// Max combined bytes for all linked worktrees' Cargo target directories (`0` disables).
    pub total_target_budget: i64,
    /// Age past which unused incremental crate folders are removed (`None`/zero disables).
    pub incremental_age: Option<Duration>,
    /// Max bytes for the Go build cache (`0` disables).
    pub go_cache_budget: i64,
    /// Max bytes for the Go module cache (`0` disables).
    pub go_mod_cache_budget: i64,
    /// Remove unused anonymous Docker volumes.
    pub docker_volumes: bool,
}

impl PruneOptions {
    /// Default budgets used by `make worktree-prune`.
    pub fn defaults(now: Timestamp) -> Self {
        Self {
            dry_run: false,
            legacy_older_than: None,
            now: Some(now),
            target_budget: (DEFAULT_TARGET_BUDGET_GIB * GIB) as i64,
            primary_target_budget: (DEFAULT_PRIMARY_TARGET_BUDGET_GIB * GIB) as i64,
            total_target_budget: (DEFAULT_TOTAL_TARGET_BUDGET_GIB * GIB) as i64,
            incremental_age: Some(Duration::from_secs(DEFAULT_INCREMENTAL_DAYS * 24 * 3600)),
            go_cache_budget: (DEFAULT_GO_CACHE_BUDGET_GIB * GIB) as i64,
            go_mod_cache_budget: (DEFAULT_GO_MOD_CACHE_BUDGET_GIB * GIB) as i64,
            docker_volumes: true,
        }
    }
}

/// Summary of everything [`prune`] removed (or would remove) and kept.
#[derive(Debug, Clone, Default)]
pub struct PruneResult {
    /// Paths removed (or planned in dry run).
    pub removed: Vec<PathBuf>,
    /// Bytes removed for `removed`.
    pub bytes: i64,
    /// Number of unowned legacy hook cache entries kept.
    pub legacy_kept: usize,
    /// Total bytes of those kept legacy entries.
    pub legacy_bytes: i64,
    /// Pre-push worktrees kept because a pre-push hook is running.
    pub push_trees_kept: Vec<PathBuf>,
    /// Lane branches with no checked-out worktree (never deleted by prune).
    pub lane_branches: Vec<String>,
    /// Linked worktree target actions.
    pub targets: Vec<TargetAction>,
    /// Primary checkout target action, when over its budget.
    pub primary: Option<TargetAction>,
    /// Targets that had stale incremental crate folders.
    pub aged: Vec<AgedAction>,
    /// Go build cache measurement/clean result.
    pub go_cache: Option<GoCacheAction>,
    /// Go module cache measurement/clean result.
    pub go_mod_cache: Option<GoCacheAction>,
    /// Docker anonymous volume prune result.
    pub docker: Option<DockerAction>,
    /// Legacy sccache config path removed (or planned), if broken or redundant.
    pub sccache_removed: Option<PathBuf>,
    /// Reason `sccache_removed` was removed.
    pub sccache_why: String,
}

impl PruneResult {
    /// Total bytes freed (or to be freed) on measured filesystems (Docker volumes excluded).
    pub fn freed(&self) -> i64 {
        let mut total = self.bytes;
        for t in self.targets.iter().chain(self.primary.iter()) {
            if t.action != "locked" {
                total = total.saturating_add(t.freed);
            }
        }
        for a in &self.aged {
            if !a.locked {
                total = total.saturating_add(a.freed);
            }
        }
        if let Some(g) = &self.go_cache
            && g.cleaned
        {
            total = total.saturating_add(g.freed);
        }
        if let Some(m) = &self.go_mod_cache
            && m.cleaned
        {
            total = total.saturating_add(m.freed);
        }
        total
    }

    /// One-line summary of space freed and Docker volumes removed, or empty string if nothing.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let freed = self.freed();
        if freed > 0 {
            parts.push(format!("freed {:.1} GiB", (freed as f64) / (GIB as f64)));
        }
        if let Some(d) = &self.docker
            && d.volumes > 0
        {
            let mut s = format!("removed {} Docker volumes", d.volumes);
            if !d.reclaimed.is_empty() {
                s.push_str(", ");
                s.push_str(&d.reclaimed);
            }
            parts.push(s);
        }
        parts.join("; ")
    }

    fn count_legacy(&mut self, paths: &[PathBuf]) {
        for path in paths {
            self.legacy_kept += 1;
            self.legacy_bytes = self.legacy_bytes.saturating_add(disk_usage(path, &[]));
        }
    }
}

/// Runs `prune` and returns the accumulated [`PruneResult`] alongside any error so callers
/// (like the CLI) can report completed actions before exiting non-zero.
pub fn prune_with_partial(
    env: &Env,
    opts: &PruneOptions,
    out: &mut dyn Write,
) -> (PruneResult, Option<WorktreeError>) {
    let mut result = PruneResult::default();
    if let Err(e) = prune_inner(env, opts, out, &mut result) {
        return (result, Some(e));
    }
    (result, None)
}

/// Runs `prune` and returns the result or error.
pub fn prune(
    env: &Env,
    opts: &PruneOptions,
    out: &mut dyn Write,
) -> Result<PruneResult, WorktreeError> {
    let (result, err) = prune_with_partial(env, opts, out);
    match err {
        Some(e) => Err(e),
        None => Ok(result),
    }
}

fn remove_path(path: &Path) -> Result<(), WorktreeError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(WorktreeError::Message(format!(
                "lstat {}: {e}",
                path.display()
            )));
        }
    };
    let res = if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    res.map_err(|e| WorktreeError::Message(format!("remove {}: {e}", path.display())))
}

fn prune_inner(
    env: &Env,
    opts: &PruneOptions,
    out: &mut dyn Write,
    result: &mut PruneResult,
) -> Result<(), WorktreeError> {
    let repo = open(env)?;
    if !opts.dry_run {
        git(&repo.primary, &["worktree", "prune"])?;
    }
    let live = live_keys(&repo)?;

    let mut by_key: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    match fs::read_dir(&env.cache_root) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if let Some(key) = parse_key_name(&name_str) {
                    by_key.entry(key.to_owned()).or_default().push(entry.path());
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(WorktreeError::Message(format!(
                "read {}: {e}",
                env.cache_root.display()
            )));
        }
    }

    for (key, mut paths) in by_key {
        if live.contains(&key) {
            continue;
        }
        paths.sort();
        let owner_path = env.cache_root.join(format!("{key}.owner"));
        let gone = match fs::read_to_string(&owner_path) {
            Ok(owner) => {
                let git_dir_str = owner.trim();
                let git_dir = Path::new(git_dir_str);
                let stale = git_dir.parent() == Some(repo.common.join("worktrees").as_path());
                git_dir.is_absolute() && hook_key(git_dir_str) == key && (!exists(git_dir) || stale)
            }
            Err(_) => match opts.legacy_older_than.filter(|d| !d.is_zero()) {
                Some(older_than) => {
                    let is_old = match (opts.now, newest(&paths)) {
                        (Some(now), Some(latest)) => {
                            let age = now.duration_since(latest);
                            SignedDuration::try_from(older_than).is_ok_and(|limit| age > limit)
                        }
                        _ => false,
                    };
                    if !is_old {
                        result.count_legacy(&paths);
                    }
                    is_old
                }
                None => {
                    result.count_legacy(&paths);
                    false
                }
            },
        };
        if !gone {
            continue;
        }
        for target in paths {
            let size = disk_usage(&target, &[]);
            if !opts.dry_run {
                remove_path(&target)?;
            }
            result.removed.push(target);
            result.bytes = result.bytes.saturating_add(size);
        }
    }

    let entries = repo.entries()?;
    let mut checked_out = BTreeSet::new();
    for e in &entries {
        if !e.prunable {
            checked_out.insert(e.branch.clone());
        }
        let is_push_tree = !env.push_root.as_os_str().is_empty()
            && e.path.parent() == Some(env.push_root.as_path())
            && e.path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(is_tree_name)
            && !e.locked
            && !e.prunable;
        if !is_push_tree {
            continue;
        }
        let running = env.push_hook_running.as_ref().is_none_or(|f| f());
        if running {
            result.push_trees_kept.push(e.path.clone());
            continue;
        }
        say(
            out,
            &format!("pre-push worktree {} at tip {}", e.path.display(), e.head),
        );
        let size = disk_usage(&e.path, &[]);
        if !opts.dry_run {
            let path_str = e.path.to_string_lossy().into_owned();
            git(&repo.primary, &["worktree", "remove", "--force", &path_str])?;
        }
        result.removed.push(e.path.clone());
        result.bytes = result.bytes.saturating_add(size);
    }

    let cutoff = match (opts.now, opts.incremental_age.filter(|d| !d.is_zero())) {
        (Some(now), Some(age)) => SignedDuration::try_from(age)
            .ok()
            .and_then(|d| now.checked_sub(d).ok()),
        _ => None,
    };
    let mut skip_targets = BTreeSet::new();
    let mut dry_freed: BTreeMap<PathBuf, i64> = BTreeMap::new();
    let mut bound = |worktree: &Path, budget: i64, primary: bool| -> Result<(), WorktreeError> {
        let target = worktree.join("target");
        let (aged, trim) = bound_target(&target, cutoff, budget, primary, opts.dry_run)?;
        if let Some(a) = aged {
            if !a.locked {
                *dry_freed.entry(target.clone()).or_default() += a.freed;
            }
            result.aged.push(a);
        }
        if let Some(t) = trim {
            if primary {
                result.primary = Some(t);
            } else {
                match t.action.as_str() {
                    "target" => {
                        skip_targets.insert(target);
                    }
                    "incremental" => {
                        *dry_freed.entry(target).or_default() += t.freed;
                    }
                    _ => {}
                }
                result.targets.push(t);
            }
        }
        Ok(())
    };
    bound(&repo.primary, opts.primary_target_budget, true)?;
    let mut linked_targets = Vec::new();
    for e in entries.get(1..).unwrap_or(&[]) {
        if e.prunable || !exists(&e.path) || e.path == repo.primary {
            continue;
        }
        if !env.push_root.as_os_str().is_empty() && e.path.parent() == Some(env.push_root.as_path())
        {
            continue;
        }
        bound(&e.path, opts.target_budget, false)?;
        linked_targets.push(e.path.join("target"));
    }
    if opts.total_target_budget > 0 {
        let total_actions = bound_total_targets(
            &linked_targets,
            opts.total_target_budget,
            opts.dry_run,
            &skip_targets,
            &dry_freed,
        )?;
        result.targets.extend(total_actions);
    }
    if opts.go_cache_budget > 0 {
        result.go_cache = bound_go_cache(env, opts.go_cache_budget, opts.dry_run)?;
    }
    if opts.go_mod_cache_budget > 0 {
        result.go_mod_cache = bound_go_mod_cache(env, opts.go_mod_cache_budget, opts.dry_run)?;
    }
    if opts.docker_volumes {
        result.docker = Some(prune_docker_volumes(env, opts.dry_run));
    }
    if let Some((broken, why)) = repo.sccache_broken()? {
        result.sccache_removed = Some(broken);
        result.sccache_why = why;
        if !opts.dry_run {
            repo.remove_sccache_config()?;
        }
    }
    let branches = git(
        &repo.primary,
        &[
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/heads/lane/",
        ],
    )?;
    for b in branches.split_whitespace() {
        if !checked_out.contains(b) {
            result.lane_branches.push(b.to_owned());
        }
    }
    Ok(())
}

fn newest(paths: &[PathBuf]) -> Option<Timestamp> {
    let mut latest: Option<Timestamp> = None;
    for path in paths {
        if let Ok(meta) = fs::symlink_metadata(path)
            && let Ok(mtime) = meta.modified()
            && let Ok(ts) = Timestamp::try_from(mtime)
            && latest.is_none_or(|cur| ts > cur)
        {
            latest = Some(ts);
        }
    }
    latest
}

fn live_keys(repo: &Repo) -> Result<BTreeSet<String>, WorktreeError> {
    let mut live = BTreeSet::new();
    live.insert(hook_key(&repo.common.to_string_lossy()));
    let worktrees_dir = repo.common.join("worktrees");
    match fs::read_dir(&worktrees_dir) {
        Ok(admin) => {
            for entry in admin.flatten() {
                let dir = entry.path();
                let pointer_res = fs::read_to_string(dir.join("gitdir"));
                let target = pointer_res.as_ref().ok().map(|s| {
                    let t = Path::new(s.trim());
                    if t.is_absolute() {
                        t.to_path_buf()
                    } else {
                        dir.join(t)
                    }
                });
                if exists(&dir.join("locked")) || target.as_ref().is_some_and(|p| exists(p)) {
                    live.insert(hook_key(&dir.to_string_lossy()));
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(WorktreeError::Message(format!(
                "read {}: {e}",
                worktrees_dir.display()
            )));
        }
    }
    for e in repo.entries()? {
        if let Ok(git_dir) = git(&e.path, &["rev-parse", "--absolute-git-dir"]) {
            live.insert(hook_key(&git_dir));
        }
    }
    Ok(live)
}

/// Matches `^([0-9]+)(-cargo-target|\.owner)?$` and returns the numeric key prefix.
pub(crate) fn parse_key_name(s: &str) -> Option<&str> {
    let digit_end = s.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        return None;
    }
    let suffix = &s[digit_end..];
    if suffix.is_empty() || suffix == "-cargo-target" || suffix == ".owner" {
        Some(&s[..digit_end])
    } else {
        None
    }
}

/// Matches `^tree\.[A-Za-z0-9]+$`.
pub(crate) fn is_tree_name(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("tree.") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric())
}
