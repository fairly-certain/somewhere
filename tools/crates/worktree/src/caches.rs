//! Go build/module cache bounding and Docker anonymous volume pruning.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, look_path, run_captured};

use crate::WorktreeError;
use crate::list::disk_usage;
use crate::worktree::{CommandFn, Env};

/// Default GiB the Go build cache may hold before `go clean -cache`.
pub const DEFAULT_GO_CACHE_BUDGET_GIB: u64 = 15;

/// Default GiB the Go module cache may hold before `go clean -modcache`.
pub const DEFAULT_GO_MOD_CACHE_BUDGET_GIB: u64 = 15;

/// Docker label marking anonymous volumes since Engine 23.
const ANONYMOUS_LABEL: &str = "com.docker.volume.anonymous";

/// Go cache measurement and clean result.
#[derive(Debug, Clone)]
pub struct GoCacheAction {
    /// Directory returned by `go env GOCACHE` or `go env GOMODCACHE`.
    pub dir: PathBuf,
    /// Size in bytes before cleaning.
    pub bytes: i64,
    /// True when over budget and cleaned (or would be cleaned in dry run).
    pub cleaned: bool,
    /// Bytes freed (or to be freed in dry run).
    pub freed: i64,
}

/// Result of pruning Docker's anonymous unused volumes.
#[derive(Debug, Clone, Default)]
pub struct DockerAction {
    /// Number of anonymous volumes removed (or counted in dry run).
    pub volumes: usize,
    /// Space Docker reported reclaiming.
    pub reclaimed: String,
    /// Non-empty when Docker was left alone (not installed or daemon unreachable).
    pub skipped: String,
}

/// Returns a runner for `name` that fails immediately if `name` is not on `PATH`.
pub(crate) fn host_command(name: &'static str) -> CommandFn {
    Arc::new(move |args: &[&str]| run_host_command(name, args, None))
}

fn run_host_command(
    name: &str,
    args: &[&str],
    timeout: Option<Duration>,
) -> Result<String, WorktreeError> {
    if look_path(name).is_none() {
        return Err(WorktreeError::Message(format!("{name} is not on PATH")));
    }
    let mut spec = CommandSpec::new(name).args(args.iter().copied());
    spec.timeout = timeout;
    let out = run_captured(&spec)?;
    if !out.success {
        return Err(WorktreeError::Message(format!(
            "{name} {}: exit status {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    out.stdout_trimmed().map_err(WorktreeError::from)
}

pub(crate) fn bound_go_cache(
    env: &Env,
    budget: i64,
    dry_run: bool,
) -> Result<Option<GoCacheAction>, WorktreeError> {
    bound_go_dir(env, "GOCACHE", "-cache", budget, dry_run)
}

pub(crate) fn bound_go_mod_cache(
    env: &Env,
    budget: i64,
    dry_run: bool,
) -> Result<Option<GoCacheAction>, WorktreeError> {
    bound_go_dir(env, "GOMODCACHE", "-modcache", budget, dry_run)
}

fn bound_go_dir(
    env: &Env,
    env_var: &str,
    clean_flag: &str,
    budget: i64,
    dry_run: bool,
) -> Result<Option<GoCacheAction>, WorktreeError> {
    let Some(go) = &env.go else {
        return Ok(None);
    };
    let dir_str = go(&["env", env_var])?;
    if dir_str.is_empty() || dir_str == "off" {
        return Ok(None);
    }
    let dir = PathBuf::from(&dir_str);
    let bytes = disk_usage(&dir, &[]);
    let mut action = GoCacheAction {
        dir: dir.clone(),
        bytes,
        cleaned: false,
        freed: 0,
    };
    if bytes <= budget {
        return Ok(Some(action));
    }
    action.cleaned = true;
    action.freed = bytes;
    if dry_run {
        return Ok(Some(action));
    }
    go(&["clean", clean_flag])?;
    action.freed = bytes - disk_usage(&dir, &[]);
    Ok(Some(action))
}

/// Removes Docker's anonymous unused volumes, or counts them in dry run.
/// Never returns an error when Docker is missing or its daemon is unreachable.
pub(crate) fn prune_docker_volumes(env: &Env, dry_run: bool) -> DockerAction {
    let Some(docker) = &env.docker else {
        return DockerAction {
            skipped: "docker is not on PATH".to_owned(),
            ..DockerAction::default()
        };
    };
    if let Err(e) = docker(&["info", "--format", "{{.ServerVersion}}"]) {
        return DockerAction {
            skipped: e.to_string(),
            ..DockerAction::default()
        };
    }
    if dry_run {
        return match docker(&["volume", "ls", "-qf", "dangling=true"]) {
            Ok(out) => DockerAction {
                volumes: count_anonymous(&out),
                ..DockerAction::default()
            },
            Err(e) => DockerAction {
                skipped: e.to_string(),
                ..DockerAction::default()
            },
        };
    }
    let filter = format!("label={ANONYMOUS_LABEL}");
    let out = match docker(&["volume", "prune", "-f", "--filter", &filter]) {
        Ok(o) => o,
        Err(e) => {
            return DockerAction {
                skipped: e.to_string(),
                ..DockerAction::default()
            };
        }
    };
    let mut action = DockerAction {
        volumes: count_anonymous(&out),
        ..DockerAction::default()
    };
    for line in out.lines() {
        if let Some(space) = line.trim().strip_prefix("Total reclaimed space:") {
            action.reclaimed = space.trim().to_owned();
        }
    }
    action
}

fn count_anonymous(out: &str) -> usize {
    out.lines()
        .filter(|line| is_anonymous_volume(line.trim()))
        .count()
}

/// Matches `^[0-9a-f]{64}$`.
fn is_anonymous_volume(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
