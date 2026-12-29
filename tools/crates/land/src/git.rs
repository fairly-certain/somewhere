//! Safe git invocations, worktree inspection, lane-of checks, and process-group helpers.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sw_lane::{LANE_FILE, LANES, ORCHESTRATOR, branch_lane, safe_git_args, safe_git_env};
#[cfg(unix)]
use sw_tools_core::fs::{group_alive, terminate_pgid};
use sw_tools_core::process::{CommandOutput, CommandSpec, run_captured, run_captured_outcome};

use crate::LandError;
use crate::state::Tier;

/// Default root of the register markdown files, relative to repository root.
pub(crate) const REGISTER_DEFAULT_ROOT: &str = "docs/proposals/forge/core-platform";

/// Make variables stripped from git/check subprocesses so jobservers never leak.
pub(crate) const MAKE_VARS: &[&str] = &["MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES"];

/// A failed git command with its arguments and trimmed stderr.
#[derive(Debug, Clone)]
pub(crate) struct GitError {
    pub args: Vec<String>,
    pub stderr: String,
    pub code: i32,
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "git {}: exit {}: {}",
            self.args.join(" "),
            self.code,
            self.stderr
        )
    }
}

impl std::error::Error for GitError {}

impl From<GitError> for LandError {
    fn from(err: GitError) -> Self {
        Self::Message(err.to_string())
    }
}

/// Caller's committer identity read once from git configuration before stripping globals.
fn identity() -> &'static [String] {
    static IDENT: OnceLock<Vec<String>> = OnceLock::new();
    IDENT.get_or_init(|| {
        let mut spec = CommandSpec::new("git").args(["var", "GIT_COMMITTER_IDENT"]);
        for v in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_PREFIX",
        ]
        .iter()
        .chain(MAKE_VARS.iter())
        {
            spec = spec.env_remove(*v);
        }
        if let Ok(out) = run_captured(&spec)
            && out.success
            && let Ok(text) = out.stdout_trimmed()
            && let Some((name, rest)) = text.split_once(" <")
            && let Some((email, _)) = rest.split_once('>')
        {
            return vec![
                "-c".to_owned(),
                format!("user.name={name}"),
                "-c".to_owned(),
                format!("user.email={email}"),
            ];
        }
        vec![
            "-c".to_owned(),
            "user.name=sw-land".to_owned(),
            "-c".to_owned(),
            "user.email=sw-land@localhost".to_owned(),
        ]
    })
}

/// Runs config-proof git in `dir` and returns trimmed stdout.
pub(crate) fn git(dir: &Path, args: &[&str]) -> Result<String, GitError> {
    Ok(git_exact(dir, &[], args)?.trim().to_owned())
}

/// Runs config-proof git in `dir` with extra env vars and returns trimmed stdout.
pub(crate) fn git_with(
    dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Result<String, GitError> {
    Ok(git_exact(dir, extra_env, args)?.trim().to_owned())
}

/// Runs config-proof git with `-z` output and returns non-empty paths untouched.
pub(crate) fn git_paths(dir: &Path, args: &[&str]) -> Result<Vec<String>, GitError> {
    let out = git_exact(dir, &[], args)?;
    Ok(out
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Runs config-proof git in `dir` and returns raw stdout bytes decoded as UTF-8.
pub(crate) fn git_exact(
    dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Result<String, GitError> {
    let mut full_args: Vec<String> = vec!["-C".to_owned(), dir.to_string_lossy().into_owned()];
    full_args.extend(safe_git_args());
    full_args.extend(identity().iter().cloned());
    full_args.extend(args.iter().map(|s| (*s).to_owned()));

    let (set_env, unset_env) = safe_git_env();
    let mut spec = CommandSpec::new("git").args(full_args.iter().map(String::as_str));
    for v in unset_env {
        spec = spec.env_remove(v);
    }
    for v in MAKE_VARS {
        spec = spec.env_remove(*v);
    }
    for (k, v) in set_env {
        spec = spec.env(k, v);
    }
    for (k, v) in extra_env {
        spec = spec.env(*k, *v);
    }
    spec = spec
        .env("GIT_EDITOR", "true")
        .env("GIT_SEQUENCE_EDITOR", "true");

    let out = run_captured(&spec).map_err(|e| GitError {
        args: full_args.clone(),
        stderr: e.to_string(),
        code: -1,
    })?;
    if !out.success {
        return Err(GitError {
            args: full_args,
            stderr: out.stderr_trimmed(),
            code: out.code,
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// One entry from `git worktree list --porcelain`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Worktree {
    pub path: PathBuf,
    pub head: String,
    pub branch: String,
}

/// Lists all worktrees attached to the repository containing `dir`.
pub(crate) fn worktrees(dir: &Path) -> Result<Vec<Worktree>, GitError> {
    let out = git(dir, &["worktree", "list", "--porcelain"])?;
    let mut list = Vec::new();
    for block in out.split("\n\n") {
        let mut w = Worktree::default();
        for line in block.lines() {
            let trimmed = line.trim();
            if let Some((key, value)) = trimmed.split_once(' ') {
                match key {
                    "worktree" => w.path = PathBuf::from(value),
                    "HEAD" => w.head = value.to_owned(),
                    "branch" => {
                        w.branch = value
                            .strip_prefix("refs/heads/")
                            .unwrap_or(value)
                            .to_owned();
                    }
                    _ => {}
                }
            }
        }
        if !w.path.as_os_str().is_empty() {
            list.push(w);
        }
    }
    Ok(list)
}

/// Finds the worktree that currently has `branch` checked out.
pub(crate) fn holding(dir: &Path, branch: &str) -> Result<Option<Worktree>, GitError> {
    let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let list = worktrees(dir)?;
    Ok(list.into_iter().find(|w| w.branch == short))
}

/// Returns whether a rebase is currently in progress in `dir`.
pub(crate) fn rebasing(dir: &Path) -> bool {
    for name in ["rebase-merge", "rebase-apply"] {
        if let Ok(path) = git(
            dir,
            &["rev-parse", "--path-format=absolute", "--git-path", name],
        ) && Path::new(&path).exists()
        {
            return true;
        }
    }
    false
}

/// Resolves the lane name for `branch` (and validates against the worktree's `sw-lane` file).
pub(crate) fn lane_of(branch: &str, dir: Option<&Path>) -> Result<(String, String), LandError> {
    let (name, under, mut why) = match branch_lane(branch) {
        None => (
            "",
            false,
            "the branch is not under lane/<lane>/, so it is the orchestrator's",
        ),
        Some(n) if n == ORCHESTRATOR => (n, true, "the branch is under lane/orchestrator/"),
        Some(n) if LANES.contains(&n) => (n, true, ""),
        Some(n) => {
            return Err(LandError::Message(format!(
                "{branch} names the lane {n:?}, which is not one of {}",
                LANES.join(", ")
            )));
        }
    };
    if let Some(d) = dir {
        let git_dir = git(d, &["rev-parse", "--absolute-git-dir"])?;
        let lane_path = Path::new(&git_dir).join(LANE_FILE);
        let file = match std::fs::read_to_string(&lane_path) {
            Ok(text) => text.trim().to_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(LandError::Message(format!("{}: {e}", lane_path.display()))),
        };
        if under && !file.is_empty() && file != name {
            return Err(LandError::Message(format!(
                "the worktree {} records the lane {file:?}, but its branch {branch} is the {name} lane's; the queue judges by the branch name, and refuses a disagreement",
                d.display()
            )));
        }
    } else if !why.is_empty() {
        return Ok((String::new(), why.to_owned()));
    }
    if !why.is_empty() {
        let _ = &mut why;
        return Ok((String::new(), why.to_owned()));
    }
    Ok((name.to_owned(), String::new()))
}

/// Extracts filenames listed by git when a fast-forward merge would overwrite local changes.
pub(crate) fn overwritten(stderr: &str) -> Vec<String> {
    let mut files = Vec::new();
    let mut listing = false;
    for line in stderr.lines() {
        if line.contains("would be overwritten") {
            listing = true;
        } else if listing && line.starts_with('\t') {
            files.push(line.trim().to_owned());
        } else {
            listing = false;
        }
    }
    files
}

/// Adds clean environment settings (stripping `GIT_*` overrides and make vars) to a spec.
pub(crate) fn strip_git_and_make(mut spec: CommandSpec) -> CommandSpec {
    for v in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
    ]
    .iter()
    .chain(MAKE_VARS.iter())
    {
        spec = spec.env_remove(*v);
    }
    spec
}

/// Runs a command in `dir` in its own process group, writing combined output to `out`.
pub(crate) fn run_group(
    dir: &Path,
    out: &mut dyn Write,
    program: &str,
    args: &[String],
    extra_env: &BTreeMap<String, String>,
    unset_env: &[&str],
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    let mut stdout_buf = Vec::new();
    let res = run_group_io(
        dir,
        &mut stdout_buf,
        out,
        program,
        args,
        extra_env,
        unset_env,
        cancel,
    );
    let _ = out.write_all(&stdout_buf);
    res
}

type GroupHook = Arc<dyn Fn(u32) + Send + Sync>;

thread_local! {
    static GROUP_HOOK: RefCell<Option<GroupHook>> = const { RefCell::new(None) };
}

struct GroupHookGuard {
    prev: Option<GroupHook>,
}

impl Drop for GroupHookGuard {
    fn drop(&mut self) {
        GROUP_HOOK.with(|slot| {
            *slot.borrow_mut() = self.prev.take();
        });
    }
}

/// Runs `f` with a scoped callback invoked with each spawned check/generator child's PID/PGID.
pub(crate) fn with_group_hook<R>(hook: GroupHook, f: impl FnOnce() -> R) -> R {
    let prev = GROUP_HOOK.with(|slot| slot.borrow_mut().replace(hook));
    let _guard = GroupHookGuard { prev };
    f()
}

/// Runs `spec` via `run_captured_outcome`, forwarding the child's PID/PGID to the active hook.
pub(crate) fn run_captured_with_group_hook(
    spec: &CommandSpec,
) -> Result<CommandOutput, sw_tools_core::ToolsError> {
    let hook = GROUP_HOOK.with(|slot| slot.borrow().clone());
    let outcome = match hook {
        Some(cb) => {
            let on_spawn = move |pid: u32| cb(pid);
            run_captured_outcome(spec, Some(&on_spawn))?
        }
        None => run_captured_outcome(spec, None)?,
    };
    if outcome.cancelled {
        return Err(sw_tools_core::ToolsError::Cancelled {
            command: spec.display_command(),
            reason: "interrupted".into(),
        });
    }
    if outcome.timed_out {
        let secs = spec.timeout.map_or(0, |d| d.as_secs());
        return Err(sw_tools_core::ToolsError::Cancelled {
            command: spec.display_command(),
            reason: format!("timed out after {secs}s"),
        });
    }
    Ok(outcome.output)
}

/// Runs a command in `dir` in its own process group, separating stdout and stderr.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_group_io(
    dir: &Path,
    stdout: &mut Vec<u8>,
    stderr: &mut dyn Write,
    program: &str,
    args: &[String],
    extra_env: &BTreeMap<String, String>,
    unset_env: &[&str],
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    let mut spec = strip_git_and_make(
        CommandSpec::new(program)
            .cwd(dir)
            .args(args.iter().map(String::as_str)),
    );
    for v in unset_env {
        spec = spec.env_remove(*v);
    }
    for (k, v) in extra_env {
        spec = spec.env(k, v);
    }
    if let Some(c) = cancel {
        spec = spec.cancel(Arc::clone(c));
    }
    let out = run_captured_with_group_hook(&spec)?;
    stdout.extend_from_slice(&out.stdout);
    let _ = stderr.write_all(&out.stderr);
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(LandError::Message("interrupted".to_owned()));
    }
    if !out.success {
        return Err(LandError::Message(format!(
            "{program} {}: exit {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    Ok(())
}

/// Ends process group `pgid` left behind by a killed land's check (SIGTERM then SIGKILL).
#[cfg(unix)]
pub(crate) fn kill_group_pid(pgid: u32) -> bool {
    let Ok(raw) = i32::try_from(pgid) else {
        return false;
    };
    if raw <= 1 || !group_alive(raw) {
        return false;
    }
    terminate_pgid(raw, Duration::from_secs(2))
}

#[cfg(not(unix))]
pub(crate) fn kill_group_pid(_pgid: u32) -> bool {
    false
}

/// Returns true when `refs/heads/main` contains the committed Rust crate or legacy Go entrypoint
/// for check tool `tool`, matching `tools/scripts/lib/check-tool.sh`.
pub(crate) fn check_tool_present_on_main(primary: &Path, tool: &str) -> bool {
    let rust_crate = match tool {
        "sw-lane" => Some("lane"),
        "sw-land" => Some("land"),
        "sw-register" => Some("register"),
        _ => None,
    };
    if let Some(crate_dir) = rust_crate {
        let rust_probe = format!("refs/heads/main:tools/crates/{crate_dir}/Cargo.toml");
        if git_exact(primary, &[], &["cat-file", "-e", &rust_probe]).is_ok() {
            return true;
        }
    }
    let go_probe = format!("refs/heads/main:tools/cmd/{tool}/main.go");
    git_exact(primary, &[], &["cat-file", "-e", &go_probe]).is_ok()
}

/// Builds a check tool from `refs/heads/main`'s committed tree using `check-tool.sh`.
pub(crate) fn check_tool(
    common: &Path,
    tool: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<Option<PathBuf>, LandError> {
    let primary = common
        .parent()
        .ok_or_else(|| LandError::Message(format!("no parent for {}", common.display())))?;
    if !check_tool_present_on_main(primary, tool) {
        return Ok(None);
    }
    let script = primary
        .join("tools")
        .join("scripts")
        .join("lib")
        .join("check-tool.sh");
    let mut stdout = Vec::new();
    let args = vec![
        script.to_string_lossy().into_owned(),
        common.to_string_lossy().into_owned(),
        tool.to_owned(),
    ];
    run_group_io(
        primary,
        &mut stdout,
        out,
        "bash",
        &args,
        &BTreeMap::new(),
        &[],
        cancel,
    )?;
    let text = String::from_utf8_lossy(&stdout);
    let line =
        text.trim().lines().last().ok_or_else(|| {
            LandError::Message(format!("check-tool.sh produced no path for {tool}"))
        })?;
    Ok(Some(PathBuf::from(line.trim())))
}

/// Default register regeneration using the primary checkout's committed `sw-register`.
pub(crate) fn generate_registers(
    dir: &Path,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    let common = PathBuf::from(git(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?);
    let Some(tool) = check_tool(&common, "sw-register", out, cancel)? else {
        return Ok(());
    };
    let root = dir.join(REGISTER_DEFAULT_ROOT);
    let args = vec![
        "generate".to_owned(),
        "--root".to_owned(),
        root.to_string_lossy().into_owned(),
    ];
    run_group(
        dir,
        out,
        &tool.to_string_lossy(),
        &args,
        &BTreeMap::new(),
        &[],
        cancel,
    )
}

/// Default check command running `make <tier> BASE=main` (in `cli/` if `cli/Makefile` exists).
pub(crate) fn make_check(
    dir: &Path,
    tier: Tier,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), LandError> {
    let args = if dir.join("cli").join("Makefile").exists() {
        vec![
            "-C".to_owned(),
            "cli".to_owned(),
            tier.as_str().to_owned(),
            "BASE=main".to_owned(),
        ]
    } else {
        vec![tier.as_str().to_owned(), "BASE=main".to_owned()]
    };
    run_group(dir, out, "make", &args, &BTreeMap::new(), &[], cancel)
}
