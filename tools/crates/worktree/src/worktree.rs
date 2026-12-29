//! Core worktree lifecycle (`add`), hook keys, and repository helpers.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, look_path, run_captured};

use crate::WorktreeError;
use crate::caches::host_command;
use crate::sccache::{configure_sccache, installed_sccache, sccache_server_state, start_sccache};
use crate::usercargo::cargo_home;

/// The known lanes of the development loop, plus the orchestrator.
pub fn lanes() -> Vec<&'static str> {
    let mut out = sw_lane::LANES.to_vec();
    out.push(sw_lane::ORCHESTRATOR);
    out
}

/// One GiB in bytes.
pub const GIB: u64 = 1 << 30;

/// Free GiB a host must keep after a new worktree's target directory.
pub const DEFAULT_MIN_FREE_GIB: u64 = 150;

/// GiB set aside for a new worktree's own Cargo target directory.
pub const DEFAULT_RESERVE_GIB: u64 = 40;

/// File in a worktree's own git directory that names its lane.
pub const LANE_FILE: &str = sw_lane::LANE_FILE;

/// File in a worktree's own git directory marking a branch that was adopted.
pub const ADOPTED_FILE: &str = "forge-adopted";

/// Directory where agent worktrees live, relative to the primary checkout.
pub(crate) const WORKTREES_DIR: &str = ".claude/worktrees";

const LOCAL_ENV_VARS: &[&str] = &[
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
];

type FreeBytesFn = Arc<dyn Fn(&Path) -> Result<u64, WorktreeError> + Send + Sync>;
type PushHookFn = Arc<dyn Fn() -> bool + Send + Sync>;
type SccacheVerFn = Arc<dyn Fn() -> String + Send + Sync>;
type SccacheStartFn = Arc<dyn Fn(&Path) -> Result<(), WorktreeError> + Send + Sync>;
type SccacheStateFn = Arc<dyn Fn(&Path) -> String + Send + Sync>;
pub(crate) type CommandFn = Arc<dyn Fn(&[&str]) -> Result<String, WorktreeError> + Send + Sync>;
type BunInstallFn = Arc<dyn Fn(&Path) -> Result<(), WorktreeError> + Send + Sync>;

/// Host dependencies read by worktree commands. Tests replace any field.
#[derive(Clone)]
pub struct Env {
    /// Directory where git runs: any worktree of the repository.
    pub dir: PathBuf,
    /// Pre-commit hook's cache root.
    pub cache_root: PathBuf,
    /// Pre-push hook's cache root.
    pub push_root: PathBuf,
    /// Returns free bytes available on the filesystem containing `path`.
    pub free_bytes: Option<FreeBytesFn>,
    /// Returns whether a pre-push hook process is running on the host.
    pub push_hook_running: Option<PushHookFn>,
    /// Returns the version of sccache on `PATH`, or empty if absent.
    pub sccache: Option<SccacheVerFn>,
    /// Shared compilation cache folder.
    pub sccache_dir: PathBuf,
    /// Starts the sccache server or verifies it is already running.
    pub sccache_start: Option<SccacheStartFn>,
    /// Returns one line describing the sccache server state.
    pub sccache_state: Option<SccacheStateFn>,
    /// User's Cargo home directory holding `config.toml`.
    pub cargo_home: PathBuf,
    /// Runs `go` with arguments and returns trimmed stdout. `None` skips Go cache handling.
    pub go: Option<CommandFn>,
    /// Runs `docker` with arguments and returns trimmed stdout. `None` skips Docker handling.
    pub docker: Option<CommandFn>,
    /// Runs offline `bun install` in a new worktree containing `bun.lock`.
    pub bun_install: Option<BunInstallFn>,
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("dir", &self.dir)
            .field("cache_root", &self.cache_root)
            .field("push_root", &self.push_root)
            .field("sccache_dir", &self.sccache_dir)
            .field("cargo_home", &self.cargo_home)
            .finish_non_exhaustive()
    }
}

impl Env {
    /// Minimal environment with only `dir` populated.
    pub fn minimal(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            cache_root: PathBuf::new(),
            push_root: PathBuf::new(),
            free_bytes: None,
            push_hook_running: None,
            sccache: None,
            sccache_dir: PathBuf::new(),
            sccache_start: None,
            sccache_state: None,
            cargo_home: PathBuf::new(),
            go: None,
            docker: None,
            bun_install: None,
        }
    }

    /// Host environment starting from `dir`.
    pub fn host(dir: impl Into<PathBuf>) -> Self {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default();
                home.join(".cache")
            });
        Self {
            dir: dir.into(),
            cache_root: base.join("somewhere").join("pre-commit"),
            push_root: base.join("somewhere").join("pre-push"),
            free_bytes: Some(Arc::new(|p| Ok(sw_tools_core::fs::free_bytes(p)?))),
            push_hook_running: Some(Arc::new(push_hook_running)),
            sccache: Some(Arc::new(installed_sccache)),
            sccache_dir: base.join("somewhere").join("sccache"),
            sccache_start: Some(Arc::new(start_sccache)),
            sccache_state: Some(Arc::new(sccache_server_state)),
            cargo_home: cargo_home(),
            go: Some(host_command("go")),
            docker: Some(host_command("docker")),
            bun_install: Some(Arc::new(host_bun_install)),
        }
    }
}

pub(crate) fn say(out: &mut dyn Write, msg: &str) {
    let _ = writeln!(out, "{msg}");
}

fn push_hook_running() -> bool {
    let spec = CommandSpec::new("pgrep").args(["-f", "git-hooks/pre-push"]);
    match run_captured(&spec) {
        Ok(out) => out.success || out.code != 1,
        Err(_) => true,
    }
}

/// Derives the key `pre-commit.sh` uses for a worktree from its absolute git dir:
/// POSIX `cksum` of `absolute_git_dir + "\n"`.
pub fn hook_key(absolute_git_dir: &str) -> String {
    let mut data = Vec::with_capacity(absolute_git_dir.len() + 1);
    data.extend_from_slice(absolute_git_dir.as_bytes());
    data.push(b'\n');
    cksum(&data).to_string()
}

/// POSIX `cksum` CRC: polynomial `0x04C11DB7`, MSB first, over `data` then its length bytes LSB first, inverted.
pub fn cksum(data: &[u8]) -> u32 {
    let mut crc: u32 = 0;
    let mut step = |b: u8| {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if crc & 0x8000_0000 != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    };
    for &b in data {
        step(b);
    }
    let mut n = data.len();
    while n > 0 {
        step((n & 0xff) as u8);
        n >>= 8;
    }
    !crc
}

/// Repository resolved from `env.dir`.
#[derive(Debug, Clone)]
pub(crate) struct Repo {
    pub(crate) env: Env,
    pub(crate) common: PathBuf,
    pub(crate) primary: PathBuf,
}

pub(crate) fn open(env: &Env) -> Result<Repo, WorktreeError> {
    let common_str = git(
        &env.dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let common = PathBuf::from(&common_str);
    if common.file_name().and_then(|s| s.to_str()) != Some(".git") {
        return Err(WorktreeError::Message(format!(
            "the common git dir {} is not a checkout's .git",
            common.display()
        )));
    }
    let primary = common
        .parent()
        .ok_or_else(|| {
            WorktreeError::Message(format!(
                "the common git dir {} has no parent directory",
                common.display()
            ))
        })?
        .to_path_buf();
    Ok(Repo {
        env: env.clone(),
        common,
        primary,
    })
}

impl Repo {
    pub(crate) fn root(&self) -> PathBuf {
        self.primary.join(WORKTREES_DIR)
    }

    pub(crate) fn entries(&self) -> Result<Vec<Entry>, WorktreeError> {
        let text = git(&self.primary, &["worktree", "list", "--porcelain"])?;
        let mut out = Vec::new();
        for block in text.split("\n\n") {
            let mut entry = Entry::default();
            for line in block.lines() {
                let (key, value) = line.split_once(' ').unwrap_or((line, ""));
                match key {
                    "worktree" => entry.path = PathBuf::from(value),
                    "HEAD" => entry.head = value.to_owned(),
                    "branch" => {
                        entry.branch = value
                            .strip_prefix("refs/heads/")
                            .unwrap_or(value)
                            .to_owned();
                    }
                    "locked" => entry.locked = true,
                    "prunable" => entry.prunable = true,
                    _ => {}
                }
            }
            if !entry.path.as_os_str().is_empty() {
                out.push(entry);
            }
        }
        Ok(out)
    }

    pub(crate) fn admin_dir(&self, path: &Path) -> Option<PathBuf> {
        let dirs = std::fs::read_dir(self.common.join("worktrees")).ok()?;
        for d in dirs.flatten() {
            let dir = d.path();
            if let Ok(pointer) = std::fs::read_to_string(dir.join("gitdir")) {
                let trimmed = pointer.trim();
                if Path::new(trimmed).parent() == Some(path) {
                    return Some(dir);
                }
            }
        }
        None
    }

    fn check_disk(
        &self,
        path: &Path,
        min_free_gib: Option<u64>,
        reserve_gib: Option<u64>,
        remote: bool,
    ) -> Result<(), WorktreeError> {
        let floor = min_free_gib.unwrap_or(DEFAULT_MIN_FREE_GIB);
        let default_reserve = if remote { 0 } else { DEFAULT_RESERVE_GIB };
        let reserve = reserve_gib.unwrap_or(default_reserve);

        let mut probe = path.parent().unwrap_or(path).to_path_buf();
        while !exists(&probe) {
            match probe.parent() {
                Some(p) if p != probe => probe = p.to_path_buf(),
                _ => break,
            }
        }
        let free_fn =
            self.env.free_bytes.as_ref().ok_or_else(|| {
                WorktreeError::Message("free space check is not configured".into())
            })?;
        let free = free_fn(&probe).map_err(|e| {
            WorktreeError::Message(format!("free space of {}: {e}", probe.display()))
        })?;
        let reserve_bytes = reserve.saturating_mul(GIB);
        let floor_bytes = floor.saturating_mul(GIB);
        if free < reserve_bytes || free - reserve_bytes < floor_bytes {
            return Err(WorktreeError::Message(format!(
                "{} has {} GiB free; after {} GiB for the new target directory (--reserve-gb) that is under the floor of {} GiB (--min-free-gb)",
                probe.display(),
                free / GIB,
                reserve,
                floor
            )));
        }
        Ok(())
    }

    fn populate_bun_modules(&self, path: &Path, out: &mut dyn Write) {
        if !exists(&path.join("bun.lock")) {
            return;
        }
        let res = match &self.env.bun_install {
            Some(f) => f(path),
            None => host_bun_install(path),
        };
        match res {
            Ok(()) => say(
                out,
                &format!("bun: populated node_modules offline in {}", path.display()),
            ),
            Err(WorktreeError::BunNotFound) => say(
                out,
                &format!(
                    "bun: not on PATH; skipping offline bun install in {}",
                    path.display()
                ),
            ),
            Err(e) => say(
                out,
                &format!(
                    "bun: offline bun install skipped in {} ({e}); run `bun install --frozen-lockfile` when online",
                    path.display()
                ),
            ),
        }
    }
}

/// Request to create a new agent worktree.
#[derive(Debug, Clone)]
pub struct AddRequest {
    /// Lane name (`core`, `checks`, etc. or `orchestrator`).
    pub lane: String,
    /// Worktree name within its lane.
    pub name: String,
    /// Existing branch to adopt instead of creating `lane/<lane>/<name>`.
    pub adopt: Option<String>,
    /// True when the worktree builds in a remote sandbox (default reserve 0 GiB).
    pub remote: bool,
    /// Explicit minimum free GiB floor, or `None` for default.
    pub min_free_gib: Option<u64>,
    /// Explicit reserve GiB, or `None` for default.
    pub reserve_gib: Option<u64>,
}

/// Created worktree description.
#[derive(Debug, Clone)]
pub struct Added {
    /// Worktree path.
    pub path: PathBuf,
    /// Checked-out branch name.
    pub branch: String,
    /// Starting commit hash.
    pub commit: String,
    /// Assigned lane name.
    pub lane: String,
    /// True if an existing branch was adopted.
    pub adopted: bool,
    /// True if created with `--remote`.
    pub remote: bool,
    /// One-line sccache status message.
    pub sccache: String,
}

/// Creates an agent worktree from local `main`, or for an existing branch with `adopt`.
pub fn add(env: &Env, req: &AddRequest, out: &mut dyn Write) -> Result<Added, WorktreeError> {
    let valid_lanes = lanes();
    if !valid_lanes.contains(&req.lane.as_str()) {
        return Err(WorktreeError::Message(format!(
            "lane {:?} is not one of {}",
            req.lane,
            valid_lanes.join(", ")
        )));
    }
    if !is_valid_name(&req.name) {
        return Err(WorktreeError::Message(format!(
            "name {:?} must match ^[a-z0-9][a-z0-9-]{{0,30}}$",
            req.name
        )));
    }
    let repo = open(env)?;
    let path = repo.root().join(format!("{}-{}", req.lane, req.name));
    if exists(&path) {
        return Err(WorktreeError::Message(format!(
            "{} already exists",
            path.display()
        )));
    }
    repo.check_disk(&path, req.min_free_gib, req.reserve_gib, req.remote)?;
    let path_str = path.to_string_lossy().into_owned();
    let adopt_ref = req.adopt.as_deref().filter(|s| !s.is_empty());
    let (branch, start, args): (String, String, Vec<String>) = match adopt_ref {
        Some(adopt) => (
            adopt.to_owned(),
            adopt.to_owned(),
            vec![
                "worktree".into(),
                "add".into(),
                path_str.clone(),
                adopt.into(),
            ],
        ),
        None => {
            let b = format!("lane/{}/{}", req.lane, req.name);
            (
                b.clone(),
                "main".into(),
                vec![
                    "worktree".into(),
                    "add".into(),
                    "-b".into(),
                    b,
                    path_str.clone(),
                    "main".into(),
                ],
            )
        }
    };
    let verify_arg = format!("{start}^{{commit}}");
    let commit = git(
        &repo.primary,
        &["rev-parse", "--verify", "--quiet", &verify_arg],
    )
    .map_err(|e| WorktreeError::Message(format!("{start} names no commit: {e}")))?;
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    git(&repo.primary, &arg_refs)?;
    let git_dir_str = git(&path, &["rev-parse", "--absolute-git-dir"])?;
    let git_dir = PathBuf::from(&git_dir_str);
    write_atomic(
        &git_dir.join(LANE_FILE),
        format!("{}\n", req.lane).as_bytes(),
        0o600,
        0o700,
    )?;
    if let Some(adopt) = adopt_ref {
        write_atomic(
            &git_dir.join(ADOPTED_FILE),
            format!("{adopt}\n").as_bytes(),
            0o600,
            0o700,
        )?;
    }
    let sccache = configure_sccache(&repo).map_err(|e| {
        WorktreeError::Message(format!(
            "the worktree {} is made; writing its Cargo configuration failed: {e}",
            path.display()
        ))
    })?;
    repo.populate_bun_modules(&path, out);
    Ok(Added {
        path,
        branch,
        commit,
        lane: req.lane.clone(),
        adopted: adopt_ref.is_some(),
        remote: req.remote,
        sccache,
    })
}

fn host_bun_install(dir: &Path) -> Result<(), WorktreeError> {
    let Some(bun_path) = look_path("bun") else {
        return Err(WorktreeError::BunNotFound);
    };
    let spec = CommandSpec::new(bun_path.to_string_lossy().into_owned())
        .args(["install", "--frozen-lockfile", "--offline"])
        .cwd(dir);
    let out = run_captured(&spec)?;
    if !out.success {
        let stderr = out.stderr_trimmed();
        let detail = if stderr.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        } else {
            stderr
        };
        if detail.is_empty() {
            return Err(WorktreeError::Message(format!(
                "bun install --frozen-lockfile --offline: exit status {}",
                out.code
            )));
        }
        return Err(WorktreeError::Message(format!(
            "bun install --frozen-lockfile --offline: exit status {}: {detail}",
            out.code
        )));
    }
    Ok(())
}

/// One worktree entry from `git worktree list --porcelain`.
#[derive(Debug, Default, Clone)]
pub(crate) struct Entry {
    pub(crate) path: PathBuf,
    pub(crate) branch: String,
    pub(crate) head: String,
    pub(crate) locked: bool,
    pub(crate) prunable: bool,
}

/// Returns true when `path` exists without following a trailing symlink.
pub(crate) fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Runs `git` in `dir` with local repository overrides cleared, returning trimmed stdout.
pub(crate) fn git(dir: &Path, args: &[&str]) -> Result<String, WorktreeError> {
    let mut spec = CommandSpec::new("git").cwd(dir).args(args.iter().copied());
    for var in LOCAL_ENV_VARS {
        spec = spec.env_remove(*var);
    }
    for (k, _) in std::env::vars_os() {
        let s = k.to_string_lossy();
        if s.starts_with("GIT_CONFIG_KEY_") || s.starts_with("GIT_CONFIG_VALUE_") {
            spec = spec.env_remove(k);
        }
    }
    spec.timeout = Some(Duration::from_secs(600));
    let out = run_captured(&spec)?;
    if !out.success {
        return Err(WorktreeError::Message(format!(
            "git {}: exit status {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    out.stdout_trimmed().map_err(WorktreeError::from)
}

/// Matches `^[a-z0-9][a-z0-9-]{0,30}$`.
pub(crate) fn is_valid_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Matches `^[A-Za-z0-9][A-Za-z0-9._-]*$`.
pub(crate) fn is_valid_dir_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
