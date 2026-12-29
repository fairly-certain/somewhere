//! sccache detection, server health checks, and legacy worktree Cargo config handling.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::WorktreeError;
use crate::usercargo::{legacy_sccache_config_is_ours, sccache_status, user_kache, user_sccache};
use crate::worktree::{Env, Repo, WORKTREES_DIR, open};

/// Legacy Cargo configuration path written once by `sw-worktree add` before user-wide setup.
pub const SCCACHE_CONFIG: &str = ".claude/worktrees/.cargo/config.toml";

/// Maximum size of the shared compilation cache.
pub const SCCACHE_CACHE_SIZE: &str = "40G";

/// Install command prefix formatted with the pinned version.
pub const SCCACHE_INSTALL_PREFIX: &str = "cargo install --locked sccache --version ";

/// Returns the version of `sccache` on `PATH`, or empty string when absent.
pub(crate) fn installed_sccache() -> String {
    let spec = CommandSpec::new("sccache").arg("--version");
    let Ok(out) = run_captured(&spec) else {
        return String::new();
    };
    if !out.success {
        return String::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_sccache_version(&text).unwrap_or_default().to_owned()
}

/// Returns whether dotted numeric version `have` is at least `want`.
pub(crate) fn at_least(have: &str, want: &str) -> bool {
    let h: Vec<&str> = have.split('.').collect();
    let w: Vec<&str> = want.split('.').collect();
    for i in 0..h.len().max(w.len()) {
        let a: i64 = h.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
        let b: i64 = w.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
        if a != b {
            return a > b;
        }
    }
    true
}

fn sccache_env(dir: &Path) -> Vec<(&'static str, String)> {
    vec![
        ("SCCACHE_DIR", dir.to_string_lossy().into_owned()),
        ("SCCACHE_CACHE_SIZE", SCCACHE_CACHE_SIZE.to_owned()),
        ("SCCACHE_IGNORE_SERVER_IO_ERROR", "1".to_owned()),
    ]
}

/// Starts the sccache server with the shared cache environment, or verifies one already answers.
pub(crate) fn start_sccache(dir: &Path) -> Result<(), WorktreeError> {
    let mut start_spec = CommandSpec::new("sccache").arg("--start-server");
    for (k, v) in sccache_env(dir) {
        start_spec = start_spec.env(k, v);
    }
    let start = run_captured(&start_spec)?;
    if start.success {
        return Ok(());
    }
    let mut stats_spec = CommandSpec::new("sccache").arg("--show-stats");
    for (k, v) in sccache_env(dir) {
        stats_spec = stats_spec.env(k, v);
    }
    if let Ok(stats) = run_captured(&stats_spec)
        && stats.success
    {
        return Ok(());
    }
    Err(WorktreeError::Message(format!(
        "sccache --start-server: exit status {}: {}",
        start.code,
        start.stderr_trimmed()
    )))
}

#[derive(serde::Deserialize)]
struct SccacheStatsOutput {
    #[serde(default)]
    stats: SccacheStatsInner,
    #[serde(default)]
    cache_location: String,
    #[serde(default)]
    cache_size: i64,
    #[serde(default)]
    max_cache_size: i64,
}

#[derive(Default, serde::Deserialize)]
struct SccacheStatsInner {
    #[serde(default)]
    cache_hits: SccacheCounts,
    #[serde(default)]
    cache_misses: SccacheCounts,
}

#[derive(Default, serde::Deserialize)]
struct SccacheCounts {
    #[serde(default)]
    counts: BTreeMap<String, i64>,
}

/// Queries the sccache server for statistics and formats a single status line.
pub fn sccache_server_state(dir: &Path) -> String {
    let mut spec = CommandSpec::new("sccache")
        .args(["--show-stats", "--stats-format", "json"])
        .timeout(Duration::from_secs(10));
    for (k, v) in sccache_env(dir) {
        spec = spec.env(k, v);
    }
    let out = match run_captured(&spec) {
        Ok(o) if o.success => o,
        Ok(o) => {
            return format!(
                "sccache: the server does not answer (exit status {}): builds run rustc themselves, slower; sccache --stop-server, when no build runs, lets the next build start it again",
                o.code
            );
        }
        Err(e) => {
            return format!(
                "sccache: the server does not answer ({e}): builds run rustc themselves, slower; sccache --stop-server, when no build runs, lets the next build start it again"
            );
        }
    };
    let st: SccacheStatsOutput = match serde_json::from_slice(&out.stdout) {
        Ok(parsed) => parsed,
        Err(e) => {
            return format!(
                "sccache: the server answers, with statistics this check cannot read: {e}"
            );
        }
    };
    let hits = st.stats.cache_hits.counts.get("Rust").copied().unwrap_or(0);
    let misses = st
        .stats
        .cache_misses
        .counts
        .get("Rust")
        .copied()
        .unwrap_or(0);
    let rate = if hits + misses > 0 {
        format!(
            "{hits} of {} Rust compilations served ({:.0}%)",
            hits + misses,
            100.0 * (hits as f64) / ((hits + misses) as f64)
        )
    } else {
        "no Rust compilation yet".to_owned()
    };
    format!(
        "sccache: the server answers: {}, {:.1} of {:.0} GiB used, {rate} since it started",
        st.cache_location.trim(),
        (st.cache_size as f64) / ((1u64 << 30) as f64),
        (st.max_cache_size as f64) / ((1u64 << 30) as f64)
    )
}

/// Calls `env.sccache_state` if configured.
pub fn sccache_server_state_env(env: &Env) -> String {
    match &env.sccache_state {
        Some(f) => f(&env.sccache_dir),
        None => String::new(),
    }
}

impl Repo {
    /// Returns the `SCCACHE_VERSION` pinned in `<primary>/cli/Makefile`, or empty string.
    pub(crate) fn sccache_pinned(&self) -> Result<String, WorktreeError> {
        let path = self.primary.join("cli").join("Makefile");
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "read {}: {e}",
                    path.display()
                )));
            }
        };
        Ok(parse_sccache_pin(&text).unwrap_or_default().to_owned())
    }

    /// Returns `(version, reason)` where `reason` is empty iff sccache on `PATH` meets `pin`.
    pub(crate) fn sccache_on_path(&self, pin: &str) -> (String, String) {
        let have = self.env.sccache.as_ref().map(|f| f()).unwrap_or_default();
        if have.is_empty() {
            (have, "no sccache is on PATH".to_owned())
        } else if !pin.is_empty() && !at_least(&have, pin) {
            (
                have.clone(),
                format!("the sccache on PATH is {have}, older than the pinned {pin}"),
            )
        } else {
            (have, String::new())
        }
    }

    /// Checks whether the legacy worktree Cargo config should be removed by `prune`.
    pub(crate) fn sccache_broken(&self) -> Result<Option<(PathBuf, String)>, WorktreeError> {
        let path = self.primary.join(SCCACHE_CONFIG);
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "read {}: {e}",
                    path.display()
                )));
            }
        };
        if !contains_bytes(&data, br#"rustc-wrapper = "sccache""#) {
            return Ok(None);
        }
        let pin = self.sccache_pinned()?;
        let (_, why) = self.sccache_on_path(&pin);
        if !why.is_empty() {
            return Ok(Some((
                path,
                format!(
                    "it makes sccache the rustc wrapper, but {why}, so Cargo fails in every agent worktree"
                ),
            )));
        }
        if let Some(user) = user_sccache(&self.env.cargo_home)
            && legacy_sccache_config_is_ours(self)
        {
            return Ok(Some((
                path,
                format!(
                    "{} makes sccache the wrapper of every build, so it is redundant",
                    user.display()
                ),
            )));
        }
        if let Some((user, _)) = user_kache(&self.env.cargo_home)
            && legacy_sccache_config_is_ours(self)
        {
            return Ok(Some((
                path,
                format!(
                    "{} makes kache the wrapper of every build, so it is redundant",
                    user.display()
                ),
            )));
        }
        Ok(None)
    }

    /// Deletes the legacy worktree Cargo config and its `.cargo` parent directory if empty.
    pub(crate) fn remove_sccache_config(&self) -> Result<(), WorktreeError> {
        let path = self.primary.join(SCCACHE_CONFIG);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "remove {}: {e}",
                    path.display()
                )));
            }
        }
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
        Ok(())
    }
}

/// Returns one summary line for `sw-worktree add` describing which rustc wrapper is active.
pub(crate) fn configure_sccache(repo: &Repo) -> Result<String, WorktreeError> {
    let pin = repo.sccache_pinned()?;
    if let Some((path, wrapper)) = user_kache(&repo.env.cargo_home) {
        let spec = CommandSpec::new(&wrapper).arg("--version");
        return match run_captured(&spec) {
            Ok(out) if out.success => {
                let ver = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                let ver = if ver.is_empty() {
                    "kache".to_owned()
                } else {
                    ver
                };
                Ok(format!(
                    "kache: {} makes {ver} the rustc wrapper of every Cargo build of this user",
                    path.display()
                ))
            }
            Ok(out) => Ok(format!(
                "kache: WARNING: {} makes {wrapper} the rustc wrapper, but it does not run (exit status {}), so every Cargo build fails; reinstall kache or unset [build] rustc-wrapper",
                path.display(),
                out.code
            )),
            Err(e) => Ok(format!(
                "kache: WARNING: {} makes {wrapper} the rustc wrapper, but it does not run ({e}), so every Cargo build fails; reinstall kache or unset [build] rustc-wrapper",
                path.display()
            )),
        };
    }
    if let Some(path) = user_sccache(&repo.env.cargo_home) {
        let (have, why) = repo.sccache_on_path(&pin);
        if !why.is_empty() {
            return Ok(format!(
                "sccache: WARNING: {} makes sccache the rustc wrapper, but {why}, so every Cargo build fails; install it with `{SCCACHE_INSTALL_PREFIX}{pin}`, or run make sccache-unset",
                path.display()
            ));
        }
        return Ok(format!(
            "sccache: {} makes sccache {have} the rustc wrapper of every Cargo build of this user",
            path.display()
        ));
    }
    let legacy = repo
        .primary
        .join(WORKTREES_DIR)
        .join(".cargo")
        .join("config.toml");
    if let Ok(data) = fs::read(&legacy)
        && contains_bytes(&data, br#"rustc-wrapper = "sccache""#)
    {
        let (_, why) = repo.sccache_on_path(&pin);
        if !why.is_empty() {
            return Ok(format!(
                "sccache: WARNING: {} makes sccache the rustc wrapper, but {why}, so Cargo fails in every agent worktree; install it with `{SCCACHE_INSTALL_PREFIX}{pin}`, or run make worktree-prune to remove the configuration",
                legacy.display()
            ));
        }
        return Ok(format!(
            "sccache: {} makes sccache the rustc wrapper of every agent worktree; make sccache-setup replaces it with the user's configuration, for every build",
            legacy.display()
        ));
    }
    Ok("sccache: not set up for this user: make sccache-setup makes it the rustc wrapper of every Cargo build; the worktree builds without it".to_owned())
}

/// Returns warning lines for `sw-worktree list` when any configured sccache is unusable.
pub fn sccache_warning(env: &Env) -> Result<String, WorktreeError> {
    let repo = open(env)?;
    let mut lines = Vec::new();
    if user_sccache(&env.cargo_home).is_some() {
        let (line, usable) = sccache_status(env, &env.cargo_home)?;
        if !usable {
            lines.push(line);
        }
    }
    if let Some((path, why)) = repo.sccache_broken()?
        && why.starts_with("it makes sccache")
    {
        lines.push(format!(
            "WARNING: {}: {why}; make worktree-prune removes it",
            path.display()
        ));
    }
    Ok(lines.join("\n"))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Matches `(?m)^SCCACHE_VERSION \?= *(\S+)\s*$`.
fn parse_sccache_pin(text: &str) -> Option<&str> {
    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("SCCACHE_VERSION ?= ") {
            let trimmed = rest.trim_start_matches(' ').trim_end();
            if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
                return Some(trimmed);
            }
        } else if let Some(rest) = line.strip_prefix("SCCACHE_VERSION ?=") {
            let trimmed = rest.trim_start_matches(' ').trim_end();
            if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Matches `sccache (\d+(?:\.\d+)*)`.
fn parse_sccache_version(text: &str) -> Option<&str> {
    let mut search = text;
    while let Some(idx) = search.find("sccache ") {
        let after = &search[idx + "sccache ".len()..];
        let mut end = 0;
        let bytes = after.as_bytes();
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        if end > 0 {
            while end < bytes.len() && bytes[end] == b'.' {
                let dot = end + 1;
                let mut seg = dot;
                while seg < bytes.len() && bytes[seg].is_ascii_digit() {
                    seg += 1;
                }
                if seg == dot {
                    break;
                }
                end = seg;
            }
            return Some(&after[..end]);
        }
        search = after;
    }
    None
}
