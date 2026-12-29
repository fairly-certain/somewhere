//! User-wide Cargo `config.toml` file I/O for `sccache-setup`, `sccache-unset`, and `sccache-check`.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use jiff::tz::TimeZone;
use sw_tools_core::atomic::{sync_dir, write_atomic};

use crate::WorktreeError;
use crate::sccache::{SCCACHE_CACHE_SIZE, SCCACHE_CONFIG, SCCACHE_INSTALL_PREFIX};
use crate::usercargo_plan::{
    decode_toml, line_diff, plan_sccache_setup, plan_sccache_unset, sccache_settings,
};
use crate::worktree::{Env, Repo, open, say};

/// Returns `CARGO_HOME`, else `~/.cargo`.
pub fn cargo_home() -> PathBuf {
    if let Some(h) = std::env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(h);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".cargo")
}

fn user_cargo_config(cargo_home: &Path) -> PathBuf {
    cargo_home.join("config.toml")
}

/// Request for `sccache-setup` and `sccache-unset`.
#[derive(Debug, Clone)]
pub struct SccacheSetupRequest {
    /// Print planned change without writing.
    pub dry_run: bool,
    /// User's Cargo home directory holding `config.toml`.
    pub cargo_home: PathBuf,
    /// Timestamp used for naming backups.
    pub now: Timestamp,
}

struct UserConfigFile {
    path: PathBuf,
    target: PathBuf,
    data: Vec<u8>,
    existed: bool,
    mode: u32,
}

impl UserConfigFile {
    fn name(&self) -> String {
        if self.target != self.path {
            format!(
                "{} (a link to {})",
                self.path.display(),
                self.target.display()
            )
        } else {
            self.path.display().to_string()
        }
    }
}

fn read_user_config(home: &Path) -> Result<UserConfigFile, WorktreeError> {
    if home.as_os_str().is_empty() {
        return Err(WorktreeError::Message(
            "no Cargo home: set CARGO_HOME or HOME".into(),
        ));
    }
    let path = user_cargo_config(home);
    let mut target = path.clone();
    if fs::symlink_metadata(&path).is_ok() {
        target = fs::canonicalize(&path).map_err(|e| {
            WorktreeError::Message(format!(
                "{} is a link that names no file ({e}): fix or remove it first",
                path.display()
            ))
        })?;
    }
    let legacy = home.join("config");
    if fs::symlink_metadata(&legacy).is_ok() {
        let same = fs::canonicalize(&legacy).ok();
        if same.as_ref() != Some(&target) {
            return Err(WorktreeError::Message(format!(
                "{} exists, which Cargo reads before config.toml: merge it into config.toml by hand first, or make it a link to config.toml",
                legacy.display()
            )));
        }
    }
    let data = match fs::read(&target) {
        Ok(d) => d,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(UserConfigFile {
                path,
                target,
                data: Vec::new(),
                existed: false,
                mode: 0o644,
            });
        }
        Err(e) => {
            return Err(WorktreeError::Message(format!(
                "read {}: {e}",
                target.display()
            )));
        }
    };
    let meta = fs::metadata(&target)
        .map_err(|e| WorktreeError::Message(format!("stat {}: {e}", target.display())))?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    let f = UserConfigFile {
        path,
        target,
        data,
        existed: true,
        mode,
    };
    if mode & 0o200 == 0 {
        return Err(WorktreeError::Message(format!(
            "{} is read-only (mode {mode:04o}): the setup changes nothing in it; make it writable first if you want it changed",
            f.name()
        )));
    }
    Ok(f)
}

fn backup_path(
    dir: &Path,
    now: Timestamp,
    data: &[u8],
    mode: u32,
) -> Result<PathBuf, WorktreeError> {
    let ts = now
        .to_zoned(TimeZone::UTC)
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let base = dir.join(format!("config.toml.bak-{ts}"));
    for n in 1..1000 {
        let candidate = if n == 1 {
            base.clone()
        } else {
            dir.join(format!("config.toml.bak-{ts}-{n}"))
        };
        match File::create_new(&candidate) {
            Ok(mut file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(mode)).map_err(
                        |e| WorktreeError::Message(format!("chmod {}: {e}", candidate.display())),
                    )?;
                }
                #[cfg(not(unix))]
                let _ = mode;
                file.write_all(data).map_err(|e| {
                    WorktreeError::Message(format!("write {}: {e}", candidate.display()))
                })?;
                file.sync_all().map_err(|e| {
                    WorktreeError::Message(format!("sync {}: {e}", candidate.display()))
                })?;
                drop(file);
                sync_dir(dir)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "create {}: {e}",
                    candidate.display()
                )));
            }
        }
    }
    Err(WorktreeError::Message(format!(
        "999 backups named {} already exist",
        base.display()
    )))
}

fn write_user_config(
    f: &UserConfigFile,
    data: &[u8],
    now: Timestamp,
) -> Result<Option<PathBuf>, WorktreeError> {
    let backup = if f.existed {
        let parent = f.path.parent().unwrap_or_else(|| Path::new("."));
        Some(backup_path(parent, now, &f.data, f.mode)?)
    } else {
        None
    };
    if data.is_empty() && f.target == f.path {
        match fs::remove_file(&f.path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(WorktreeError::Message(format!(
                    "remove {}: {e}",
                    f.path.display()
                )));
            }
        }
        return Ok(backup);
    }
    write_atomic(&f.target, data, f.mode, 0o755)?;
    Ok(backup)
}

/// Configures `sccache` as the user-wide `rustc-wrapper` in `$CARGO_HOME/config.toml`.
pub fn setup_sccache(
    env: &Env,
    req: &SccacheSetupRequest,
    out: &mut dyn Write,
) -> Result<(), WorktreeError> {
    let repo = open(env)?;
    let pin = repo.sccache_pinned()?;
    if pin.is_empty() {
        return Err(WorktreeError::Message(
            "cli/Makefile pins no SCCACHE_VERSION".into(),
        ));
    }
    let (have, why) = repo.sccache_on_path(&pin);
    if !why.is_empty() {
        return Err(WorktreeError::Message(format!(
            "{why}: install it with `{SCCACHE_INSTALL_PREFIX}{pin}`; nothing was written, and Cargo builds without sccache as before"
        )));
    }
    if let Some(start) = &env.sccache_start
        && let Err(e) = start(&env.sccache_dir)
    {
        return Err(WorktreeError::Message(format!(
            "sccache {have} is on PATH but its server does not start: {e}; nothing was written"
        )));
    }
    let f = read_user_config(&req.cargo_home)?;
    let path_name = f.name();
    let settings = sccache_settings(&env.sccache_dir);
    let (data, changed) = plan_sccache_setup(&f.data, &settings)
        .map_err(|e| WorktreeError::Message(format!("{path_name} is left as it is: {e}")))?;
    let legacy = repo.primary.join(SCCACHE_CONFIG);
    let legacy_ours = legacy_sccache_config_is_ours(&repo);
    if !changed {
        say(
            out,
            &format!(
                "sccache: {path_name} already makes sccache {have} the rustc wrapper of every Cargo build, caching in {}",
                env.sccache_dir.display()
            ),
        );
    } else {
        let diff = line_diff(&f.data, &data);
        say(
            out,
            &format!(
                "sccache: the change to {path_name}:\n{}",
                diff.trim_end_matches('\n')
            ),
        );
    }
    if req.dry_run {
        if legacy_ours {
            say(
                out,
                &format!(
                    "sccache: would remove {}, which the user's configuration makes redundant",
                    legacy.display()
                ),
            );
        }
        say(out, "sccache: a dry run; nothing was written");
        return Ok(());
    }
    if changed {
        if let Some(backup) = write_user_config(&f, &data, req.now)? {
            say(
                out,
                &format!("sccache: the old file is backed up at {}", backup.display()),
            );
        }
        say(
            out,
            &format!(
                "sccache: wrote {path_name}: sccache {have} is the rustc wrapper of every Cargo build of this user, caching in {}, at most {SCCACHE_CACHE_SIZE}; make sccache-unset undoes it",
                env.sccache_dir.display()
            ),
        );
    }
    if legacy_ours {
        repo.remove_sccache_config()?;
        say(
            out,
            &format!(
                "sccache: removed {}, which the user's configuration makes redundant",
                legacy.display()
            ),
        );
    }
    Ok(())
}

/// Removes the lines `sccache-setup` wrote from `$CARGO_HOME/config.toml`.
pub fn unset_sccache(
    env: &Env,
    req: &SccacheSetupRequest,
    out: &mut dyn Write,
) -> Result<(), WorktreeError> {
    let f = read_user_config(&req.cargo_home)?;
    let path_name = f.name();
    if !f.existed {
        say(
            out,
            &format!("sccache: there is no {path_name}; nothing to undo"),
        );
        return Ok(());
    }
    let settings = sccache_settings(&env.sccache_dir);
    let (data, changed) = plan_sccache_unset(&f.data, &settings)
        .map_err(|e| WorktreeError::Message(format!("{path_name} is left as it is: {e}")))?;
    if !changed {
        say(
            out,
            &format!("sccache: {path_name} holds no line the setup wrote; nothing to undo"),
        );
        return Ok(());
    }
    let diff = line_diff(&f.data, &data);
    say(
        out,
        &format!(
            "sccache: the change to {path_name}:\n{}",
            diff.trim_end_matches('\n')
        ),
    );
    if req.dry_run {
        say(out, "sccache: a dry run; nothing was written");
        return Ok(());
    }
    let backup = write_user_config(&f, &data, req.now)?;
    let verb = if data.is_empty() && f.target == f.path {
        "removed, as nothing else was in it,"
    } else {
        "wrote"
    };
    let backup_str = backup.map(|p| p.display().to_string()).unwrap_or_default();
    say(
        out,
        &format!(
            "sccache: {verb} {path_name}; the old file is backed up at {backup_str}. Cargo builds without sccache"
        ),
    );
    Ok(())
}

fn user_wrapper(cargo_home: &Path) -> Option<(PathBuf, String)> {
    if cargo_home.as_os_str().is_empty() {
        return None;
    }
    let path = user_cargo_config(cargo_home);
    let data = fs::read(&path).ok()?;
    let m = decode_toml(&data).ok()?;
    let wrapper = m
        .get("build")
        .and_then(toml::Value::as_table)
        .and_then(|b| b.get("rustc-wrapper"))
        .and_then(toml::Value::as_str)?
        .trim()
        .to_owned();
    Some((path, wrapper))
}

pub(crate) fn user_sccache(cargo_home: &Path) -> Option<PathBuf> {
    let (path, wrapper) = user_wrapper(cargo_home)?;
    if !wrapper.is_empty()
        && Path::new(&wrapper).file_name().and_then(|s| s.to_str()) == Some("sccache")
    {
        Some(path)
    } else {
        None
    }
}

pub(crate) fn user_kache(cargo_home: &Path) -> Option<(PathBuf, String)> {
    let (path, wrapper) = user_wrapper(cargo_home)?;
    if !wrapper.is_empty()
        && Path::new(&wrapper).file_name().and_then(|s| s.to_str()) == Some("kache")
    {
        Some((path, wrapper))
    } else {
        None
    }
}

/// Returns one status line for `sccache-check` and whether sccache is set up and usable.
pub fn sccache_status(env: &Env, cargo_home: &Path) -> Result<(String, bool), WorktreeError> {
    let repo = open(env)?;
    let pin = repo.sccache_pinned()?;
    let cfg_path = user_cargo_config(cargo_home);
    let set = user_sccache(cargo_home);
    let (have, why) = repo.sccache_on_path(&pin);
    if let Some(path) = set {
        if !why.is_empty() {
            Ok((
                format!(
                    "WARNING: {} makes sccache the rustc wrapper, but {why}, so every Cargo build of this user fails; install it, or run make sccache-unset",
                    path.display()
                ),
                false,
            ))
        } else {
            Ok((
                format!(
                    "sccache: {} makes sccache {have} the rustc wrapper of every Cargo build of this user",
                    path.display()
                ),
                true,
            ))
        }
    } else {
        Ok((
            format!(
                "sccache: not set up: {} makes no sccache the rustc wrapper; make sccache-setup does",
                cfg_path.display()
            ),
            false,
        ))
    }
}

pub(crate) fn legacy_sccache_config_is_ours(repo: &Repo) -> bool {
    let Ok(data) = fs::read(repo.primary.join(SCCACHE_CONFIG)) else {
        return false;
    };
    if !data.starts_with(b"# Written once by forge-worktree add") {
        return false;
    }
    let Ok(m) = decode_toml(&data) else {
        return false;
    };
    if m.len() != 2 {
        return false;
    }
    let Some(b) = m.get("build").and_then(toml::Value::as_table) else {
        return false;
    };
    let Some(e) = m.get("env").and_then(toml::Value::as_table) else {
        return false;
    };
    b.len() == 1
        && b.get("rustc-wrapper").and_then(toml::Value::as_str) == Some("sccache")
        && e.len() == 3
        && e.contains_key("SCCACHE_CACHE_SIZE")
        && e.contains_key("SCCACHE_DIR")
        && e.get("SCCACHE_IGNORE_SERVER_IO_ERROR")
            .and_then(toml::Value::as_str)
            == Some("1")
}
