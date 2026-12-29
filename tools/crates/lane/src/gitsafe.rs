//! Config-proof `git` invocations and local/worktree configuration audit.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::LaneError;

const RELATIVE_HOOKS_PATH: &str = "tools/scripts/git-hooks";

const SAFE_SETTINGS: &[&str] = &[
    "diff.ignoreSubmodules=none",
    "status.submoduleSummary=false",
    "submodule.recurse=false",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "core.splitIndex=false",
    "core.attributesFile=/dev/null",
    "core.hooksPath=/dev/null",
    "core.sshCommand=ssh",
    "core.editor=true",
    "sequence.editor=true",
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "log.showSignature=false",
    "diff.renames=false",
    "diff.noprefix=false",
    "rebase.autoSquash=false",
    "rebase.autoStash=false",
    "rebase.updateRefs=false",
    "rebase.instructionFormat=",
    "rerere.enabled=false",
    "gc.auto=0",
    "maintenance.auto=false",
    "protocol.allow=never",
    "core.quotePath=false",
];

/// Returns the fixed arguments every config-proof `git` call begins with.
pub fn safe_git_args() -> Vec<String> {
    let mut args = Vec::with_capacity(1 + SAFE_SETTINGS.len() * 2);
    args.push("--no-replace-objects".into());
    for setting in SAFE_SETTINGS {
        args.push("-c".into());
        args.push((*setting).into());
    }
    args
}

/// Returns the environment overrides (`set`, `unset`) for every config-proof `git` call.
pub fn safe_git_env() -> (BTreeMap<String, String>, Vec<String>) {
    let mut unset = Vec::new();
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("GIT_") {
            unset.push(name.into_owned());
        }
    }
    let mut set = BTreeMap::new();
    set.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    set.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    set.insert("GIT_NO_REPLACE_OBJECTS".into(), "1".into());
    set.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    set.insert("GIT_OPTIONAL_LOCKS".into(), "0".into());
    (set, unset)
}

/// Builds a config-proof `CommandSpec` for running `git` in `dir`.
pub(crate) fn safe_command(dir: &Path, args: &[&str]) -> CommandSpec {
    let (set, unset) = safe_git_env();
    let mut spec = CommandSpec::new("git").cwd(dir).args(safe_git_args());
    for key in unset {
        spec = spec.env_remove(key);
    }
    for (k, v) in set {
        spec = spec.env(k, v);
    }
    spec.args(args.iter().copied())
}

/// Runs config-proof `git` in `dir` and returns stdout with trailing newlines stripped.
pub(crate) fn git_run(dir: &Path, args: &[&str]) -> Result<String, LaneError> {
    let out = run_captured(&safe_command(dir, args))?;
    if !out.success {
        return Err(LaneError::Message(format!(
            "git {}: exit {}: {}",
            args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    let text = String::from_utf8(out.stdout)
        .map_err(|e| LaneError::Message(format!("git {}: invalid UTF-8: {e}", args.join(" "))))?;
    Ok(text.trim_end_matches('\n').to_owned())
}

/// Runs config-proof `git` in `dir` without failing on non-zero exit.
pub(crate) fn git_run_raw(dir: &Path, args: &[&str]) -> Result<(bool, Vec<u8>, String), LaneError> {
    let out = run_captured(&safe_command(dir, args))?;
    let stderr = out.stderr_trimmed();
    Ok((out.success, out.stdout, stderr))
}

/// Returns the primary checkout's hooks folder for the given common git directory.
pub fn primary_hooks(common: &Path) -> PathBuf {
    match common.parent() {
        Some(parent) => parent.join("tools").join("scripts").join("git-hooks"),
        None => PathBuf::from(RELATIVE_HOOKS_PATH),
    }
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn allowed_hooks_path(value: &str, hooks: &Path) -> bool {
    if value.trim().is_empty() {
        return false;
    }
    let clean = clean_path(Path::new(value));
    let clean_hooks = clean_path(hooks);
    clean == clean_hooks || clean.to_string_lossy() == RELATIVE_HOOKS_PATH
}

fn is_unsafe_key(key: &str) -> bool {
    if matches!(
        key,
        "core.hookspath"
            | "core.fsmonitor"
            | "core.attributesfile"
            | "core.sshcommand"
            | "core.editor"
            | "core.pager"
            | "core.askpass"
            | "core.gitproxy"
            | "core.worktree"
            | "core.excludesfile"
            | "sequence.editor"
            | "include.path"
            | "extensions.worktreeconfig"
    ) {
        return true;
    }
    if key.starts_with("diff.")
        || key.starts_with("filter.")
        || key.starts_with("includeif.")
        || key.starts_with("alias.")
        || key.starts_with("rebase.")
        || key.starts_with("rerere.")
        || key.starts_with("protocol.")
        || key.starts_with("credential.")
        || key.starts_with("gpg.")
        || key.starts_with("status.")
        || key.starts_with("submodule.")
        || key.starts_with("uploadpack.")
        || key.starts_with("receive.")
    {
        return true;
    }
    if key.starts_with("merge.") && key.ends_with(".driver") {
        return true;
    }
    if key.starts_with("url.") && (key.ends_with(".insteadof") || key.ends_with(".pushinsteadof")) {
        return true;
    }
    false
}

/// Lists unsafe configuration keys in `--local` and `--worktree` git config.
///
/// `core.hooksPath` pointing to `hooks` or relative `tools/scripts/git-hooks` is exempt.
pub fn unsafe_config(dir: &Path, hooks: &Path) -> Result<Vec<String>, LaneError> {
    let mut out = Vec::new();
    for scope in ["--local", "--worktree"] {
        let (ok, stdout, stderr) =
            git_run_raw(dir, &["config", "--null", "--show-origin", "--list", scope])?;
        if !ok {
            if scope == "--worktree" {
                continue;
            }
            return Err(LaneError::Message(format!(
                "git config --list {scope}: {stderr}"
            )));
        }
        let text = String::from_utf8_lossy(&stdout);
        let fields: Vec<&str> = text.split('\0').collect();
        let mut i = 0;
        while i + 1 < fields.len() {
            let origin = fields[i];
            let entry = fields[i + 1];
            i += 2;
            let (raw_key, value) = entry.split_once('\n').unwrap_or((entry, ""));
            let key = raw_key.to_ascii_lowercase();
            if !is_unsafe_key(&key) {
                continue;
            }
            if key == "core.hookspath" && allowed_hooks_path(value, hooks) {
                continue;
            }
            let file = origin.strip_prefix("file:").unwrap_or(origin);
            out.push(format!(
                "{key} = {value:?}, in {origin}: remove it with git config --file {file} --unset-all {key}"
            ));
        }
    }
    Ok(out)
}
