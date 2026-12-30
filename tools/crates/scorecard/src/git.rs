//! Minimal config-proof git helpers for static-debt ratchet checks.

use std::collections::BTreeMap;
use std::path::Path;

use sw_tools_core::process::{CommandSpec, run_captured};

use crate::ScorecardError;

const STRIP_ENV: &[&str] = &["MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES"];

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

fn safe_git_args() -> Vec<String> {
    let mut args = Vec::with_capacity(1 + SAFE_SETTINGS.len() * 2);
    args.push("--no-replace-objects".into());
    for setting in SAFE_SETTINGS {
        args.push("-c".into());
        args.push((*setting).into());
    }
    args
}

fn safe_git_env() -> (BTreeMap<String, String>, Vec<String>) {
    let mut unset: Vec<String> = STRIP_ENV.iter().map(|s| (*s).to_owned()).collect();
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
    set.insert("GIT_EDITOR".into(), "true".into());
    set.insert("GIT_SEQUENCE_EDITOR".into(), "true".into());
    (set, unset)
}

/// Runs git in `dir` with `-z` output and returns non-empty paths untouched.
pub(crate) fn git_paths(dir: &Path, args: &[&str]) -> Result<Vec<String>, ScorecardError> {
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
) -> Result<String, ScorecardError> {
    let mut full_args: Vec<String> = vec!["-C".to_owned(), dir.to_string_lossy().into_owned()];
    full_args.extend(safe_git_args());
    full_args.extend(args.iter().map(|s| (*s).to_owned()));

    let (set, unset) = safe_git_env();
    let mut spec = CommandSpec::new("git").args(full_args.iter().map(String::as_str));
    for v in unset {
        spec = spec.env_remove(v);
    }
    for (k, v) in set {
        spec = spec.env(k, v);
    }
    for (k, v) in extra_env {
        spec = spec.env(*k, *v);
    }

    let out = run_captured(&spec)?;
    if !out.success {
        return Err(ScorecardError::Message(format!(
            "git {}: exit {}: {}",
            full_args.join(" "),
            out.code,
            out.stderr_trimmed()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_git_hardening_matches_gitsafe() {
        let args = safe_git_args();
        assert_eq!(
            args.first().map(String::as_str),
            Some("--no-replace-objects")
        );
        assert!(args.iter().any(|a| a == "core.hooksPath=/dev/null"));
        assert!(args.iter().any(|a| a == "protocol.allow=never"));
        assert!(args.iter().any(|a| a == "core.quotePath=false"));

        let (set, _unset) = safe_git_env();
        assert_eq!(
            set.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            set.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some("/dev/null")
        );
        assert_eq!(
            set.get("GIT_NO_REPLACE_OBJECTS").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            set.get("GIT_TERMINAL_PROMPT").map(String::as_str),
            Some("0")
        );
        assert_eq!(set.get("GIT_OPTIONAL_LOCKS").map(String::as_str), Some("0"));
    }
}
