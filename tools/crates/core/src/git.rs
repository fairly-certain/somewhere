//! Clean `git` invocation matching `tools/internal/lane/gitsafe.go` and `check-tool.sh`.

use std::path::Path;

use crate::ToolsError;
use crate::process::{CommandOutput, CommandSpec, run_captured, run_stdout};

const STRIPPED_GIT_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// Builds a [`CommandSpec`] for `git` in `dir` that ignores caller git overrides,
/// global/system config, replace objects, attributes files, and fsmonitor.
pub fn safe_git_spec(dir: &Path, args: &[&str]) -> CommandSpec {
    let mut spec = CommandSpec::new("git")
        .cwd(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args([
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ]);
    for var in STRIPPED_GIT_VARS {
        spec = spec.env_remove(*var);
    }
    spec.args(args.iter().copied())
}

/// Runs `safe_git_spec` and returns captured output without failing on non-zero exit.
pub fn safe_git_captured(dir: &Path, args: &[&str]) -> Result<CommandOutput, ToolsError> {
    run_captured(&safe_git_spec(dir, args))
}

/// Runs `safe_git_spec` and requires exit 0, returning trimmed UTF-8 stdout.
pub fn safe_git_stdout(dir: &Path, args: &[&str]) -> Result<String, ToolsError> {
    run_stdout(&safe_git_spec(dir, args))
}

/// Runs ordinary `git` in `dir` (preserving `GIT_INDEX_FILE` / worktree env when hooks run)
/// and returns trimmed UTF-8 stdout.
pub fn git_stdout(dir: &Path, args: &[&str]) -> Result<String, ToolsError> {
    run_stdout(&CommandSpec::new("git").cwd(dir).args(args.iter().copied()))
}

/// Runs ordinary `git` in `dir` and returns captured output.
pub fn git_captured(dir: &Path, args: &[&str]) -> Result<CommandOutput, ToolsError> {
    run_captured(&CommandSpec::new("git").cwd(dir).args(args.iter().copied()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_git_runs_in_temp_repo() {
        let dir = tempfile::tempdir().expect("tempdir");
        safe_git_stdout(dir.path(), &["init", "-q", "-b", "main"]).expect("git init");
        let branch = safe_git_stdout(dir.path(), &["symbolic-ref", "--short", "HEAD"])
            .expect("symbolic-ref");
        assert_eq!(branch, "main");
    }
}
