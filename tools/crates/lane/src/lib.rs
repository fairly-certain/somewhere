//! Path-ownership map and lane enforcement (`sw-lane`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod check;
pub mod cli;
pub mod gitsafe;
pub mod gomod;
pub mod grant;
pub mod map;
pub mod newpath;
mod report;
mod sha256;

/// Error returned by `sw-lane` operations.
#[derive(Debug, thiserror::Error)]
pub enum LaneError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Path has no owning rule in `lanes.toml`.
    #[error("{0}: no owner in lanes.toml")]
    NoOwner(String),
    /// Malformed request or CLI usage error.
    #[error("usage: {0}")]
    Usage(String),
    /// Invalid lane map, ownership refusal, or runtime error.
    #[error("{0}")]
    Message(String),
}

pub use crate::check::{
    CheckRequest, CheckResult, EXCEPTION_LOG, KIND_CLAIM, KIND_EXCEPTION, KIND_SKIP, LANE_FILE,
    Need, Record, Refusal, THRESHOLDS, check_branch_paths, check_repo, exception_rules, skip_check,
};
pub use crate::cli::run_cli;
pub use crate::gitsafe::{primary_hooks, safe_git_args, safe_git_env, unsafe_config};
pub use crate::gomod::CHECK_TOOL_MODULES;
pub use crate::grant::{
    Caller, Change, GRANT_LOG, Grant, GrantRequest, KIND_GRANT, KIND_REVOKE, NEEDS_DIR, NeedList,
    ShowGrant, change_kinds, entry_at, grant_file, read_grants, read_need_list, revoke_grants,
    write_grant, write_need_list,
};
pub use crate::map::{
    LANES, MAP_FILE, Map, ORCHESTRATOR, Rule, SHARED, branch_lane, embedded, known_owner, parse,
};
pub use crate::newpath::display;

#[cfg(test)]
mod cli_tests;
#[cfg(test)]
mod gitsafe_tests;
#[cfg(test)]
mod grant_tests;
#[cfg(test)]
mod lane_tests;
#[cfg(test)]
mod newpath_tests;
