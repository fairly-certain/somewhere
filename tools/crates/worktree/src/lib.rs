//! Agent worktree manager (`sw-worktree`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod budget;
pub mod caches;
pub mod cli;
mod flags;
pub mod list;
pub mod prune;
pub mod remove;
pub mod sccache;
pub mod usercargo;
mod usercargo_plan;
pub mod worktree;

/// Error returned by `sw-worktree` operations.
#[derive(Debug, thiserror::Error)]
pub enum WorktreeError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Wrapper around lane errors.
    #[error(transparent)]
    Lane(#[from] sw_lane::LaneError),
    /// Sentinel returned when `bun` is not found on `PATH`.
    #[error("bun is not on PATH")]
    BunNotFound,
    /// Worktree invariant or CLI usage error.
    #[error("{0}")]
    Message(String),
}

pub use crate::budget::{
    AgedAction, DEFAULT_INCREMENTAL_DAYS, DEFAULT_PRIMARY_TARGET_BUDGET_GIB,
    DEFAULT_TARGET_BUDGET_GIB, DEFAULT_TOTAL_TARGET_BUDGET_GIB, TargetAction,
};
pub use crate::caches::{
    DEFAULT_GO_CACHE_BUDGET_GIB, DEFAULT_GO_MOD_CACHE_BUDGET_GIB, DockerAction, GoCacheAction,
};
pub use crate::cli::{run_cli, run_with_env};
pub use crate::list::{Row, disk_usage, list};
pub use crate::prune::{PruneOptions, PruneResult, prune, prune_with_partial};
pub use crate::remove::remove;
pub use crate::sccache::{
    SCCACHE_CACHE_SIZE, SCCACHE_CONFIG, SCCACHE_INSTALL_PREFIX, sccache_server_state,
    sccache_server_state_env, sccache_warning,
};
pub use crate::usercargo::{
    SccacheSetupRequest, cargo_home, sccache_status, setup_sccache, unset_sccache,
};
pub use crate::worktree::{
    ADOPTED_FILE, AddRequest, Added, DEFAULT_MIN_FREE_GIB, DEFAULT_RESERVE_GIB, Env, GIB,
    LANE_FILE, add, cksum, hook_key, lanes,
};

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod caches_tests;
#[cfg(test)]
mod cli_tests;
#[cfg(test)]
mod prune_tests;
#[cfg(test)]
mod remove_tests;
#[cfg(test)]
mod sccache_tests;
#[cfg(test)]
mod usercargo_tests;
#[cfg(test)]
mod worktree_tests;
