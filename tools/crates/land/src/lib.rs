//! Local merge queue and static-debt ratchet (`sw-land`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod attempt;
pub mod cli;
mod git;
pub mod harness;
pub mod harness_build;
pub mod harness_key;
mod harness_meta;
pub mod harness_populate;
mod harness_preflight;
mod harness_snapshot;
pub mod lane;
mod lock;
pub mod measure;
pub mod queue;
pub mod ratchet;
mod recover;
pub mod state;

use std::io::Write;
use std::path::Path;

pub use sw_scorecard::ratchet::{LAND_SKIP_RATCHET_ENV, RatchetError, SKIP_RATCHET_ENV};

/// Error returned by `sw-land` operations.
#[derive(Debug, thiserror::Error)]
pub enum LandError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Wrapper around lane errors.
    #[error(transparent)]
    Lane(#[from] sw_lane::LaneError),
    /// Wrapper around scorecard errors.
    #[error(transparent)]
    Scorecard(#[from] sw_scorecard::ScorecardError),
    /// Merge queue, ratchet breach, or CLI usage error.
    #[error("{0}")]
    Message(String),
}

/// Checks working-tree static-debt marks, polls, and known failures against `thresholds.json`.
pub fn check_working_tree_ratchet(
    root: &Path,
    merge_base: &str,
    out: &mut dyn Write,
) -> Result<(), LandError> {
    sw_scorecard::check_working_tree_ratchet(root, merge_base, out).map_err(LandError::from)
}

/// Runs the `sw-land` CLI entrypoint.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, LandError> {
    cli::run_cli(args, out, err)
}

#[cfg(test)]
mod unit_tests;
