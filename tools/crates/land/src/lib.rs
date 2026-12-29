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

/// Environment variable that skips the working-tree static-debt ratchet preflight.
pub const SKIP_RATCHET_ENV: &str = "SOMEWHERE_SKIP_RATCHET";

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
    if ratchet::skip_ratchet() {
        return Ok(());
    }
    match ratchet::check_ratchet(root, merge_base, "", true, out, None) {
        Ok(()) => Ok(()),
        Err(ratchet::RatchetOrOther::Ratchet(e)) => Err(LandError::Message(e.to_string())),
        Err(ratchet::RatchetOrOther::Other(e)) => Err(e),
    }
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
