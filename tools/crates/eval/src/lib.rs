//! Agent evaluation harness (`sw-eval`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod agent;
pub mod cli;
mod cli_support;
pub mod compare;
mod compare_print;
pub mod daemon;
mod daemon_ops;
pub mod digest;
pub mod export;
pub mod friction;
pub mod measure;
mod measure_facts;
mod measure_pointer;
mod measure_read;
pub mod record;
pub mod rescore_cmd;
pub mod scorecard_cmd;
pub mod scorecard_line;
pub mod skills_surface;
pub mod task;
pub mod vpn_scorecard;
pub mod workspace;
pub mod world;

pub use cli::run_cli;

/// Error returned by `sw-eval` operations.
#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Evaluation or CLI usage error.
    #[error("{0}")]
    Message(String),
}
