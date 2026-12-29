//! Shared primitives for Somewhere repository tooling crates.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod atomic;
pub mod error;
pub mod fs;
pub mod git;
pub mod hash;
pub mod process;
pub mod signal;
pub mod time;

pub use crate::error::ToolsError;
