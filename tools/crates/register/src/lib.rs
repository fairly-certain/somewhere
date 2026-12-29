//! Findings and implementation-log register CLI (`sw-register`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod allocate;
pub mod cli;
pub mod exceptions;
mod git;
pub mod lint;
pub mod markdown;
pub mod migrate;
pub mod types;

/// Error returned by `sw-register` operations.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// Neither register has been migrated to its folder yet.
    #[error("the registers are not migrated yet")]
    NotMigrated,
    /// Validation, format, or CLI usage error.
    #[error("{0}")]
    Message(String),
}

pub use crate::allocate::{
    COUNTER_FILE, LOCK_FILE, new_finding, new_finding_with_timeout, new_log,
};
pub use crate::cli::run_cli;
pub use crate::exceptions::{
    EXCEPTIONS_FILE, Exception, MAX_EXCEPTIONS, VERIFIED, exceptions, parse_exceptions,
};
pub use crate::git::EMPTY_TREE_SHA;
pub use crate::lint::{TRAILER, lint, lint_excepting};
pub use crate::migrate::{Migrated, migrate, prepare};
pub use crate::types::{
    DEFAULT_ROOT, Entry, FINDINGS, KINDS, Kind, LOG, TEMPLATE, finding_number, generate, stale,
    write_indexes,
};

#[cfg(test)]
mod cli_tests;
#[cfg(test)]
mod exceptions_tests;
#[cfg(test)]
mod markdown_tests;
#[cfg(test)]
mod register_tests;
#[cfg(test)]
mod repo_tests;
