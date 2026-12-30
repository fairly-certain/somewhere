//! Scorecard threshold checker, ratcheter, and static mark counter (`sw-scorecard`).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod check;
mod cli;
mod descriptors;
mod git;
mod known;
mod marks;
mod polls;
mod quota;
pub mod ratchet;
mod record;
mod rustlex;
mod stores;
mod swiftlex;
mod thresholds;
mod tighten;

use std::path::{Path, PathBuf};

/// Error returned by `sw-scorecard` operations.
#[derive(Debug, thiserror::Error)]
pub enum ScorecardError {
    /// Wrapper around core tool errors.
    #[error(transparent)]
    Core(#[from] sw_tools_core::ToolsError),
    /// An I/O error scoped to a specific path.
    #[error("{path}: {source}")]
    Io {
        /// Path involved in the failing operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Threshold breach, parse error, validation error, or CLI usage error.
    #[error("{0}")]
    Message(String),
}

impl ScorecardError {
    /// Builds a [`ScorecardError::Io`] attached to `path`.
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

pub use crate::check::{check, missing, retry, stale};
pub use crate::cli::run_cli;
pub use crate::descriptors::{DescriptorCounts, count_descriptors};
pub use crate::known::{
    FINDINGS_DIR, KNOWN_FAILURES_FILE, KnownFailure, KnownFailures, KnownKind,
    METRIC_KNOWN_FAILURES, count_known_failures, findings_for, known_failures_beside,
    load_known_failures,
};
pub use crate::marks::{
    MarkKind, bound_metrics, count_marks, exempt_metrics, is_mark_file, mark_kinds, mark_metrics,
};
pub use crate::polls::{METRIC_POLLS_GO, go_polls, poll_test_code};
pub use crate::quota::cpu_quota;
pub use crate::ratchet::{
    DiffEntry, LAND_SKIP_RATCHET_ENV, RatchetError, RatchetOrOther, RatchetViolation,
    SKIP_RATCHET_ENV, check_ratchet, check_static_debt_ratchet, check_working_tree_ratchet,
    parse_git_diff_raw, skip_ratchet,
};
pub use crate::record::{
    Better, Cause, Change, ENV_ATTEMPT, ENV_COMMIT, ENV_PATH, ENV_RUNNER, Line,
    METRIC_COMPUTE_BRIEF_BYTES_150_PROVIDERS, METRIC_COMPUTE_BRIEF_BYTES_DEFAULT, RUN_DEV_LOOP,
    RUN_EVAL, RUN_FULL, RUN_MUTANTS, RUN_MUTANTS_TRIAL, RUN_QUICK, RUN_RUST, RUNNER_THROTTLED,
    Status, Throttle, Verdict, append_lines, latency, quantile, read_lines, record, stamp,
    throttle_notes,
};
pub use crate::rustlex::{RustToken, RustTokenKind, lex_rust};
pub use crate::stores::filesystem_of;
pub use crate::swiftlex::{SwiftComment, lex_swift};
pub use crate::thresholds::{
    HostLimit, KNOWN_HOSTS, Threshold, Thresholds, load_thresholds, write_thresholds,
};
pub use crate::tighten::ratchet;
