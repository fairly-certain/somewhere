//! Shared error type for repository tooling crates.

use std::path::{Path, PathBuf};

/// Common error type for `sw-tools-core` helpers.
#[derive(Debug, thiserror::Error)]
pub enum ToolsError {
    /// An I/O error scoped to a specific path.
    #[error("{path}: {source}")]
    Io {
        /// Path involved in the failing operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// Spawning a child process failed.
    #[error("start {program}: {source}")]
    Spawn {
        /// Executable name or path.
        program: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// A child process exited with a non-zero status or signal.
    #[error("{command} failed (exit {code}): {stderr}")]
    CommandFailed {
        /// Human-readable command summary.
        command: String,
        /// Process exit code (`-1` when terminated by signal).
        code: i32,
        /// Trimmed standard error output.
        stderr: String,
    },
    /// A child process was interrupted or timed out.
    #[error("{command} cancelled: {reason}")]
    Cancelled {
        /// Human-readable command summary.
        command: String,
        /// Cancellation cause.
        reason: String,
    },
    /// Invalid UTF-8 output where UTF-8 text was expected.
    #[error("{context}: invalid UTF-8: {source}")]
    Utf8 {
        /// Description of the decoded source.
        context: String,
        /// UTF-8 decoding error.
        #[source]
        source: std::string::FromUtf8Error,
    },
    /// Generic message error for invalid arguments or invariants.
    #[error("{0}")]
    Message(String),
}

impl ToolsError {
    /// Builds an [`ToolsError::Io`] attached to `path`.
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}
