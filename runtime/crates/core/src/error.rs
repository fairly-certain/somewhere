//! Shared error types, wire `ApiError`, and `RuntimeError` formatting/parsing.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

const RUNTIME_ERROR_PREFIX: &str = "host runtime ";
const RUNTIME_STEP_PREFIX: &str = "step: ";
const RUNTIME_DETAIL_LABEL: &str = "detail: ";

/// Convenience result alias for `sw-machined-core`.
pub type CoreResult<T> = Result<T, CoreError>;

/// JSON error envelope returned by `sw-machined` on non-200 HTTP responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ApiError {
    /// Builds an `ApiError` without step or detail metadata.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            step: None,
            detail: None,
        }
    }

    /// Attaches a step and optional detail string.
    pub fn with_step(mut self, step: impl Into<String>, detail: impl Into<String>) -> Self {
        let step = step.into();
        let detail = detail.into();
        self.step = (!step.is_empty()).then_some(step);
        self.detail = (!detail.is_empty()).then_some(detail);
        self
    }

    /// Converts this envelope into a [`RuntimeError`] with the given HTTP status.
    pub fn into_runtime_error(self, status: u16) -> RuntimeError {
        RuntimeError {
            status,
            code: self.code,
            message: self.message,
            step: self.step.unwrap_or_default(),
            detail: self.detail.unwrap_or_default(),
        }
    }
}

/// Refusal returned by the host runtime, matching Go's `machined.RuntimeError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub step: String,
    pub detail: String,
}

impl RuntimeError {
    /// Returns `(step, detail)` for callers that render them separately.
    pub fn failed_step(&self) -> (&str, &str) {
        (&self.step, &self.detail)
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{RUNTIME_ERROR_PREFIX}{}: {}", self.code, self.message)?;
        if !self.step.is_empty() {
            write!(f, "\n{RUNTIME_STEP_PREFIX}{}", self.step)?;
        }
        if !self.detail.is_empty() {
            write!(f, "\n{RUNTIME_DETAIL_LABEL}{}", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for RuntimeError {}

/// Recovers a [`RuntimeError`] printed by a `forge host runtime` command.
///
/// Mirrors Go's `machined.ParseRuntimeError`: matches the first line containing
/// `"host runtime <code>: <message>"` with a non-empty whitespace-free code, then
/// extracts the first `step: ` and `detail: ` lines that follow.
pub fn parse_runtime_error(text: &str) -> Option<RuntimeError> {
    let mut result: Option<RuntimeError> = None;
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if let Some(ref mut current) = result {
            if let Some(step) = line.strip_prefix(RUNTIME_STEP_PREFIX) {
                if current.step.is_empty() {
                    current.step = step.to_owned();
                }
            } else if let Some(detail) = line.strip_prefix(RUNTIME_DETAIL_LABEL)
                && current.detail.is_empty()
            {
                current.detail = detail.to_owned();
            }
            continue;
        }
        let Some(index) = line.find(RUNTIME_ERROR_PREFIX) else {
            continue;
        };
        let rest = &line[index + RUNTIME_ERROR_PREFIX.len()..];
        let Some((code, message)) = rest.split_once(": ") else {
            continue;
        };
        if code.is_empty() || code.contains([' ', '\t']) {
            continue;
        }
        result = Some(RuntimeError {
            status: 0,
            code: code.to_owned(),
            message: message.to_owned(),
            step: String::new(),
            detail: String::new(),
        });
    }
    result
}

/// Library error type for `sw-machined-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Refusal returned by `sw-machined`.
    #[error(transparent)]
    Runtime(#[from] RuntimeError),

    /// Protocol version mismatch or malformed HTTP response from `sw-machined`.
    #[error("host runtime protocol error: {0}")]
    Protocol(String),

    /// Response or request exceeded the 8 MiB message limit.
    #[error("{0}")]
    MessageLimit(String),

    /// Invalid input, manifest, digest, path, or configuration.
    #[error("{code}: {message}")]
    Invalid { code: String, message: String },

    /// Filesystem or strictfile failure.
    #[error("filesystem error ({code}): {message}")]
    Fs { code: String, message: String },

    /// Subprocess execution failure.
    #[error("process error ({code}): {message}")]
    Process { code: String, message: String },

    /// Operation was cancelled via signal or flag.
    #[error("operation cancelled: {0}")]
    Cancelled(String),

    /// Security or dumpable-protection failure.
    #[error("security error: {0}")]
    Security(String),

    /// JSON serialization or deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Low-level I/O error with context.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// Operation unsupported on this platform.
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),
}

impl CoreError {
    /// Builds an [`CoreError::Invalid`] error with a stable code.
    pub fn invalid(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Builds an [`CoreError::Fs`] error with a stable code.
    pub fn fs(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Fs {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Builds an [`CoreError::Process`] error with a stable code.
    pub fn process(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Process {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Attaches context to a [`std::io::Error`].
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Returns a stable error code when available.
    pub fn code(&self) -> &str {
        match self {
            Self::Runtime(err) => &err.code,
            Self::Protocol(_) => "SW_RUNTIME_PROTOCOL",
            Self::MessageLimit(_) => "SW_RUNTIME_MESSAGE_LIMIT",
            Self::Invalid { code, .. } | Self::Fs { code, .. } | Self::Process { code, .. } => code,
            Self::Cancelled(_) => "SW_OPERATION_CANCELLED",
            Self::Security(_) => "SW_SECURITY_ERROR",
            Self::Json(_) => "SW_JSON_ERROR",
            Self::Io { .. } => "SW_IO_ERROR",
            Self::Unsupported(_) => "SW_UNSUPPORTED_PLATFORM",
        }
    }
}
