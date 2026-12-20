//! Error and outcome types for the Docker Engine API client.

use sw_compute::ProcessError;

use crate::wire::{API_VERSION, MIN_SUPPORTED_API_VERSION};

/// Why a call to the engine did not answer with what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// No answer arrived, so the request may or may not have reached the engine.
    #[error("{what}: no answer from the Docker engine at {socket}: {source}")]
    Unanswered {
        what: &'static str,
        socket: String,
        #[source]
        source: ProcessError,
    },
    /// The deadline passed while the call waited.
    #[error("{what}: the deadline passed before the Docker engine answered")]
    Deadline { what: &'static str },
    /// The engine answered with an error status.
    #[error("{what}: the Docker engine answered {status}: {message}")]
    Refused {
        what: &'static str,
        status: u16,
        message: String,
    },
    /// An answer this kind cannot read.
    #[error("{what}: the Docker engine's answer cannot be read: {detail}")]
    Unreadable { what: &'static str, detail: String },
    /// An engine whose API version range does not overlap this build's supported range.
    #[error(
        "the Docker engine {version} speaks API {api} (minimum {min_api}); this build supports API {MIN_SUPPORTED_API_VERSION}..={API_VERSION}, so it calls nothing on it"
    )]
    Unrecorded {
        version: String,
        api: String,
        min_api: String,
    },
}

impl EngineError {
    /// Whether the engine may have acted on the request: it never answered, or it failed
    /// inside.
    pub fn ambiguous(&self) -> bool {
        matches!(
            self,
            EngineError::Unanswered { .. } | EngineError::Deadline { .. }
        ) || matches!(self, EngineError::Refused { status, .. } if *status >= 500)
    }

    /// The engine's status, when it answered one.
    pub fn status(&self) -> Option<u16> {
        match self {
            EngineError::Refused { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// How a start or a stop was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moved {
    /// 204: the engine changed the container.
    Changed,
    /// 304: the container was already where it was asked to be.
    Already,
}

/// How a removal was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    /// 204 or 200: removed now.
    Now,
    /// 404: already gone.
    Gone,
}

/// The engine's error answer as a refusal.
pub(crate) fn refusal(what: &'static str, answer: &sw_compute::HttpResponse) -> EngineError {
    let message = serde_json::from_slice::<crate::wire::ErrorResponse>(&answer.body)
        .map(|e| e.message)
        .unwrap_or_else(|_| {
            String::from_utf8_lossy(&answer.body)
                .chars()
                .take(200)
                .collect()
        });
    EngineError::Refused {
        what,
        status: answer.status,
        message,
    }
}
