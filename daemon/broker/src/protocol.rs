//! The private pipe between `forged` and `forge-broker`: one JSON object a line, each way, on
//! the broker's standard input and output. Nothing else reaches the broker, and the broker
//! writes nothing else.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The protocol's version, which the broker's first line names.
pub const VERSION: u32 = 1;

/// What `forged` sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToBroker {
    /// Open `path` as the socket of `principal`, its requests tagged `epoch`. A socket
    /// already at the path is replaced.
    Open {
        listener: String,
        principal: String,
        epoch: String,
        path: PathBuf,
    },
    /// Close the socket and every connection it accepted.
    Close { listener: String },
    /// Immediately interrupt every in-flight stream matching `principal`, optionally
    /// narrowed to `destination` and/or `epoch`.
    Revoke {
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        destination: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<String>,
    },
    /// The answer to the ask `id`.
    Answer { id: u64, verdict: Verdict },
}

/// Optional per-request streaming ceilings and idle deadline attached to [`Verdict::Allow`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamLimits {
    /// Maximum request body bytes forwarded upstream (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_bytes: Option<u64>,
    /// Maximum response body bytes forwarded downstream (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_response_bytes: Option<u64>,
    /// Maximum idle gap between consecutive body frames in milliseconds (`None` = no override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
}

/// `forged`'s answer to one request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Send it to `base` with optional `header` added and optional `rewrite_path`.
    Allow {
        base: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<[String; 2]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rewrite_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limits: Option<StreamLimits>,
    },
    Refuse {
        reason: String,
        message: String,
    },
}

impl std::fmt::Debug for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Allow {
                base,
                header,
                rewrite_path,
                limits,
            } => f
                .debug_struct("Allow")
                .field("base", base)
                .field("header", &header.as_ref().map(|h| h[0].as_str()))
                .field("rewrite_path", rewrite_path)
                .field("limits", limits)
                .finish_non_exhaustive(),
            Verdict::Refuse { reason, message } => f
                .debug_struct("Refuse")
                .field("reason", reason)
                .field("message", message)
                .finish(),
        }
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// What the broker sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FromBroker {
    /// The broker runs and reads its input.
    Ready { version: u32 },
    /// The socket opened, or why it did not.
    Opened {
        listener: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// May this request go?
    Ask {
        id: u64,
        principal: String,
        epoch: String,
        destination: String,
        method: String,
        path: String,
    },
    /// A request the broker refused itself, before it asked: one that carried its own
    /// credential, or whose path names no destination.
    Refused {
        principal: String,
        epoch: String,
        destination: String,
        method: String,
        path: String,
        reason: String,
    },
    /// An answered request ended, with the bytes of the answer's body it sent back.
    Used {
        principal: String,
        destination: String,
        status: u16,
        bytes: u64,
        #[serde(default, skip_serializing_if = "is_zero")]
        request_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aborted_reason: Option<String>,
    },
}
