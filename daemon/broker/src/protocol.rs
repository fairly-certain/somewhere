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
    /// The answer to the ask `id`.
    Answer { id: u64, verdict: Verdict },
}

/// `forged`'s answer to one request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Send it to `base` with `header` added: the credential, held for this request only.
    Allow {
        base: String,
        header: [String; 2],
    },
    Refuse {
        reason: String,
        message: String,
    },
}

impl std::fmt::Debug for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Allow { base, header } => f
                .debug_struct("Allow")
                .field("base", base)
                .field("header", &header[0])
                .finish_non_exhaustive(),
            Verdict::Refuse { reason, message } => f
                .debug_struct("Refuse")
                .field("reason", reason)
                .field("message", message)
                .finish(),
        }
    }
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
    },
}
