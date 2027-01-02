//! Protocol 2 `deps.http` wire types: scoped transfer handles, request/answer envelopes,
//! and wire process errors, re-exported through [`crate::wire`].

use std::path::PathBuf;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::{HttpRequest, ProcessError};

use crate::wire::Bytes;

/// Where an exchange's bodies come from and go, by transfer handle, never by path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireTransfer {
    #[default]
    InMemory,
    Upload(String),
    Download(String),
    UploadRange {
        handle: String,
        offset: u64,
        len: u64,
    },
    UploadMultipart {
        handle: String,
        field: String,
        filename: String,
    },
    DownloadBounded {
        handle: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
}

/// One exchange the process asks the daemon to make.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireHttp {
    pub socket: PathBuf,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Bytes>,
    pub timeout_ms: i64,
    pub limit: u64,
    #[serde(default)]
    pub transfer: WireTransfer,
}

impl WireHttp {
    /// The wire form of `request`. A transfer's path is its handle, as the kind was given it.
    pub fn of(request: &HttpRequest) -> Self {
        let handle = |p: &PathBuf| p.display().to_string();
        Self {
            socket: request.socket.clone(),
            method: request.method.clone(),
            path: request.path.clone(),
            headers: request.headers.clone(),
            body: request.body.clone().map(Bytes),
            timeout_ms: i64::try_from(request.timeout.as_millis()).unwrap_or(i64::MAX),
            limit: u64::try_from(request.limit).unwrap_or(u64::MAX),
            transfer: match &request.transfer {
                sw_compute::Transfer::InMemory => WireTransfer::InMemory,
                sw_compute::Transfer::Upload(p) => WireTransfer::Upload(handle(p)),
                sw_compute::Transfer::Download(p) => WireTransfer::Download(handle(p)),
                sw_compute::Transfer::UploadRange { path, offset, len } => {
                    WireTransfer::UploadRange {
                        handle: handle(path),
                        offset: *offset,
                        len: *len,
                    }
                }
                sw_compute::Transfer::UploadMultipart {
                    path,
                    field,
                    filename,
                } => WireTransfer::UploadMultipart {
                    handle: handle(path),
                    field: field.clone(),
                    filename: filename.clone(),
                },
                sw_compute::Transfer::DownloadBounded {
                    path,
                    max_bytes,
                    expected_sha256,
                } => WireTransfer::DownloadBounded {
                    handle: handle(path),
                    max_bytes: *max_bytes,
                    expected_sha256: expected_sha256.clone(),
                },
            },
        }
    }

    pub fn timeout(&self) -> SignedDuration {
        SignedDuration::from_millis(self.timeout_ms)
    }
}

/// How the daemon answered an exchange: the engine's status and headers (body bytes arrive
/// on the call's `stream.chunk` stream), or why no answer came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WireHttpAnswer {
    Answered {
        status: u16,
        headers: Vec<(String, String)>,
    },
    Unanswered(WireProcessError),
}

/// A [`ProcessError`] on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireProcessError {
    Spawn { program: String, message: String },
    Timeout { program: String, timeout_ms: i64 },
    Io { program: String, message: String },
}

impl From<&ProcessError> for WireProcessError {
    fn from(error: &ProcessError) -> Self {
        match error {
            ProcessError::Spawn { program, message } => WireProcessError::Spawn {
                program: program.clone(),
                message: message.clone(),
            },
            ProcessError::Timeout { program, timeout } => WireProcessError::Timeout {
                program: program.clone(),
                timeout_ms: i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX),
            },
            ProcessError::Io { program, message } => WireProcessError::Io {
                program: program.clone(),
                message: message.clone(),
            },
        }
    }
}

impl From<WireProcessError> for ProcessError {
    fn from(error: WireProcessError) -> Self {
        match error {
            WireProcessError::Spawn { program, message } => {
                ProcessError::Spawn { program, message }
            }
            WireProcessError::Timeout {
                program,
                timeout_ms,
            } => ProcessError::Timeout {
                program,
                timeout: SignedDuration::from_millis(timeout_ms),
            },
            WireProcessError::Io { program, message } => ProcessError::Io { program, message },
        }
    }
}
