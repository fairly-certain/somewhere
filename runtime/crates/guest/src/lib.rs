//! Runtime-free guest control, framed file transfer, and zeroized credential
//! delivery for `sw-machined`.
//!
//! Built directly on `sw-guest-protocol` with zero async runtime dependencies.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod control;
pub mod control_proxy;
pub mod credentials;
pub mod files;
pub mod files_archive;
pub mod files_transfer;

use std::io;

use thiserror::Error;

/// Convenience result alias for `sw-machined-guest`.
pub type GuestResult<T> = Result<T, GuestError>;

/// Errors returned by guest control, file transfer, and credential delivery.
#[derive(Debug, Error)]
pub enum GuestError {
    /// Timed out waiting on guest socket or handshake.
    #[error("guest operation timed out")]
    Timeout,

    /// Protocol, framing, readiness, or boot-identity mismatch.
    #[error("guest protocol error: {0}")]
    Protocol(String),

    /// Remote guest refused or failed the operation.
    #[error("guest control error: {0}")]
    Control(String),

    /// Invalid path, metadata, archive entry, digest, or policy input.
    #[error("{code}: {message}")]
    Invalid { code: String, message: String },

    /// Core filesystem or security helper failure.
    #[error(transparent)]
    Core(#[from] sw_machined_core::CoreError),

    /// Canonical manifest digest failure.
    #[error("guest manifest digest error: {0}")]
    Digest(#[from] sw_digest::CanonicalError),

    /// JSON encoding/decoding failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying I/O error.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },

    /// Operation unsupported on this platform.
    #[error("unsupported on this platform: {0}")]
    Unsupported(&'static str),
}

impl GuestError {
    /// Constructs a structured invalid-input error with a stable code.
    pub fn invalid(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Wraps an I/O error with context, mapping timeouts to [`GuestError::Timeout`].
    pub fn io(context: impl Into<String>, source: io::Error) -> Self {
        if matches!(
            source.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            Self::Timeout
        } else {
            Self::Io {
                context: context.into(),
                source,
            }
        }
    }

    /// Returns a stable error code for structured diagnostics.
    pub fn code(&self) -> &str {
        match self {
            Self::Timeout => "SW_GUEST_TIMEOUT",
            Self::Protocol(_) => "SW_GUEST_PROTOCOL",
            Self::Control(_) => "SW_GUEST_CONTROL",
            Self::Invalid { code, .. } => code,
            Self::Core(err) => err.code(),
            Self::Digest(_) => "SW_GUEST_MANIFEST_DIGEST",
            Self::Json(_) => "SW_JSON_ERROR",
            Self::Io { .. } => "SW_IO_ERROR",
            Self::Unsupported(_) => "SW_UNSUPPORTED_PLATFORM",
        }
    }
}

pub use control::{
    CONTROL_PORT, CREDENTIAL_PORT, DEFAULT_GUEST_AGENT_INSTALL_PATH,
    DEFAULT_GUEST_AGENT_SERVICE_UNIT, DEFAULT_GUEST_COMMIT_MARKER_PATH, DEFAULT_OUTPUT_CAP_BYTES,
    ExecRequest, ExecResult, GUEST_STREAM_CONTENT_TYPE, GuestClient, GuestUpgradeAck,
    GuestUpgradeConfig, MAX_FRAME_BYTES, MAX_GUEST_AGENT_BINARY_BYTES, MAX_GUEST_CONCURRENCY,
    NO_CORE_CAPABILITY, PROTOCOL_VERSION, PingResult, SESSION_METHOD, SESSION_PROTOCOL_VERSION,
    UNSUPPORTED_FAILURE, VerifiedGuestAgent, connect_vsock, dial_firecracker_vsock,
};
pub use control_proxy::{
    build_upgrade_request, proxy_boot_bound, proxy_stream, upgrade_guest_agent,
    verify_guest_agent_binary,
};
pub use credentials::{
    BaseCheckCommand, CredentialDeliveryResult, CredentialPayload, CredentialRequest,
    CredentialTarget, base_check_commands, credential_copies, deliver_credential,
    is_allowed_credential_path, sanitize_env_map, validate_credential_path,
    validate_credential_request, validate_env_name,
};
pub use files::{
    ArchiveLimits, FileMetadata, MAX_PULL_HEADER_BYTES, MAX_TREE_DEPTH, MAX_TREE_ENTRIES,
    MAX_TREE_PATH_LEN, PackedArchive, SymlinkPolicy, UnpackedTree, decode_wire_header,
    encode_wire_header, pack_file_tar_gz, pack_tree_tar_gz, unpack_file, validate_file_metadata,
    validate_guest_abs_path, validate_local_destination, validate_tree_rel_path,
};
pub use files_archive::unpack_tree_tar_gz;
pub use files_transfer::{
    pull_directory, pull_file, push_directory, push_file, receive_file, receive_tree, send_file,
    send_tree,
};
