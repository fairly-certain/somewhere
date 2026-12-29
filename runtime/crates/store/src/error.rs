//! Error types and validation/encoding helpers for `sw-machined-store`.

use jiff::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

/// Convenience result alias for `sw-machined-store`.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors returned by [`crate::RegistryStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    /// Core filesystem, validation, or wire error.
    #[error(transparent)]
    Core(#[from] sw_machined_core::CoreError),

    /// SQLite error from `rusqlite`.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Registry schema version mismatch (never silently upgraded).
    #[error("{0}")]
    Schema(String),

    /// Another process already owns `runtime.lock`.
    #[error("runtime state directory is locked by another process: {0}")]
    Locked(String),

    /// Requested record was not found.
    #[error("{entity} not found: {id}")]
    NotFound { entity: &'static str, id: String },

    /// Idempotency or state conflict (e.g. reused `request_id` with different payload).
    #[error("{code}: {message}")]
    Conflict { code: String, message: String },

    /// Validation or contract violation.
    #[error("{code}: {message}")]
    Invalid { code: String, message: String },

    /// Generation still has live references preventing retirement.
    #[error("disk generation is still referenced by retained exports or clones: {0}")]
    GenerationRetained(String),
}

impl StoreError {
    /// Builds a [`StoreError::NotFound`].
    pub fn not_found(entity: &'static str, id: impl Into<String>) -> Self {
        Self::NotFound {
            entity,
            id: id.into(),
        }
    }

    /// Builds a [`StoreError::Conflict`].
    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Conflict {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Builds a [`StoreError::Invalid`].
    pub fn invalid(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Returns true if the error is a missing row/record.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }
}

/// Validates a 32-character lowercase hexadecimal resource ID.
pub fn is_hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validates a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Formats a `jiff::Timestamp` as RFC 3339 UTC string for SQLite storage.
pub fn format_timestamp(ts: Timestamp) -> String {
    ts.to_string()
}

/// Parses an RFC 3339 timestamp string from SQLite.
pub fn parse_timestamp(value: &str) -> StoreResult<Timestamp> {
    value.parse::<Timestamp>().map_err(|err| {
        StoreError::invalid(
            "invalid-timestamp",
            format!("bad timestamp {value:?}: {err}"),
        )
    })
}

/// Serializes `value` as JSON bytes suitable for SQLite `BLOB CHECK(json_valid(...))`.
pub fn encode_json<T: Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}

/// Deserializes `bytes` as JSON into `T`.
pub fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> StoreResult<T> {
    Ok(serde_json::from_slice(bytes)?)
}

/// Maps `Err(QueryReturnedNoRows)` to `Ok(None)`.
pub fn optional_row<T>(result: rusqlite::Result<T>) -> StoreResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(err) => Err(StoreError::Sqlite(err)),
    }
}
