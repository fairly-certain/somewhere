//! Durable verified offload artefact storage seam shared by `sw-family-compute`,
//! `sw-transport`, and `swd`.
//!
//! Implementations store payload bytes strictly in private daemon-owned filesystem directories
//! (never in SQLite), enforce `ContextId` ownership on reads, and stream bytes in bounded
//! chunks without loading whole artefacts into RAM.

use std::fmt;
use std::fs::File;

use serde::{Deserialize, Serialize};

/// Prefix of every durable offload artefact identifier (`art_<32 lowercase hex chars>`).
pub const OFFLOAD_ARTIFACT_ID_PREFIX: &str = "art_";

/// Strict validation for durable offload artefact identifiers (`art_` + 32 lowercase hex chars).
#[must_use]
pub fn validate_offload_artifact_id(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix(OFFLOAD_ARTIFACT_ID_PREFIX) else {
        return false;
    };
    hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Receipt returned once a streamed offload artefact has been verified and durably published.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOffloadArtifact {
    pub artifact_id: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Opened verified offload artefact file handle scoped to the requesting `ContextId`.
#[derive(Debug)]
pub struct OpenedOffloadArtifact {
    pub artifact_id: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub file: File,
}

/// Streaming writer for one durable offload artefact.
///
/// Dropping the writer without calling [`OffloadArtifactWriter::commit`] MUST discard any
/// private staging file without publishing an artefact.
pub trait OffloadArtifactWriter: Send {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String>;

    fn commit(
        self: Box<Self>,
        expected_sha256: Option<&str>,
    ) -> Result<StoredOffloadArtifact, String>;
}

/// Daemon-owned durable artefact store shared between offload capture and HTTP streaming.
pub trait OffloadArtifactStore: Send + Sync + fmt::Debug {
    /// Opens a private staging writer for one declared artefact in `context_id`.
    fn begin_write(
        &self,
        context_id: &str,
        declared_path: &str,
    ) -> Result<Box<dyn OffloadArtifactWriter>, String>;

    /// Opens a private staging writer pinned to an optional `run_scope` (for example the parent
    /// `offload.run.v1` Operation ID) so concurrent or sequential outputs of one run never evict
    /// each other before hydration.
    fn begin_write_for_run(
        &self,
        context_id: &str,
        declared_path: &str,
        _run_scope: Option<&str>,
    ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
        self.begin_write(context_id, declared_path)
    }

    /// Pins `run_scope` as an active run whose committed artefacts must not be evicted by
    /// concurrent runs under quota pressure.
    fn pin_run(&self, _run_scope: &str) {}

    /// Releases an explicit active-run pin for `run_scope` once the run has settled.
    fn release_run(&self, _run_scope: &str) {}

    /// Opens a previously committed artefact ONLY when it belongs to `context_id`.
    /// Returns `Ok(None)` when absent or owned by another Context.
    fn open_for_context(
        &self,
        artifact_id: &str,
        context_id: &str,
    ) -> Result<Option<OpenedOffloadArtifact>, String>;

    /// Retires and unlinks a previously committed artefact ONLY when it belongs to `context_id`.
    /// Returns `Ok(true)` when removed, `Ok(false)` when absent or owned by another Context.
    fn retire_for_context(&self, _artifact_id: &str, _context_id: &str) -> Result<bool, String> {
        Ok(false)
    }
}
