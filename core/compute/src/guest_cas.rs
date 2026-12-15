//! Provider-neutral content-addressed tree sync trait (`GuestCas`).
//!
//! Providers with a guest companion that supports `cas.manifest`, `cas.missing`, `cas.put`, and
//! `cas.apply` (such as Firecracker over `sw-guestd` v2) expose [`GuestCas`] on
//! [`crate::Instance::guest_cas`]. The workspace sync engine uses this fast path when present
//! and falls back to [`crate::FileTransfer`] on every other provider.

use serde::{Deserialize, Serialize};

use crate::file_transfer::TransferFuture;
use crate::traits::OperationContext;

/// Default content-addressed sync chunk size (256 KiB).
pub const DEFAULT_CAS_CHUNK_BYTES: u32 = 256 * 1024;
/// Maximum single chunk size accepted by [`GuestCas::put_chunk`] (1 MiB).
pub const MAX_CAS_CHUNK_BYTES: usize = 1 << 20;

/// Policy when a target file differs from the recorded sync baseline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasConflictPolicy {
    /// Refuse the entire apply batch without mutating any live target file.
    #[default]
    Fail,
    /// Overwrite conflicting target files with the incoming source bytes.
    Overwrite,
    /// Preserve the live target file and write incoming bytes beside it as `.sw-conflict-<sha8>`.
    KeepBoth,
}

impl CasConflictPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Overwrite => "overwrite",
            Self::KeepBoth => "keep_both",
        }
    }
}

/// One file entry returned by [`GuestCas::manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasManifestEntry {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasManifestRequest {
    pub machine: String,
    pub root: String,
    pub max_entries: u32,
    pub chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasManifestReply {
    pub entries: Vec<GuestCasManifestEntry>,
    pub total_bytes: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasMissingRequest {
    pub machine: String,
    pub root: String,
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasMissingReply {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasPutRequest {
    pub machine: String,
    pub root: String,
    pub digest: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasPutReply {
    pub stored: bool,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasApplyFile {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
    pub base_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasDeleteEntry {
    pub path: String,
    pub base_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasConflict {
    pub path: String,
    pub reason: String,
    pub target_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasApplyRequest {
    pub machine: String,
    pub root: String,
    pub files: Vec<GuestCasApplyFile>,
    pub deletes: Vec<GuestCasDeleteEntry>,
    pub conflict_policy: CasConflictPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCasApplyReply {
    pub applied: bool,
    pub written: u32,
    pub unchanged: u32,
    pub deleted: u32,
    pub conflicts: Vec<GuestCasConflict>,
}

/// Optional guest-companion content-addressed incremental tree sync channel.
pub trait GuestCas: Send + Sync {
    fn manifest<'a>(
        &'a self,
        op: &'a OperationContext,
        request: GuestCasManifestRequest,
    ) -> TransferFuture<'a, GuestCasManifestReply>;

    fn missing_chunks<'a>(
        &'a self,
        op: &'a OperationContext,
        request: GuestCasMissingRequest,
    ) -> TransferFuture<'a, GuestCasMissingReply>;

    fn put_chunk<'a>(
        &'a self,
        op: &'a OperationContext,
        request: GuestCasPutRequest,
    ) -> TransferFuture<'a, GuestCasPutReply>;

    fn apply_tree<'a>(
        &'a self,
        op: &'a OperationContext,
        request: GuestCasApplyRequest,
    ) -> TransferFuture<'a, GuestCasApplyReply>;
}
