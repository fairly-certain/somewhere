//! Brokered object-store multipart rendezvous (Phase 5: Cloudflare R2, AWS S3, Google Cloud
//! Storage).
//!
//! Enforces every transfer invariant:
//! - Strict [`NetworkScope::ApprovedNetwork`] gating (`--no-network` / `LocalOnly` /
//!   `ExistingControlOnly` refuse with `SW_TRANSFER_NETWORK_FORBIDDEN` before any signing or HTTP
//!   request).
//! - Interrupted multipart / resumable recovery via remote `ListParts` (S3/R2) or `308 Range`
//!   probe (GCS) without re-uploading already verified parts.
//! - Zero orphaned uploads or objects: failed or mismatched uploads abort immediately, and
//!   ephemeral rendezvous objects are deleted after verified download consumption.
//! - Zero credential or presigned-URL leakage in `Debug`, errors, or checkpoints.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_kernel_types::EffectFuture;

use crate::deps::Clock;
use crate::error::{ProviderError, ProviderRefusal};
use crate::file_transfer::{normalize_sha256_hex, sha256_hex};
use crate::identity::Action;
use crate::rendezvous_sigv4::{RendezvousCredentials, is_loopback_authority, parse_url_origin};
use crate::transfer::{NetworkScope, reason as transfer_reason};

/// Default measured crossover threshold (50 MiB) above which cross-host/cloud copies prefer
/// brokered multipart rendezvous when `ApprovedNetwork` is permitted.
pub const DEFAULT_RENDEZVOUS_CROSSOVER_BYTES: u64 = 50 * 1024 * 1024;

/// Default multipart/resumable part size (8 MiB).
pub const DEFAULT_RENDEZVOUS_PART_BYTES: u64 = 8 * 1024 * 1024;

/// Minimum S3/R2 non-final multipart part size (5 MiB per AWS S3 limits).
pub const S3_MIN_MULTIPART_PART_BYTES: u64 = 5 * 1024 * 1024;

/// Maximum S3/R2 multipart part count (10,000 per AWS S3 limits).
pub const S3_MAX_MULTIPART_PARTS: u64 = 10_000;

/// Minimum allowed part size for single-part / GCS / test uploads (64 KiB).
pub const MIN_RENDEZVOUS_PART_BYTES: u64 = 64 * 1024;

/// Maximum allowed part size (100 MiB).
pub const MAX_RENDEZVOUS_PART_BYTES: u64 = 100 * 1024 * 1024;

/// Supported brokered object-store rendezvous backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RendezvousProviderKind {
    /// Cloudflare R2 (S3-compatible SigV4 with region `"auto"`).
    R2,
    /// Amazon S3 (SigV4 multipart upload & Range download).
    S3,
    /// Google Cloud Storage (JSON API resumable upload & Range download).
    Gcs,
}

impl RendezvousProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R2 => "r2",
            Self::S3 => "s3",
            Self::Gcs => "gcs",
        }
    }
}

/// Configuration for one brokered object-store rendezvous endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousConfig {
    pub kind: RendezvousProviderKind,
    /// HTTPS base endpoint (e.g. `https://<acct>.r2.cloudflarestorage.com`,
    /// `https://s3.eu-west-1.amazonaws.com`, `https://storage.googleapis.com`).
    pub endpoint: String,
    /// Signing region (`"auto"` for R2, e.g. `"eu-west-1"` for S3, ignored by GCS).
    pub region: String,
    /// Target bucket name.
    pub bucket: String,
    /// Scoped key prefix isolating ephemeral rendezvous objects (e.g. `"sw-rendezvous"`).
    pub key_prefix: String,
    /// Part/chunk size in bytes (clamped between 64 KiB and 100 MiB).
    pub part_size_bytes: u64,
    /// Crossover threshold in bytes (default 50 MiB).
    pub crossover_bytes: u64,
    /// Permit `http://` ONLY for local loopback test fixtures (`127.0.0.1`, `[::1]`, `localhost`).
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    /// Permit sub-5 MiB non-final S3/R2 parts strictly for bounded unit tests.
    #[serde(default)]
    pub allow_small_test_parts: bool,
}

impl RendezvousConfig {
    /// Validates endpoint scheme, bucket, prefix, and part bounds before any network activity.
    pub fn validate(&self, resource: &str) -> Result<(), ProviderError> {
        let Some((scheme, authority)) = parse_url_origin(self.endpoint.trim()) else {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                "rendezvous endpoint must be a valid https:// URL",
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        };
        if scheme != "https" && !(self.allow_insecure_loopback && is_loopback_authority(authority))
        {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN,
                "rendezvous endpoint must use https://",
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        if self.bucket.trim().is_empty()
            || !self
                .bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("invalid rendezvous bucket {:?}", self.bucket),
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        if self.part_size_bytes < MIN_RENDEZVOUS_PART_BYTES
            || self.part_size_bytes > MAX_RENDEZVOUS_PART_BYTES
        {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_UNSUPPORTED,
                format!(
                    "rendezvous part_size_bytes {} must be within {}..={}",
                    self.part_size_bytes, MIN_RENDEZVOUS_PART_BYTES, MAX_RENDEZVOUS_PART_BYTES
                ),
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        Ok(())
    }

    /// Resolves a provider-valid part size for an upload of `total_size_bytes`.
    /// Enforces S3/R2's 5 MiB non-final minimum (unless `allow_small_test_parts` is set) and
    /// scales up when needed to stay within the 10,000-part S3/R2 limit.
    pub fn plan_part_size(
        &self,
        total_size_bytes: u64,
        resource: &str,
    ) -> Result<u64, ProviderError> {
        self.validate(resource)?;
        let mut part = self.part_size_bytes;
        if matches!(
            self.kind,
            RendezvousProviderKind::R2 | RendezvousProviderKind::S3
        ) {
            if !self.allow_small_test_parts
                && total_size_bytes > part
                && part < S3_MIN_MULTIPART_PART_BYTES
            {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_UNSUPPORTED,
                    format!(
                        "S3/R2 multipart upload requires part_size_bytes >= {S3_MIN_MULTIPART_PART_BYTES} for multi-part payloads (got {part})"
                    ),
                )
                .action(Action::EXEC)
                .resource(resource)
                .into());
            }
            if total_size_bytes > 0 {
                let min_for_limit = total_size_bytes.div_ceil(S3_MAX_MULTIPART_PARTS);
                if min_for_limit > MAX_RENDEZVOUS_PART_BYTES {
                    return Err(ProviderRefusal::new(
                        transfer_reason::SW_TRANSFER_UNSUPPORTED,
                        format!(
                            "payload of {total_size_bytes} bytes exceeds S3/R2 {S3_MAX_MULTIPART_PARTS}-part ceiling at max part size {MAX_RENDEZVOUS_PART_BYTES}"
                        ),
                    )
                    .action(Action::EXEC)
                    .resource(resource)
                    .into());
                }
                if min_for_limit > part {
                    part = min_for_limit;
                }
            }
        }
        Ok(part)
    }

    /// Builds a clean, traversal-free object key under `key_prefix`.
    pub fn object_key(&self, transfer_id: &str, resource: &str) -> Result<String, ProviderError> {
        let clean_id = transfer_id.trim();
        if clean_id.is_empty()
            || clean_id.len() > 128
            || !clean_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                format!("invalid rendezvous transfer_id {clean_id:?}"),
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        let prefix = self.key_prefix.trim().trim_matches('/');
        if prefix.contains("..") || prefix.contains('\0') {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_PATH_UNSAFE,
                "rendezvous key_prefix must not contain `..` or NUL",
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        if prefix.is_empty() {
            Ok(format!("{clean_id}.bin"))
        } else {
            Ok(format!("{prefix}/{clean_id}.bin"))
        }
    }
}

/// Decides whether a transfer of `size_bytes` should use object-store rendezvous under
/// `allowed_network`. Refuses with `SW_TRANSFER_NETWORK_FORBIDDEN` when `force_rendezvous` is set
/// under a stricter network policy (`LocalOnly` or `ExistingControlOnly`).
pub fn check_rendezvous_policy(
    size_bytes: u64,
    crossover_bytes: u64,
    allowed_network: NetworkScope,
    force_rendezvous: bool,
    resource: &str,
) -> Result<bool, ProviderError> {
    if !allowed_network.permits(NetworkScope::ApprovedNetwork) {
        if force_rendezvous {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_NETWORK_FORBIDDEN,
                format!(
                    "object-store rendezvous requires approved_network scope (current policy: {allowed_network:?})"
                ),
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }
        return Ok(false);
    }
    Ok(force_rendezvous || size_bytes >= crossover_bytes)
}

/// HTTP request sent by a rendezvous adapter; redacts headers and query strings in `Debug`.
#[derive(Clone)]
pub struct RendezvousHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for RendezvousHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base_url = self.url.split('?').next().unwrap_or(&self.url);
        let redacted_headers: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        f.debug_struct("RendezvousHttpRequest")
            .field("method", &self.method)
            .field("url", &base_url)
            .field("header_names", &redacted_headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// HTTP response returned to a rendezvous adapter.
#[derive(Clone)]
pub struct RendezvousHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for RendezvousHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousHttpResponse")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl RendezvousHttpResponse {
    /// Case-insensitive header lookup.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == needle)
            .map(|(_, v)| v.as_str())
    }
}

/// Runtime-free HTTP seam implemented in `swd` (via `reqwest`) and mocked deterministically in
/// unit tests.
pub trait RendezvousHttp: Send + Sync + fmt::Debug {
    fn send<'a>(
        &'a self,
        request: RendezvousHttpRequest,
    ) -> EffectFuture<'a, Result<RendezvousHttpResponse, ProviderError>>;
}

/// Verified part receipt stored in a local continuation checkpoint (contains no secrets or URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Opaque, redacted continuation handle for an interrupted multipart (S3/R2) or resumable (GCS) upload.
/// Never printed in logs or stored in SQLite; kept strictly in private `0600` local staging state.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousResumeState {
    pub transfer_id: String,
    pub provider: RendezvousProviderKind,
    pub bucket: String,
    pub object_key: String,
    /// S3/R2 `uploadId` or GCS same-origin resumable `session_uri` (redacted in `Debug`).
    pub remote_session: String,
    pub part_size_bytes: u64,
    pub total_size_bytes: u64,
    pub expected_sha256: String,
    pub generation: u64,
    pub completed_parts: BTreeMap<u32, CompletedPart>,
}

impl fmt::Debug for RendezvousResumeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousResumeState")
            .field("transfer_id", &self.transfer_id)
            .field("provider", &self.provider)
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("remote_session", &"<redacted>")
            .field("part_size_bytes", &self.part_size_bytes)
            .field("total_size_bytes", &self.total_size_bytes)
            .field("generation", &self.generation)
            .field("completed_part_count", &self.completed_parts.len())
            .finish()
    }
}

/// Receipt returned once a multipart/resumable upload is verified and committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousUploadReceipt {
    pub provider: RendezvousProviderKind,
    pub bucket: String,
    pub object_key: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub parts_uploaded: u32,
    pub parts_reused: u32,
}

/// Receipt returned once a rendezvous object is downloaded, verified, and optionally cleaned up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousDownloadReceipt {
    pub provider: RendezvousProviderKind,
    pub bucket: String,
    pub object_key: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub cleaned_up: bool,
}

/// Parameters for a resumable multipart upload through [`RendezvousCoordinator`].
pub struct RendezvousUploadRequest<'a> {
    pub transfer_id: &'a str,
    pub resource: &'a str,
    pub total_size_bytes: u64,
    pub expected_sha256: &'a str,
    pub generation: u64,
    pub allowed_network: NetworkScope,
    /// Optional prior interrupted upload state to continue from.
    pub checkpoint: Option<RendezvousResumeState>,
    /// Optional callback invoked after each durable part upload so callers can persist `0600`
    /// continuation state on disk without exposing secrets.
    pub on_checkpoint: Option<&'a mut (dyn FnMut(&RendezvousResumeState) + Send + Sync)>,
}

impl fmt::Debug for RendezvousUploadRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousUploadRequest")
            .field("transfer_id", &self.transfer_id)
            .field("resource", &self.resource)
            .field("total_size_bytes", &self.total_size_bytes)
            .field("generation", &self.generation)
            .field("allowed_network", &self.allowed_network)
            .field("has_checkpoint", &self.checkpoint.is_some())
            .finish()
    }
}

/// Coordinates policy-gated, resumable, verified uploads and clean downloads over R2, S3, or GCS.
pub struct RendezvousCoordinator<'a> {
    pub config: &'a RendezvousConfig,
    pub credentials: &'a RendezvousCredentials,
    pub http: &'a dyn RendezvousHttp,
    pub clock: &'a dyn Clock,
}

impl fmt::Debug for RendezvousCoordinator<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousCoordinator")
            .field("config", &self.config)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl<'a> RendezvousCoordinator<'a> {
    /// Streams `reader` in bounded `part_size_bytes` chunks to R2, S3, or GCS, continuing verified
    /// parts when `req.checkpoint` is supplied and automatically aborting on integrity mismatch or
    /// unrecoverable error so zero orphaned uploads remain.
    pub async fn upload_stream<R: Read>(
        &self,
        mut req: RendezvousUploadRequest<'_>,
        reader: &mut R,
    ) -> Result<RendezvousUploadReceipt, ProviderError> {
        check_rendezvous_policy(
            req.total_size_bytes,
            self.config.crossover_bytes,
            req.allowed_network,
            true,
            req.resource,
        )?;
        self.config.validate(req.resource)?;
        let expected_sha = normalize_sha256_hex(req.expected_sha256, req.resource)?;
        let object_key = self.config.object_key(req.transfer_id, req.resource)?;

        match self.config.kind {
            RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => {
                crate::rendezvous_s3::s3_upload_stream(
                    self,
                    &mut req,
                    &object_key,
                    &expected_sha,
                    reader,
                )
                .await
            }
            RendezvousProviderKind::Gcs => {
                crate::rendezvous_gcs::gcs_upload_stream(
                    self,
                    &mut req,
                    &object_key,
                    &expected_sha,
                    reader,
                )
                .await
            }
        }
    }

    /// Streams `object_key` in bounded ranges, verifies exact byte count and whole-file SHA-256
    /// against `expected_sha256`, and deletes the ephemeral object when `delete_after_download`
    /// is true (guaranteeing zero orphaned objects after consumption).
    #[allow(clippy::too_many_arguments)]
    pub async fn download_stream<F>(
        &self,
        object_key: &str,
        expected_size_bytes: u64,
        expected_sha256: &str,
        allowed_network: NetworkScope,
        delete_after_download: bool,
        resource: &str,
        mut on_chunk: F,
    ) -> Result<RendezvousDownloadReceipt, ProviderError>
    where
        F: FnMut(&[u8]) -> Result<(), ProviderError>,
    {
        check_rendezvous_policy(
            expected_size_bytes,
            self.config.crossover_bytes,
            allowed_network,
            true,
            resource,
        )?;
        self.config.validate(resource)?;
        let expected_sha = normalize_sha256_hex(expected_sha256, resource)?;

        // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let step = self.config.part_size_bytes;
        if expected_size_bytes == 0 {
            let bytes = match self.config.kind {
                RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => {
                    crate::rendezvous_s3::s3_get_empty(self, object_key, resource).await?
                }
                RendezvousProviderKind::Gcs => {
                    crate::rendezvous_gcs::gcs_get_empty(self, object_key, resource).await?
                }
            };
            if !bytes.is_empty() {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!(
                        "rendezvous expected empty object, got {} bytes",
                        bytes.len()
                    ),
                )
                .action(Action::EXEC)
                .resource(resource)
                .into());
            }
        }
        while offset < expected_size_bytes {
            let end_inclusive = offset
                .saturating_add(step)
                .min(expected_size_bytes)
                .saturating_sub(1);
            let bytes = match self.config.kind {
                RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => {
                    crate::rendezvous_s3::s3_get_range(
                        self,
                        object_key,
                        offset,
                        end_inclusive,
                        resource,
                    )
                    .await?
                }
                RendezvousProviderKind::Gcs => {
                    crate::rendezvous_gcs::gcs_get_range(
                        self,
                        object_key,
                        offset,
                        end_inclusive,
                        resource,
                    )
                    .await?
                }
            };
            let want_len = (end_inclusive - offset + 1) as usize;
            if bytes.len() != want_len {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!(
                        "rendezvous range returned {} bytes, expected {want_len}",
                        bytes.len()
                    ),
                )
                .action(Action::EXEC)
                .resource(resource)
                .into());
            }
            hasher.update(&bytes);
            on_chunk(&bytes)?;
            offset = offset.saturating_add(bytes.len() as u64);
        }

        let mut actual_sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(actual_sha, "{b:02x}");
        }
        if offset != expected_size_bytes || actual_sha != expected_sha {
            return Err(ProviderRefusal::new(
                transfer_reason::SW_TRANSFER_INTEGRITY,
                "rendezvous downloaded payload SHA-256 or length mismatch",
            )
            .action(Action::EXEC)
            .resource(resource)
            .into());
        }

        let cleaned_up = if delete_after_download {
            self.delete_object(object_key, resource, allowed_network)
                .await?;
            true
        } else {
            false
        };
        Ok(RendezvousDownloadReceipt {
            provider: self.config.kind,
            bucket: self.config.bucket.clone(),
            object_key: object_key.to_owned(),
            size_bytes: offset,
            sha256: actual_sha,
            cleaned_up,
        })
    }

    /// Aborts an incomplete multipart/resumable upload so zero orphaned staging state remains.
    pub async fn abort_upload(
        &self,
        state: &RendezvousResumeState,
        resource: &str,
    ) -> Result<(), ProviderError> {
        self.config.validate(resource)?;
        match self.config.kind {
            RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => {
                crate::rendezvous_s3::s3_abort_multipart(
                    self,
                    &state.object_key,
                    &state.remote_session,
                    resource,
                )
                .await
            }
            RendezvousProviderKind::Gcs => {
                crate::rendezvous_gcs::gcs_abort_resumable(self, &state.remote_session, resource)
                    .await
            }
        }
    }

    /// Deletes a committed ephemeral object from the rendezvous bucket.
    pub async fn delete_object(
        &self,
        object_key: &str,
        resource: &str,
        allowed_network: NetworkScope,
    ) -> Result<(), ProviderError> {
        check_rendezvous_policy(0, 0, allowed_network, true, resource)?;
        self.config.validate(resource)?;
        match self.config.kind {
            RendezvousProviderKind::R2 | RendezvousProviderKind::S3 => {
                crate::rendezvous_s3::s3_delete_object(self, object_key, resource).await
            }
            RendezvousProviderKind::Gcs => {
                crate::rendezvous_gcs::gcs_delete_object(self, object_key, resource).await
            }
        }
    }
}

pub(crate) fn read_exact_or_eof<R: Read>(
    reader: &mut R,
    want: usize,
    resource: &str,
) -> Result<Vec<u8>, ProviderError> {
    let mut buf = vec![0u8; want];
    let mut filled = 0usize;
    while filled < want {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(ProviderRefusal::new(
                    transfer_reason::SW_TRANSFER_INTEGRITY,
                    format!("read rendezvous source stream: {e}"),
                )
                .action(Action::EXEC)
                .resource(resource)
                .into());
            }
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

pub(crate) fn part_sha256(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
#[path = "rendezvous_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "rendezvous_edge_tests.rs"]
mod edge_tests;
