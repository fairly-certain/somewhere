//! Content-addressed peer blob relay (`GET /v1/peers/blobs/{digest}`).
//!
//! Enrolled peers cache and serve immutable release/bundle artifact blobs keyed by their
//! canonical `sha256:<64-lowercase-hex>` digest, bounded at [`MAX_BLOB_BYTES`] (256 MiB).
//! Every write and read verifies the SHA-256 digest before persisting or serving bytes so a
//! corrupted or tampered payload is refused rather than propagated across the tailnet.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use sw_kernel::{Code, EffectError};

use crate::Federation;
use crate::hrw::sha256;
use crate::peers::{Standing, failed};

/// Maximum size of a single relayed blob (256 MiB).
pub const MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;

/// Timeout for fetching a blob from a peer over the tailnet.
pub const BLOB_FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// Reasons raised by [`PeerBlobStore`] and [`PeerBlobRelay`].
pub mod reason {
    use sw_kernel::Reason;

    pub const SW_BLOB_DIGEST_INVALID: Reason = Reason::new("SW_BLOB_DIGEST_INVALID");
    pub const SW_BLOB_TOO_LARGE: Reason = Reason::new("SW_BLOB_TOO_LARGE");
    pub const SW_BLOB_DIGEST_MISMATCH: Reason = Reason::new("SW_BLOB_DIGEST_MISMATCH");
    pub const SW_BLOB_UNKNOWN: Reason = Reason::new("SW_BLOB_UNKNOWN");
    pub const SW_BLOB_UNAVAILABLE: Reason = Reason::new("SW_BLOB_UNAVAILABLE");
}

/// Validates and normalizes a `sha256:<64-lowercase-hex>` digest string.
pub fn validate_digest(digest: &str) -> Result<String, EffectError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(failed(
            Code::Failed,
            reason::SW_BLOB_DIGEST_INVALID,
            format!("invalid blob digest {digest:?}: expected sha256:<64-hex>"),
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(failed(
            Code::Failed,
            reason::SW_BLOB_DIGEST_INVALID,
            format!("invalid blob digest {digest:?}: expected 64 lowercase hex characters"),
        ));
    }
    Ok(digest.to_owned())
}

/// Computes the canonical `sha256:<64-lowercase-hex>` digest of `bytes`.
pub fn compute_digest(bytes: &[u8]) -> String {
    let sum = sha256(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in sum {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn verify_bytes(expected_digest: &str, bytes: &[u8]) -> Result<String, EffectError> {
    let canonical = validate_digest(expected_digest)?;
    if bytes.len() > MAX_BLOB_BYTES {
        return Err(failed(
            Code::Failed,
            reason::SW_BLOB_TOO_LARGE,
            format!(
                "blob {canonical} is {} bytes, over the {MAX_BLOB_BYTES}-byte limit",
                bytes.len()
            ),
        ));
    }
    let actual = compute_digest(bytes);
    if actual != canonical {
        return Err(failed(
            Code::Failed,
            reason::SW_BLOB_DIGEST_MISMATCH,
            format!("blob digest mismatch: expected {canonical}, computed {actual}"),
        ));
    }
    Ok(canonical)
}

#[derive(Debug)]
enum Backing {
    Memory(Mutex<BTreeMap<String, Vec<u8>>>),
    Disk { dir: PathBuf, lock: Mutex<()> },
}

/// Content-addressed blob store backed either by a durable directory or in-memory map.
#[derive(Debug)]
pub struct PeerBlobStore {
    backing: Backing,
}

impl Default for PeerBlobStore {
    fn default() -> Self {
        Self::memory()
    }
}

impl PeerBlobStore {
    /// Creates an in-memory blob store (for unit/harness tests without a backing directory).
    pub fn memory() -> Self {
        Self {
            backing: Backing::Memory(Mutex::new(BTreeMap::new())),
        }
    }

    /// Opens an on-disk blob store rooted at `dir`, creating it if absent.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, EffectError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir).map_err(|e| {
            failed(
                Code::Failed,
                reason::SW_BLOB_UNAVAILABLE,
                format!("creating blob store {}: {e}", dir.display()),
            )
        })?;
        Ok(Self {
            backing: Backing::Disk {
                dir,
                lock: Mutex::new(()),
            },
        })
    }

    fn hex_of(digest: &str) -> Result<String, EffectError> {
        let canonical = validate_digest(digest)?;
        Ok(canonical
            .strip_prefix("sha256:")
            .unwrap_or_default()
            .to_owned())
    }

    /// Stores `bytes` under `expected_digest` after verifying size and SHA-256 integrity.
    pub fn put(&self, expected_digest: &str, bytes: &[u8]) -> Result<String, EffectError> {
        let canonical = verify_bytes(expected_digest, bytes)?;
        let hex = Self::hex_of(&canonical)?;
        match &self.backing {
            Backing::Memory(map) => {
                if let Ok(mut guard) = map.lock() {
                    guard.insert(canonical.clone(), bytes.to_vec());
                }
            }
            Backing::Disk { dir, lock } => {
                let _guard = lock.lock().ok();
                let target = dir.join(&hex);
                sw_store::durable::replace(&target, bytes).map_err(|e| {
                    failed(
                        Code::Failed,
                        reason::SW_BLOB_UNAVAILABLE,
                        format!("writing blob {canonical}: {e}"),
                    )
                })?;
            }
        }
        Ok(canonical)
    }

    /// Stores `bytes` under its computed SHA-256 digest and returns that digest.
    pub fn put_bytes(&self, bytes: &[u8]) -> Result<String, EffectError> {
        let digest = compute_digest(bytes);
        self.put(&digest, bytes)
    }

    /// Returns whether a blob with `digest` exists locally (does not re-hash on disk).
    pub fn contains(&self, digest: &str) -> Result<bool, EffectError> {
        let canonical = validate_digest(digest)?;
        let hex = Self::hex_of(&canonical)?;
        Ok(match &self.backing {
            Backing::Memory(map) => map.lock().is_ok_and(|g| g.contains_key(&canonical)),
            Backing::Disk { dir, .. } => dir.join(hex).is_file(),
        })
    }

    /// Reads and verifies the blob for `digest`.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>, EffectError> {
        let canonical = validate_digest(digest)?;
        let hex = Self::hex_of(&canonical)?;
        let bytes = match &self.backing {
            Backing::Memory(map) => {
                let guard = map.lock().map_err(|_| {
                    failed(
                        Code::Failed,
                        reason::SW_BLOB_UNAVAILABLE,
                        "blob store mutex poisoned",
                    )
                })?;
                guard.get(&canonical).cloned().ok_or_else(|| {
                    failed(
                        Code::Failed,
                        reason::SW_BLOB_UNKNOWN,
                        format!("blob {canonical} is not held locally"),
                    )
                })?
            }
            Backing::Disk { dir, .. } => {
                let path = dir.join(&hex);
                match std::fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(failed(
                            Code::Failed,
                            reason::SW_BLOB_UNKNOWN,
                            format!("blob {canonical} is not held locally"),
                        ));
                    }
                    Err(e) => {
                        return Err(failed(
                            Code::Failed,
                            reason::SW_BLOB_UNAVAILABLE,
                            format!("reading blob {canonical}: {e}"),
                        ));
                    }
                }
            }
        };
        verify_bytes(&canonical, &bytes)?;
        Ok(bytes)
    }
}

/// Relays content-addressed blobs across enrolled tailnet peers.
#[derive(Debug, Default)]
pub struct PeerBlobRelay;

/// Reads and validates a blob request from `federation.blobs` for `PeerApi::peer_blob`.
pub(crate) fn serve_blob(
    federation: &Federation,
    digest: &str,
) -> Result<Vec<u8>, (axum::http::StatusCode, EffectError)> {
    let canonical =
        validate_digest(digest).map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e))?;
    federation.blobs.get(&canonical).map_err(|e| {
        let status = if e.reason == reason::SW_BLOB_UNKNOWN {
            axum::http::StatusCode::NOT_FOUND
        } else {
            axum::http::StatusCode::CONFLICT
        };
        (status, e)
    })
}

impl PeerBlobRelay {
    /// Fetches `digest` from the local store first, otherwise queries enrolled peers in
    /// deterministic order, verifies the downloaded SHA-256 digest, and caches locally.
    pub async fn fetch(federation: &Federation, digest: &str) -> Result<Vec<u8>, EffectError> {
        let canonical = validate_digest(digest)?;
        match federation.blobs.get(&canonical) {
            Ok(bytes) => return Ok(bytes),
            Err(e) if e.reason == reason::SW_BLOB_UNKNOWN => {}
            Err(e) => return Err(e),
        }
        let node = federation.node()?;
        let own = federation
            .own_daemon_id()
            .ok_or_else(|| {
                failed(
                    Code::Failed,
                    reason::SW_BLOB_UNAVAILABLE,
                    "daemon identity unavailable for peer blob relay",
                )
            })?
            .to_string();
        let peers = crate::capabilities::peers_now(federation).await?;
        let mut last_err: Option<EffectError> = None;
        for peer in peers
            .into_iter()
            .filter(|p| !p.this && p.standing() == Some(Standing::Enrolled))
        {
            let Ok(address) = crate::sync::address_of(&peer) else {
                continue;
            };
            match node
                .client
                .blob(&address, &own, &canonical, BLOB_FETCH_TIMEOUT)
                .await
            {
                Ok(answer) => {
                    if answer.identity.node != peer.node {
                        last_err = Some(failed(
                            Code::DecisionDenied,
                            crate::peers::reason::SW_PEER_IDENTITY,
                            format!(
                                "blob answer from {} came from node {}, expected {}",
                                peer.daemon, answer.identity.node, peer.node
                            ),
                        ));
                        continue;
                    }
                    match federation.blobs.put(&canonical, &answer.body) {
                        Ok(_) => return Ok(answer.body),
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(failed(
                        Code::AuthorityUnavailable,
                        reason::SW_BLOB_UNAVAILABLE,
                        format!("peer {} blob fetch failed: {e}", peer.daemon),
                    ));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            failed(
                Code::Failed,
                reason::SW_BLOB_UNKNOWN,
                format!("no enrolled peer holds blob {canonical}"),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_store_validates_digests_verifies_sha256_and_rejects_tampering() {
        let store = PeerBlobStore::memory();
        let data = b"stage-7-release-archive-bytes";
        let digest = compute_digest(data);
        assert!(validate_digest(&digest).is_ok());
        assert_eq!(store.put(&digest, data).unwrap(), digest);
        assert_eq!(store.get(&digest).unwrap(), data);

        let bad_digest = validate_digest("md5:1234").unwrap_err();
        assert_eq!(bad_digest.reason, reason::SW_BLOB_DIGEST_INVALID);

        let wrong_digest = format!("sha256:{}", "0".repeat(64));
        let mismatch = store.put(&wrong_digest, data).unwrap_err();
        assert_eq!(mismatch.reason, reason::SW_BLOB_DIGEST_MISMATCH);

        let missing = store.get(&wrong_digest).unwrap_err();
        assert_eq!(missing.reason, reason::SW_BLOB_UNKNOWN);
    }

    #[test]
    fn disk_blob_store_detects_on_disk_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PeerBlobStore::open(dir.path()).expect("open");
        let digest = store.put_bytes(b"trusted payload").expect("put");
        let hex = digest.strip_prefix("sha256:").unwrap();
        std::fs::write(dir.path().join(hex), b"corrupted payload").expect("corrupt");
        let err = store.get(&digest).expect_err("must reject corruption");
        assert_eq!(err.reason, reason::SW_BLOB_DIGEST_MISMATCH);
    }
}
