//! Content-addressed peer blob relay (`GET /v1/peers/blobs/{digest}`).
//!
//! Enrolled peers cache and serve immutable release/bundle artifact blobs keyed by their
//! canonical `sha256:<64-lowercase-hex>` digest, bounded at [`MAX_BLOB_BYTES`] (256 MiB).
//! Every write and read verifies the SHA-256 digest before persisting or serving bytes so a
//! corrupted or tampered payload is refused rather than propagated across the tailnet.
//!
//! A disk-backed store never holds a whole blob in memory. A write streams in
//! [`CHUNK_BYTES`] pieces into a `0600` temporary file beside its target, hashing as it goes
//! and refusing the blob as soon as it passes its cap. It publishes the file by an atomic
//! rename only once the file is synced and its SHA-256 matches. A `TempFileGuard` unlinks the
//! staged file on every other way out: an error, a mismatch, a breached cap or a dropped
//! (cancelled) write. A read verifies the file in chunks before it answers 200, then streams
//! it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use hyper::body::{Frame, SizeHint};
use rand::RngExt as _;
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _, ReadBuf};

use crate::Federation;
use crate::peers::{Standing, failed};

/// Maximum size of a single relayed blob (256 MiB).
pub const MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;

/// The size of each piece a blob is hashed, written, read and served in (64 KiB).
pub const CHUNK_BYTES: usize = 64 * 1024;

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
    format!("sha256:{}", crate::transfer::sha256_hex(bytes))
}

/// The canonical digest a finished hash names.
fn digest_of(hasher: Sha256) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in hasher.finalize().iter() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The hex part of a validated canonical digest.
fn hex_of(canonical: &str) -> &str {
    canonical.strip_prefix("sha256:").unwrap_or(canonical)
}

fn too_large(canonical: &str, size: u64, max_bytes: usize) -> EffectError {
    failed(
        Code::Failed,
        reason::SW_BLOB_TOO_LARGE,
        format!("blob {canonical} is over the {max_bytes}-byte limit ({size} bytes read)"),
    )
}

fn mismatch(canonical: &str, actual: &str) -> EffectError {
    failed(
        Code::Failed,
        reason::SW_BLOB_DIGEST_MISMATCH,
        format!("blob digest mismatch: expected {canonical}, computed {actual}"),
    )
}

fn unavailable(message: impl Into<String>) -> EffectError {
    failed(Code::Failed, reason::SW_BLOB_UNAVAILABLE, message)
}

fn unknown(canonical: &str) -> EffectError {
    failed(
        Code::Failed,
        reason::SW_BLOB_UNKNOWN,
        format!("blob {canonical} is not held locally"),
    )
}

fn verify_bytes(expected_digest: &str, bytes: &[u8]) -> Result<String, EffectError> {
    let canonical = validate_digest(expected_digest)?;
    if bytes.len() > MAX_BLOB_BYTES {
        return Err(too_large(&canonical, bytes.len() as u64, MAX_BLOB_BYTES));
    }
    let actual = compute_digest(bytes);
    if actual != canonical {
        return Err(mismatch(&canonical, &actual));
    }
    Ok(canonical)
}

#[derive(Debug)]
enum Backing {
    Memory(Mutex<BTreeMap<String, Vec<u8>>>),
    Disk { dir: PathBuf },
}

/// Unlinks a staged temporary file when dropped, unless it was disarmed once the file was
/// published, so an error, a mismatch, a breached cap or a cancelled write leaves nothing.
#[derive(Debug)]
struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Creates a uniquely named `0600` temporary file for blob `hex` in `dir`, guarded.
fn create_staged(
    dir: &Path,
    hex: &str,
) -> Result<(PathBuf, std::fs::File, TempFileGuard), EffectError> {
    let nonce = rand::make_rng::<rand::rngs::StdRng>().random::<u64>();
    let tmp = dir.join(format!(".{hex}.{nonce:016x}.tmp"));
    let file = sw_store::durable::create_private(&tmp)
        .map_err(|e| unavailable(format!("staging blob sha256:{hex}: {e}")))?;
    Ok((tmp.clone(), file, TempFileGuard(Some(tmp))))
}

/// Where a blob being written goes.
enum Sink {
    Memory(Vec<u8>),
    Disk {
        file: tokio::fs::File,
        tmp: PathBuf,
        target: PathBuf,
        guard: TempFileGuard,
    },
}

/// A blob being written: its hash and size so far, and where its bytes go.
struct Staging<'a> {
    store: &'a PeerBlobStore,
    canonical: String,
    max_bytes: usize,
    total: u64,
    hasher: Sha256,
    sink: Sink,
}

impl Staging<'_> {
    /// Adds `chunk`, refusing the blob as soon as it passes its cap.
    async fn write(&mut self, chunk: &[u8]) -> Result<(), EffectError> {
        self.total = self.total.saturating_add(chunk.len() as u64);
        if self.total > self.max_bytes as u64 {
            return Err(too_large(&self.canonical, self.total, self.max_bytes));
        }
        self.hasher.update(chunk);
        match &mut self.sink {
            Sink::Memory(bytes) => bytes.extend_from_slice(chunk),
            Sink::Disk { file, tmp, .. } => file
                .write_all(chunk)
                .await
                .map_err(|e| unavailable(format!("writing {}: {e}", tmp.display())))?,
        }
        Ok(())
    }

    /// Checks the blob's SHA-256, then syncs it and publishes it under its digest by an
    /// atomic rename. A mismatch publishes nothing, and the guard unlinks the staged file.
    async fn finish(self) -> Result<String, EffectError> {
        let actual = digest_of(self.hasher);
        let canonical = self.canonical;
        if actual != canonical {
            return Err(mismatch(&canonical, &actual));
        }
        match self.sink {
            Sink::Memory(bytes) => {
                if let Backing::Memory(map) = &self.store.backing {
                    map.lock()
                        .map_err(|_| unavailable("blob store mutex poisoned"))?
                        .insert(canonical.clone(), bytes);
                }
            }
            Sink::Disk {
                mut file,
                tmp,
                target,
                mut guard,
            } => {
                let unsynced = |e| unavailable(format!("syncing {}: {e}", tmp.display()));
                file.flush().await.map_err(unsynced)?;
                file.sync_all().await.map_err(unsynced)?;
                drop(file);
                sw_store::durable::rename(&tmp, &target)
                    .map_err(|e| unavailable(format!("publishing blob {canonical}: {e}")))?;
                guard.disarm();
            }
        }
        Ok(canonical)
    }
}

/// Reads `file` from its start in [`CHUNK_BYTES`] pieces and checks it hashes to
/// `canonical`, answering its size.
async fn verify_file_streaming(
    file: &mut tokio::fs::File,
    canonical: &str,
) -> Result<u64, EffectError> {
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| unavailable(format!("reading blob {canonical}: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_BLOB_BYTES as u64 {
            return Err(too_large(canonical, total, MAX_BLOB_BYTES));
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    let actual = digest_of(hasher);
    if actual != canonical {
        return Err(mismatch(canonical, &actual));
    }
    Ok(total)
}

/// An HTTP body that streams a verified blob file in [`CHUNK_BYTES`] frames, never holding
/// the whole file, and fails if the file ends before the size it was verified at.
struct BlobBody {
    file: tokio::fs::File,
    buf: Vec<u8>,
    remaining: u64,
}

impl hyper::body::Body for BlobBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.remaining).map_or(CHUNK_BYTES, |r| r.min(CHUNK_BYTES));
        let mut read = ReadBuf::new(&mut this.buf[..want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                this.remaining = 0;
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the blob file ended before its verified size",
                ))))
            }
            Poll::Ready(Ok(())) => {
                let filled = read.filled();
                this.remaining = this.remaining.saturating_sub(filled.len() as u64);
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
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
        std::fs::create_dir_all(&dir)
            .map_err(|e| unavailable(format!("creating blob store {}: {e}", dir.display())))?;
        Ok(Self {
            backing: Backing::Disk { dir },
        })
    }

    /// Stores `bytes` under `expected_digest` after verifying size and SHA-256 integrity: on
    /// disk through a synced `0600` temporary file and an atomic rename.
    pub fn put(&self, expected_digest: &str, bytes: &[u8]) -> Result<String, EffectError> {
        let canonical = verify_bytes(expected_digest, bytes)?;
        match &self.backing {
            Backing::Memory(map) => {
                map.lock()
                    .map_err(|_| unavailable("blob store mutex poisoned"))?
                    .insert(canonical.clone(), bytes.to_vec());
            }
            Backing::Disk { dir } => {
                use std::io::Write as _;
                let hex = hex_of(&canonical);
                let (tmp, mut file, mut guard) = create_staged(dir, hex)?;
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| unavailable(format!("writing blob {canonical}: {e}")))?;
                drop(file);
                sw_store::durable::rename(&tmp, &dir.join(hex))
                    .map_err(|e| unavailable(format!("publishing blob {canonical}: {e}")))?;
                guard.disarm();
            }
        }
        Ok(canonical)
    }

    /// Stores `bytes` under its computed SHA-256 digest and returns that digest.
    pub fn put_bytes(&self, bytes: &[u8]) -> Result<String, EffectError> {
        let digest = compute_digest(bytes);
        self.put(&digest, bytes)
    }

    /// Starts writing the blob `expected_digest`, refused past `max_bytes`.
    fn stage(&self, expected_digest: &str, max_bytes: usize) -> Result<Staging<'_>, EffectError> {
        let canonical = validate_digest(expected_digest)?;
        let sink = match &self.backing {
            Backing::Memory(_) => Sink::Memory(Vec::new()),
            Backing::Disk { dir } => {
                let hex = hex_of(&canonical);
                let (tmp, file, guard) = create_staged(dir, hex)?;
                Sink::Disk {
                    file: tokio::fs::File::from_std(file),
                    tmp,
                    target: dir.join(hex),
                    guard,
                }
            }
        };
        Ok(Staging {
            store: self,
            canonical,
            max_bytes,
            total: 0,
            // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
            hasher: Sha256::new(),
            sink,
        })
    }

    /// Streams the blob `expected_digest` from `reader` into the store, bounded at
    /// [`MAX_BLOB_BYTES`], and returns its canonical digest.
    pub async fn put_reader<R: AsyncRead + Unpin>(
        &self,
        expected_digest: &str,
        reader: &mut R,
    ) -> Result<String, EffectError> {
        self.put_reader_capped(expected_digest, reader, MAX_BLOB_BYTES)
            .await
    }

    /// [`PeerBlobStore::put_reader`] with its own cap of `max_bytes`.
    pub async fn put_reader_capped<R: AsyncRead + Unpin>(
        &self,
        expected_digest: &str,
        reader: &mut R,
        max_bytes: usize,
    ) -> Result<String, EffectError> {
        let mut staging = self.stage(expected_digest, max_bytes)?;
        let mut buf = vec![0u8; CHUNK_BYTES];
        loop {
            let n = reader
                .read(&mut buf)
                .await
                .map_err(|e| unavailable(format!("reading blob {}: {e}", staging.canonical)))?;
            if n == 0 {
                break;
            }
            staging.write(buf.get(..n).unwrap_or_default()).await?;
        }
        staging.finish().await
    }

    /// Streams a peer's blob answer into the store chunk by chunk, bounded at
    /// [`MAX_BLOB_BYTES`], and returns its canonical digest.
    pub async fn put_reqwest_response(
        &self,
        expected_digest: &str,
        mut response: reqwest::Response,
    ) -> Result<String, EffectError> {
        let canonical = validate_digest(expected_digest)?;
        let mut staging = self.stage(&canonical, MAX_BLOB_BYTES)?;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| unavailable(format!("receiving blob {canonical}: {e}")))?
        {
            staging.write(&chunk).await?;
        }
        staging.finish().await
    }

    /// Returns whether a blob with `digest` exists locally (does not re-hash on disk).
    pub fn contains(&self, digest: &str) -> Result<bool, EffectError> {
        let canonical = validate_digest(digest)?;
        Ok(match &self.backing {
            Backing::Memory(map) => map.lock().is_ok_and(|g| g.contains_key(&canonical)),
            Backing::Disk { dir, .. } => dir.join(hex_of(&canonical)).is_file(),
        })
    }

    /// Reads and verifies the blob for `digest`.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>, EffectError> {
        let canonical = validate_digest(digest)?;
        let bytes = match &self.backing {
            Backing::Memory(map) => map
                .lock()
                .map_err(|_| unavailable("blob store mutex poisoned"))?
                .get(&canonical)
                .cloned()
                .ok_or_else(|| unknown(&canonical))?,
            Backing::Disk { dir } => match std::fs::read(dir.join(hex_of(&canonical))) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(unknown(&canonical));
                }
                Err(e) => return Err(unavailable(format!("reading blob {canonical}: {e}"))),
            },
        };
        verify_bytes(&canonical, &bytes)?;
        Ok(bytes)
    }

    /// Opens the blob file for `canonical` in `dir`, verified in chunks and rewound, with
    /// its size.
    async fn open_verified(
        dir: &Path,
        canonical: &str,
    ) -> Result<(tokio::fs::File, u64), EffectError> {
        let path = dir.join(hex_of(canonical));
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(unknown(canonical)),
            Err(e) => return Err(unavailable(format!("opening blob {canonical}: {e}"))),
        };
        let size = verify_file_streaming(&mut file, canonical).await?;
        file.rewind()
            .await
            .map_err(|e| unavailable(format!("rewinding blob {canonical}: {e}")))?;
        Ok((file, size))
    }

    /// Verifies the local blob for `digest` in chunks, then answers an HTTP body that
    /// streams it, so a corrupt blob is refused before any 200 is sent.
    pub async fn open_stream(&self, digest: &str) -> Result<axum::body::Body, EffectError> {
        let canonical = validate_digest(digest)?;
        match &self.backing {
            Backing::Memory(_) => Ok(axum::body::Body::from(self.get(&canonical)?)),
            Backing::Disk { dir } => {
                let (file, remaining) = Self::open_verified(dir, &canonical).await?;
                Ok(axum::body::Body::new(BlobBody {
                    file,
                    buf: vec![0u8; CHUNK_BYTES],
                    remaining,
                }))
            }
        }
    }
}

/// Relays content-addressed blobs across enrolled tailnet peers.
#[derive(Debug, Default)]
pub struct PeerBlobRelay;

/// The status a blob refusal answers with: 404 for an unknown blob, else 409.
fn status_of(e: &EffectError) -> StatusCode {
    if e.reason == reason::SW_BLOB_UNKNOWN {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::CONFLICT
    }
}

/// Verifies a requested blob from `federation.blobs` in chunks and answers a body that
/// streams it, for `PeerApi::peer_blob`.
pub(crate) async fn serve_blob_stream(
    federation: &Federation,
    digest: &str,
) -> Result<axum::body::Body, (StatusCode, EffectError)> {
    let canonical = validate_digest(digest).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    federation
        .blobs
        .open_stream(&canonical)
        .await
        .map_err(|e| (status_of(&e), e))
}

impl PeerBlobRelay {
    /// Makes `digest` held locally: verifies a local copy, otherwise streams it from
    /// enrolled peers in deterministic order straight into `federation.blobs`, verified
    /// before it is published. Returns its canonical digest.
    pub async fn fetch_to_store(
        federation: &Federation,
        digest: &str,
    ) -> Result<String, EffectError> {
        let canonical = validate_digest(digest)?;
        if federation.blobs.contains(&canonical)? {
            // Verified in chunks, the stream itself unread.
            return federation
                .blobs
                .open_stream(&canonical)
                .await
                .map(|_| canonical);
        }
        let node = federation.node()?;
        let own = federation
            .own_daemon_id()
            .ok_or_else(|| unavailable("daemon identity unavailable for peer blob relay"))?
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
            let attempt = async {
                let answer = node
                    .client
                    .blob_stream(&address, &own, &canonical, BLOB_FETCH_TIMEOUT)
                    .await
                    .map_err(|e| {
                        failed(
                            Code::AuthorityUnavailable,
                            reason::SW_BLOB_UNAVAILABLE,
                            format!("peer {} blob fetch failed: {e}", peer.daemon),
                        )
                    })?;
                if !crate::peers::nodes_match(&answer.identity.node, &peer.node) {
                    return Err(failed(
                        Code::DecisionDenied,
                        crate::peers::reason::SW_PEER_IDENTITY,
                        format!(
                            "blob answer from {} came from node {}, expected {}",
                            peer.daemon, answer.identity.node, peer.node
                        ),
                    ));
                }
                // Streamed chunk by chunk into a staged file, verified before publication.
                federation
                    .blobs
                    .put_reqwest_response(&canonical, answer.body)
                    .await
            };
            match attempt.await {
                Ok(canonical) => return Ok(canonical),
                Err(e) => last_err = Some(e),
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

    /// Fetches `digest` as [`PeerBlobRelay::fetch_to_store`] does and reads it back.
    pub async fn fetch(federation: &Federation, digest: &str) -> Result<Vec<u8>, EffectError> {
        let canonical = Self::fetch_to_store(federation, digest).await?;
        federation.blobs.get(&canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn target(dir: &Path, digest: &str) -> PathBuf {
        dir.join(digest.strip_prefix("sha256:").unwrap())
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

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
    fn compute_digest_matches_the_sha256_of_abc() {
        assert_eq!(
            compute_digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn disk_blob_store_detects_on_disk_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PeerBlobStore::open(dir.path()).expect("open");
        let digest = store.put_bytes(b"trusted payload").expect("put");
        #[cfg(unix)]
        assert_eq!(mode(&target(dir.path(), &digest)), 0o600);
        assert!(tmp_files(dir.path()).is_empty());
        sw_store::durable::replace(&target(dir.path(), &digest), b"corrupted payload")
            .expect("corrupt");
        let err = store.get(&digest).expect_err("must reject corruption");
        assert_eq!(err.reason, reason::SW_BLOB_DIGEST_MISMATCH);
    }

    #[tokio::test]
    async fn a_streamed_multi_chunk_blob_round_trips_as_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let data = payload(3 * CHUNK_BYTES + 123);
        let digest = compute_digest(&data);
        for store in [
            PeerBlobStore::open(dir.path()).unwrap(),
            PeerBlobStore::memory(),
        ] {
            assert_eq!(
                store
                    .put_reader(&digest, &mut data.as_slice())
                    .await
                    .unwrap(),
                digest
            );
            let body = store.open_stream(&digest).await.unwrap();
            let streamed = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            assert_eq!(streamed.as_ref(), data.as_slice());
        }
        #[cfg(unix)]
        assert_eq!(mode(&target(dir.path(), &digest)), 0o600);
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn a_streamed_digest_mismatch_publishes_nothing_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let data = payload(2 * CHUNK_BYTES + 7);
        let wrong = format!("sha256:{}", "0".repeat(64));
        for store in [
            PeerBlobStore::open(dir.path()).unwrap(),
            PeerBlobStore::memory(),
        ] {
            let err = store
                .put_reader(&wrong, &mut data.as_slice())
                .await
                .unwrap_err();
            assert_eq!(err.reason, reason::SW_BLOB_DIGEST_MISMATCH);
            assert!(!store.contains(&wrong).unwrap());
        }
        assert!(!target(dir.path(), &wrong).exists());
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn a_blob_over_its_cap_is_refused_mid_stream_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let data = payload(4 * CHUNK_BYTES);
        let digest = compute_digest(&data);
        for store in [
            PeerBlobStore::open(dir.path()).unwrap(),
            PeerBlobStore::memory(),
        ] {
            let err = store
                .put_reader_capped(&digest, &mut data.as_slice(), CHUNK_BYTES + 1)
                .await
                .unwrap_err();
            assert_eq!(err.reason, reason::SW_BLOB_TOO_LARGE);
            assert!(!store.contains(&digest).unwrap());
        }
        assert!(!target(dir.path(), &digest).exists());
        assert!(tmp_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn a_cancelled_streamed_write_removes_its_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = PeerBlobStore::open(dir.path()).unwrap();
        let digest = compute_digest(b"partial, and then the rest that never comes");
        let (mut tx, mut rx) = tokio::io::duplex(CHUNK_BYTES);
        tx.write_all(b"partial").await.unwrap();
        {
            let write = store.put_reader(&digest, &mut rx);
            tokio::pin!(write);
            for _ in 0..4 {
                std::future::poll_fn(|cx| {
                    assert!(write.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                tokio::task::yield_now().await;
            }
            assert_eq!(tmp_files(dir.path()).len(), 1, "the write staged its file");
        }
        assert!(tmp_files(dir.path()).is_empty());
        assert!(!target(dir.path(), &digest).exists());
        drop(tx);
    }

    #[tokio::test]
    async fn open_stream_refuses_a_corrupt_blob_before_streaming() {
        let dir = tempfile::tempdir().unwrap();
        let store = PeerBlobStore::open(dir.path()).unwrap();
        let digest = store.put_bytes(&payload(2 * CHUNK_BYTES + 1)).unwrap();
        let mut corrupt = payload(2 * CHUNK_BYTES + 1);
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0xff;
        }
        sw_store::durable::replace(&target(dir.path(), &digest), &corrupt).unwrap();
        let err = store.open_stream(&digest).await.unwrap_err();
        assert_eq!(err.reason, reason::SW_BLOB_DIGEST_MISMATCH);
        let unknown = format!("sha256:{}", "1".repeat(64));
        let err = store.open_stream(&unknown).await.unwrap_err();
        assert_eq!(err.reason, reason::SW_BLOB_UNKNOWN);
    }
}
