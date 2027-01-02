//! The daemon's side of `deps.http` for the kind's process: HTTP/1 over a Unix socket, as
//! `forged`'s own client makes each exchange for a provider bundle.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use sha2::{Digest as _, Sha256};
use sw_compute::{HttpRequest, HttpResponse, ProcessError, Transfer, UnixHttp};
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};

/// The client.
#[derive(Debug, Default)]
pub(crate) struct UnixClient;

struct StageGuard {
    path: Option<PathBuf>,
}

impl StageGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn staging_sibling(target: &Path) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    target.with_file_name(format!(
        ".{name}.sw-conform-{}-{seq}.tmp",
        std::process::id()
    ))
}

async fn download_to_file(
    mut body: Incoming,
    path: &Path,
    max_bytes: Option<u64>,
    expected_sha256: Option<&str>,
) -> std::io::Result<()> {
    if tokio::fs::try_exists(path).await? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination file already exists",
        ));
    }
    let stage_path = staging_sibling(path);
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the conformance client saves an export"
    )]
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stage_path)
        .await?;
    let _guard = StageGuard::new(stage_path.clone());
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let mut written = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(std::io::Error::other)?;
        if let Some(data) = frame.data_ref() {
            let next = written.saturating_add(data.len() as u64);
            if let Some(limit) = max_bytes
                && next > limit
            {
                return Err(std::io::Error::other(format!(
                    "SW_BROKER_BODY_LIMIT: response body exceeded {limit} bytes"
                )));
            }
            file.write_all(data).await?;
            if let Some(h) = hasher.as_mut() {
                h.update(data);
            }
            written = next;
        }
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    if let (Some(want), Some(h)) = (expected_sha256, hasher) {
        let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if !got.eq_ignore_ascii_case(want) {
            return Err(std::io::Error::other(format!(
                "SW_TRANSFER_INTEGRITY: downloaded sha256 {got} did not match expected {want}"
            )));
        }
    }
    std::fs::hard_link(&stage_path, path)?;
    Ok(())
}

fn failed(socket: &Path, message: impl std::fmt::Display) -> ProcessError {
    ProcessError::Io {
        program: socket.display().to_string(),
        message: message.to_string(),
    }
}

async fn exchange(request: HttpRequest) -> Result<HttpResponse, ProcessError> {
    let socket = request.socket.clone();
    let stream = tokio::net::UnixStream::connect(&socket)
        .await
        .map_err(|e| failed(&socket, e))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| failed(&socket, e))?;
    let mut driver = tokio::task::JoinSet::new();
    driver.spawn(async move {
        let _ = connection.await;
    });
    let body = match &request.transfer {
        Transfer::Upload(from) => tokio::fs::read(from)
            .await
            .map_err(|e| failed(&socket, e))?,
        Transfer::UploadRange { path, offset, len } => {
            let mut file = tokio::fs::File::open(path)
                .await
                .map_err(|e| failed(&socket, e))?;
            let end = offset
                .checked_add(*len)
                .ok_or_else(|| failed(&socket, "upload range overflow"))?;
            let size = file.metadata().await.map_err(|e| failed(&socket, e))?.len();
            if end > size {
                return Err(failed(&socket, "upload range past EOF"));
            }
            file.seek(std::io::SeekFrom::Start(*offset))
                .await
                .map_err(|e| failed(&socket, e))?;
            let mut buf = vec![0u8; usize::try_from(*len).unwrap_or(usize::MAX)];
            file.read_exact(&mut buf)
                .await
                .map_err(|e| failed(&socket, e))?;
            buf
        }
        Transfer::UploadMultipart { .. } => {
            return Err(failed(
                &socket,
                "Transfer::UploadMultipart is not supported by the conformance client",
            ));
        }
        _ => request.body.clone().unwrap_or_default(),
    };
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header("host", "localhost");
    if request.body.is_some()
        || matches!(
            request.transfer,
            Transfer::Upload(_) | Transfer::UploadRange { .. } | Transfer::UploadMultipart { .. }
        )
    {
        builder = builder.header("content-type", "application/json");
    }
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let sent = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| failed(&socket, e))?;
    let answer = sender
        .send_request(sent)
        .await
        .map_err(|e| failed(&socket, e))?;
    let status = answer.status().as_u16();
    let headers = answer
        .headers()
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    if (200..300).contains(&status) {
        match &request.transfer {
            Transfer::Download(into) => {
                download_to_file(answer.into_body(), into, None, None)
                    .await
                    .map_err(|e| failed(&socket, format!("{}: {e}", into.display())))?;
                return Ok(HttpResponse {
                    status,
                    headers,
                    body: Vec::new(),
                });
            }
            Transfer::DownloadBounded {
                path,
                max_bytes,
                expected_sha256,
            } => {
                download_to_file(
                    answer.into_body(),
                    path,
                    *max_bytes,
                    expected_sha256.as_deref(),
                )
                .await
                .map_err(|e| failed(&socket, format!("{}: {e}", path.display())))?;
                return Ok(HttpResponse {
                    status,
                    headers,
                    body: Vec::new(),
                });
            }
            Transfer::InMemory
            | Transfer::Upload(_)
            | Transfer::UploadRange { .. }
            | Transfer::UploadMultipart { .. } => {}
        }
    }
    let body = Limited::new(answer.into_body(), request.limit)
        .collect()
        .await
        .map_err(|e| failed(&socket, e))?
        .to_bytes()
        .to_vec();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

impl UnixHttp for UnixClient {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let timeout = std::time::Duration::try_from(request.timeout)
            .unwrap_or(std::time::Duration::from_secs(30));
        let program = request.socket.display().to_string();
        let span = request.timeout;
        Box::pin(async move {
            tokio::time::timeout(timeout, exchange(request))
                .await
                .map_err(|_| ProcessError::Timeout {
                    program,
                    timeout: span,
                })?
        })
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    async fn serve_once(socket: &Path, response: Vec<u8>) -> tokio::task::JoinSet<()> {
        let listener = tokio::net::UnixListener::bind(socket).expect("bind");
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = conn.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..n]);
            }
            let _ = conn.write_all(&response).await;
            let _ = conn.shutdown().await;
        });
        set
    }

    #[tokio::test]
    async fn conform_download_bounded_matches_production_contract() {
        let dir = tempfile::tempdir().expect("tempdir");
        let payload = vec![0x6du8; 4096];
        let good_sha: String = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let make_resp = || {
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            r.extend_from_slice(&payload);
            r
        };

        // 1. Valid bounded download past in-memory limit with matching SHA-256.
        let sock_ok = dir.path().join("ok.sock");
        let mut s1 = serve_once(&sock_ok, make_resp()).await;
        let ok_dest = dir.path().join("ok.bin");
        let res = UnixClient
            .request(HttpRequest {
                socket: sock_ok,
                method: "GET".into(),
                path: "/v1/export".into(),
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(5),
                limit: 512,
                transfer: Transfer::DownloadBounded {
                    path: ok_dest.clone(),
                    max_bytes: Some(4096),
                    expected_sha256: Some(good_sha.clone()),
                },
            })
            .await
            .expect("valid download");
        assert_eq!(res.status, 200);
        assert!(res.body.is_empty());
        assert_eq!(std::fs::read(&ok_dest).expect("read"), payload);
        let _ = s1.join_next().await;

        // 2. Wrong SHA-256 fails with SW_TRANSFER_INTEGRITY and leaves no file.
        let sock_bad = dir.path().join("bad.sock");
        let mut s2 = serve_once(&sock_bad, make_resp()).await;
        let bad_dest = dir.path().join("bad.bin");
        let err = UnixClient
            .request(HttpRequest {
                socket: sock_bad,
                method: "GET".into(),
                path: "/v1/export".into(),
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(5),
                limit: 512,
                transfer: Transfer::DownloadBounded {
                    path: bad_dest.clone(),
                    max_bytes: Some(8192),
                    expected_sha256: Some("0".repeat(64)),
                },
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SW_TRANSFER_INTEGRITY"), "{err}");
        assert!(!bad_dest.exists());
        let _ = s2.join_next().await;

        // 3. Oversized fails with SW_BROKER_BODY_LIMIT and leaves no file.
        let sock_big = dir.path().join("big.sock");
        let mut s3 = serve_once(&sock_big, make_resp()).await;
        let big_dest = dir.path().join("big.bin");
        let err = UnixClient
            .request(HttpRequest {
                socket: sock_big,
                method: "GET".into(),
                path: "/v1/export".into(),
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(5),
                limit: 512,
                transfer: Transfer::DownloadBounded {
                    path: big_dest.clone(),
                    max_bytes: Some(1024),
                    expected_sha256: None,
                },
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SW_BROKER_BODY_LIMIT"), "{err}");
        assert!(!big_dest.exists());
        let _ = s3.join_next().await;

        // 4. Existing destination is refused without overwriting.
        let sock_exist = dir.path().join("exist.sock");
        let mut s4 = serve_once(&sock_exist, make_resp()).await;
        let exist_dest = dir.path().join("existing.bin");
        std::fs::write(&exist_dest, b"keep-me").expect("seed");
        let err = UnixClient
            .request(HttpRequest {
                socket: sock_exist,
                method: "GET".into(),
                path: "/v1/export".into(),
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(5),
                limit: 512,
                transfer: Transfer::DownloadBounded {
                    path: exist_dest.clone(),
                    max_bytes: Some(8192),
                    expected_sha256: Some(good_sha),
                },
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&exist_dest).expect("keep"), b"keep-me");
        let _ = s4.join_next().await;
    }
}
