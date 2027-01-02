//! The HTTP client for Unix sockets a provider receives through `Deps` (rust-r2.md,
//! "forge-compute"): one HTTP/1 connection per request through `hyper`'s client connection on
//! a `tokio::net::UnixStream`, under the request's timeout, with the answer's body read up to
//! the request's limit and never cut. It reaches only the socket the request names, ignores
//! every proxy setting and never falls back to TCP.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[path = "http_multipart.rs"]
mod multipart;
#[path = "http_pool.rs"]
mod pool;
use multipart::{multipart_body, multipart_boundary, validate_multipart_names};
use pool::{HttpBody, checkin_conn, checkout_conn, dial_conn, is_idempotent_method, wants_close};

use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper_util::rt::TokioIo;
use sha2::{Digest as _, Sha256};
use sw_compute::{
    HttpRequest, HttpResponse, HttpStream, HttpUpgrade, ProcessError, Transfer, UnixHttp,
};
use sw_kernel::EffectFuture;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

/// The client. It holds no connection between requests.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnixClient;

/// How much of an uploaded file one frame carries.
const CHUNK: usize = 1 << 20;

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
    let staged_name = format!(".{name}.sw-dl-{}-{seq}.tmp", std::process::id());
    target.with_file_name(staged_name)
}

/// Streams an answer's body into a private sibling staging file, verifies optional byte ceiling
/// and SHA-256, syncs it, and atomically publishes it at `path` without overwriting an existing
/// destination. Cancellation or timeout at any await point drops `StageGuard` and removes the
/// staging file synchronously.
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
    let std_file = sw_store::durable::create_private(&stage_path)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let _guard = StageGuard::new(stage_path.clone());
    let mut file = tokio::fs::File::from_std(std_file);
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        // ast-grep-ignore: no-silent-persistence-drop -- debt(durable): best-effort folder sync after hard_link; file bytes are already fsynced
        let _ = sw_store::durable::sync_folder(parent);
    }
    Ok(())
}

fn has_header(headers: &[(String, String)], target: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(target))
}

async fn open_upload_range(
    path: &std::path::Path,
    offset: u64,
    explicit_len: Option<u64>,
) -> std::io::Result<(tokio::fs::File, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let file_len = file.metadata().await?.len();
    let len = match explicit_len {
        Some(len) => {
            let end = offset.checked_add(len).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "upload range overflow")
            })?;
            if end > file_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("upload range [{offset}, {end}) exceeds file size {file_len}"),
                ));
            }
            len
        }
        None => file_len,
    };
    if offset > 0 {
        file.seek(SeekFrom::Start(offset)).await?;
    }
    Ok((file, len))
}

fn failed(request: &HttpRequest, message: impl std::fmt::Display) -> ProcessError {
    ProcessError::Io {
        program: request.socket.display().to_string(),
        message: format!("{} {}: {message}", request.method, request.path),
    }
}

async fn build_outgoing(request: &HttpRequest) -> Result<hyper::Request<HttpBody>, ProcessError> {
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header(hyper::header::HOST, "localhost");
    let is_multipart = matches!(request.transfer, Transfer::UploadMultipart { .. });
    for (name, value) in &request.headers {
        if is_multipart
            && (name.eq_ignore_ascii_case("content-type")
                || name.eq_ignore_ascii_case("content-length"))
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if request.body.is_some() && !is_multipart && !has_header(&request.headers, "content-type") {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let body = match &request.transfer {
        // The request's body streams from the file (full or bounded range), a chunk at a time.
        Transfer::Upload(path) => {
            let (file, size) = open_upload_range(path, 0, None)
                .await
                .map_err(|e| failed(request, format!("{}: {e}", path.display())))?;
            if !has_header(&request.headers, "content-type") {
                builder = builder.header(hyper::header::CONTENT_TYPE, "application/octet-stream");
            }
            builder = builder.header(hyper::header::CONTENT_LENGTH, size);
            let chunks =
                futures_util::stream::unfold((file, size), |(mut file, left)| async move {
                    if left == 0 {
                        return None;
                    }
                    let want = usize::try_from(left).unwrap_or(CHUNK).min(CHUNK);
                    let mut chunk = vec![0u8; want];
                    match file.read(&mut chunk).await {
                        Ok(0) => Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "SW_TRANSFER_SOURCE_CHANGED: source file shrank during upload",
                            )),
                            (file, 0),
                        )),
                        Ok(n) => {
                            chunk.truncate(n);
                            Some((
                                Ok(Frame::data(Bytes::from(chunk))),
                                (file, left.saturating_sub(n as u64)),
                            ))
                        }
                        Err(e) => Some((Err(e), (file, 0))),
                    }
                });
            BodyExt::boxed(StreamBody::new(chunks))
        }
        Transfer::UploadRange { path, offset, len } => {
            let (file, size) = open_upload_range(path, *offset, Some(*len))
                .await
                .map_err(|e| failed(request, format!("{}: {e}", path.display())))?;
            if !has_header(&request.headers, "content-type") {
                builder = builder.header(hyper::header::CONTENT_TYPE, "application/octet-stream");
            }
            builder = builder.header(hyper::header::CONTENT_LENGTH, size);
            let chunks = futures_util::stream::unfold(
                (file, size),
                |(mut file, left)| async move {
                    if left == 0 {
                        return None;
                    }
                    let want = usize::try_from(left).unwrap_or(CHUNK).min(CHUNK);
                    let mut chunk = vec![0u8; want];
                    match file.read(&mut chunk).await {
                        Ok(0) => Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "SW_TRANSFER_SOURCE_CHANGED: source file shrank during range upload",
                            )),
                            (file, 0),
                        )),
                        Ok(n) => {
                            chunk.truncate(n);
                            Some((
                                Ok(Frame::data(Bytes::from(chunk))),
                                (file, left.saturating_sub(n as u64)),
                            ))
                        }
                        Err(e) => Some((Err(e), (file, 0))),
                    }
                },
            );
            BodyExt::boxed(StreamBody::new(chunks))
        }
        Transfer::UploadMultipart {
            path,
            field,
            filename,
        } => {
            let safe_filename =
                validate_multipart_names(field, filename).map_err(|e| failed(request, e))?;
            let (file, size) = open_upload_range(path, 0, None)
                .await
                .map_err(|e| failed(request, format!("{}: {e}", path.display())))?;
            let boundary = multipart_boundary();
            let head = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{safe_filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .into_bytes();
            let tail = format!("\r\n--{boundary}--\r\n").into_bytes();
            let total_len = (head.len() as u64)
                .checked_add(size)
                .and_then(|n| n.checked_add(tail.len() as u64))
                .ok_or_else(|| failed(request, "multipart upload size overflow"))?;
            builder = builder
                .header(
                    hyper::header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .header(hyper::header::CONTENT_LENGTH, total_len);
            multipart_body(file, size, head, tail)
        }
        Transfer::InMemory | Transfer::Download(_) | Transfer::DownloadBounded { .. } => {
            BodyExt::boxed(
                Full::new(Bytes::from(request.body.clone().unwrap_or_default()))
                    .map_err(|never| match never {}),
            )
        }
    };
    builder.body(body).map_err(|e| failed(request, e))
}

/// Whether a send failed because the server had closed the kept connection. The close can
/// land at any point of the send, and each point has its own error: before it the sender is
/// closed or the request cancelled, during it the write breaks, after it no answer comes.
fn server_hung_up(error: &hyper::Error) -> bool {
    use std::io::ErrorKind;
    if error.is_closed() || error.is_canceled() || error.is_incomplete_message() {
        return true;
    }
    std::error::Error::source(error)
        .and_then(|e| e.downcast_ref::<std::io::Error>())
        .is_some_and(|e| {
            matches!(
                e.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NotConnected
            )
        })
}

async fn exchange(request: &HttpRequest) -> Result<HttpResponse, ProcessError> {
    if let Transfer::UploadMultipart {
        field, filename, ..
    } = &request.transfer
    {
        validate_multipart_names(field, filename).map_err(|e| failed(request, e))?;
    }
    let request_close = wants_close(&request.headers);
    let poolable = !request_close
        && matches!(
            request.transfer,
            Transfer::InMemory | Transfer::Download(_) | Transfer::DownloadBounded { .. }
        );
    let idempotent = is_idempotent_method(&request.method);
    let mut reused = false;
    let mut conn = if poolable {
        if let Some(mut c) = checkout_conn(&request.socket)
            && c.sender.ready().await.is_ok()
        {
            reused = true;
            c
        } else {
            dial_conn(&request.socket)
                .await
                .map_err(|e| failed(request, e))?
        }
    } else {
        dial_conn(&request.socket)
            .await
            .map_err(|e| failed(request, e))?
    };
    let outgoing = build_outgoing(request).await?;
    let response = match conn.sender.send_request(outgoing).await {
        Ok(resp) => resp,
        Err(e) if reused && poolable && idempotent && server_hung_up(&e) => {
            drop(conn);
            conn = dial_conn(&request.socket)
                .await
                .map_err(|err| failed(request, err))?;
            let outgoing = build_outgoing(request).await?;
            conn.sender
                .send_request(outgoing)
                .await
                .map_err(|err| failed(request, err))?
        }
        Err(e) => return Err(failed(request, e)),
    };
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let close = wants_close(&headers);
    let out = if response.status().is_success() {
        match &request.transfer {
            Transfer::Download(path) => download_to_file(response.into_body(), path, None, None)
                .await
                .map(|()| HttpResponse {
                    status,
                    headers,
                    body: Vec::new(),
                })
                .map_err(|e| failed(request, format!("{}: {e}", path.display())))?,
            Transfer::DownloadBounded {
                path,
                max_bytes,
                expected_sha256,
            } => download_to_file(
                response.into_body(),
                path,
                *max_bytes,
                expected_sha256.as_deref(),
            )
            .await
            .map(|()| HttpResponse {
                status,
                headers,
                body: Vec::new(),
            })
            .map_err(|e| failed(request, format!("{}: {e}", path.display())))?,
            Transfer::InMemory
            | Transfer::Upload(_)
            | Transfer::UploadRange { .. }
            | Transfer::UploadMultipart { .. } => Limited::new(response.into_body(), request.limit)
                .collect()
                .await
                .map(|body| HttpResponse {
                    status,
                    headers,
                    body: body.to_bytes().to_vec(),
                })
                .map_err(|e| failed(request, format!("the answer's body: {e}")))?,
        }
    } else {
        Limited::new(response.into_body(), request.limit)
            .collect()
            .await
            .map(|body| HttpResponse {
                status,
                headers,
                body: body.to_bytes().to_vec(),
            })
            .map_err(|e| failed(request, format!("the answer's body: {e}")))?
    };
    if poolable && !close && !conn.sender.is_closed() {
        checkin_conn(&request.socket, conn);
    }
    Ok(out)
}

const STREAM_READ_BUF_BYTES: usize = 16 << 10;

type UpgradedIo = TokioIo<hyper::upgrade::Upgraded>;

struct UpgradedUnixStream {
    socket: String,
    reader: Mutex<ReadHalf<UpgradedIo>>,
    writer: Mutex<WriteHalf<UpgradedIo>>,
}

impl std::fmt::Debug for UpgradedUnixStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradedUnixStream")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl HttpStream for UpgradedUnixStream {
    fn read(&self) -> EffectFuture<'_, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            let mut buf = vec![0u8; STREAM_READ_BUF_BYTES];
            let n = r.read(&mut buf).await.map_err(|e| ProcessError::Io {
                program: self.socket.clone(),
                message: format!("upgraded stream read: {e}"),
            })?;
            buf.truncate(n);
            Ok(buf)
        })
    }

    fn write(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProcessError>> {
        Box::pin(async move {
            if bytes.is_empty() {
                return Ok(());
            }
            let mut w = self.writer.lock().await;
            w.write_all(&bytes).await.map_err(|e| ProcessError::Io {
                program: self.socket.clone(),
                message: format!("upgraded stream write: {e}"),
            })?;
            w.flush().await.map_err(|e| ProcessError::Io {
                program: self.socket.clone(),
                message: format!("upgraded stream flush: {e}"),
            })
        })
    }

    fn close_write(&self) -> EffectFuture<'_, Result<(), ProcessError>> {
        Box::pin(async move {
            let mut w = self.writer.lock().await;
            w.shutdown().await.map_err(|e| ProcessError::Io {
                program: self.socket.clone(),
                message: format!("upgraded stream shutdown: {e}"),
            })
        })
    }
}

async fn exchange_upgrade(request: &HttpRequest) -> Result<HttpUpgrade, ProcessError> {
    let stream = UnixStream::connect(&request.socket)
        .await
        .map_err(|e| failed(request, e))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| failed(request, e))?;
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header(hyper::header::HOST, "localhost");
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if request.body.is_some() {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let message = builder
        .body(Full::new(Bytes::from(
            request.body.clone().unwrap_or_default(),
        )))
        .map_err(|e| failed(request, e))?;
    #[expect(
        clippy::disallowed_methods,
        reason = "an HTTP connection's driver task"
    )]
    let _driver = tokio::spawn(connection.with_upgrades());
    let response = sender
        .send_request(message)
        .await
        .map_err(|e| failed(request, e))?;
    let status = response.status().as_u16();
    if status != 101 {
        return Err(failed(
            request,
            format!("expected HTTP 101 for terminal upgrade, got {status}"),
        ));
    }
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(|e| failed(request, e))?;
    let (read_half, write_half) = tokio::io::split(TokioIo::new(upgraded));
    Ok(HttpUpgrade {
        status,
        headers,
        stream: Arc::new(UpgradedUnixStream {
            socket: request.socket.display().to_string(),
            reader: Mutex::new(read_half),
            writer: Mutex::new(write_half),
        }),
    })
}

impl UnixHttp for UnixClient {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        Box::pin(async move {
            let limit = Duration::try_from(request.timeout).unwrap_or(Duration::ZERO);
            match tokio::time::timeout(limit, exchange(&request)).await {
                Ok(answer) => answer,
                Err(_) => Err(ProcessError::Timeout {
                    program: request.socket.display().to_string(),
                    timeout: request.timeout,
                }),
            }
        })
    }

    fn upgrade(&self, request: HttpRequest) -> EffectFuture<'_, Result<HttpUpgrade, ProcessError>> {
        Box::pin(async move {
            let limit = Duration::try_from(request.timeout).unwrap_or(Duration::ZERO);
            match tokio::time::timeout(limit, exchange_upgrade(&request)).await {
                Ok(answer) => answer,
                Err(_) => Err(ProcessError::Timeout {
                    program: request.socket.display().to_string(),
                    timeout: request.timeout,
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use jiff::SignedDuration;

    use super::*;

    fn request(socket: std::path::PathBuf, timeout: SignedDuration) -> HttpRequest {
        HttpRequest {
            socket,
            method: "POST".into(),
            path: "/v1/machines/m/start".into(),
            headers: vec![("X-Sw-Runtime-Protocol".into(), "1".into())],
            body: Some(br#"{"request_id":"r"}"#.to_vec()),
            timeout,
            limit: 1024,
            transfer: sw_compute::Transfer::InMemory,
        }
    }

    /// Serves one connection on `socket` with `answer` after reading the request, and hands
    /// back what it read.
    fn serve_once(socket: &std::path::Path, answer: Vec<u8>) -> std::thread::JoinHandle<String> {
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            while !String::from_utf8_lossy(&seen).contains("request_id") {
                let n = stream.read(&mut buffer).unwrap();
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buffer[..n]);
            }
            stream.write_all(&answer).unwrap();
            String::from_utf8_lossy(&seen).into_owned()
        })
    }

    #[tokio::test]
    async fn a_request_carries_its_headers_and_body_and_reads_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("runtime.sock");
        let server = serve_once(
            &socket,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Sw-Runtime-Protocol: 1\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec(),
        );
        let answer = UnixClient
            .request(request(socket, SignedDuration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(answer.body, br#"{"ok":true}"#);
        assert_eq!(answer.header("x-sw-runtime-protocol"), Some("1"));
        let seen = server.join().unwrap();
        assert!(
            seen.starts_with("POST /v1/machines/m/start HTTP/1.1"),
            "{seen}"
        );
        assert!(
            seen.to_ascii_lowercase()
                .contains("x-sw-runtime-protocol: 1")
        );
        assert!(seen.contains(r#"{"request_id":"r"}"#));
    }

    #[tokio::test]
    async fn a_silent_runtime_times_out_and_a_long_answer_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let silent = dir.path().join("silent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&silent).unwrap();
        let timed_out = UnixClient
            .request(request(silent, SignedDuration::from_millis(100)))
            .await
            .unwrap_err();
        assert!(
            matches!(timed_out, ProcessError::Timeout { .. }),
            "{timed_out:?}"
        );
        let long = dir.path().join("long.sock");
        let mut answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n".to_vec();
        answer.extend(std::iter::repeat_n(b'x', 2048));
        let server = serve_once(&long, answer);
        let refused = UnixClient
            .request(request(long, SignedDuration::from_secs(1)))
            .await;
        assert!(refused.is_err(), "{refused:?}");
        let _ = server.join();
        let absent = UnixClient
            .request(request(
                dir.path().join("none.sock"),
                SignedDuration::from_secs(1),
            ))
            .await
            .unwrap_err();
        assert!(matches!(absent, ProcessError::Io { .. }), "{absent:?}");
    }

    /// The capture seam's transfer (F148): a download streams a successful answer into a new
    /// file past the request's in-memory limit, and an upload sends a file's bytes as the body.
    #[tokio::test]
    async fn a_download_streams_into_a_file_and_an_upload_sends_one() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("engine.sock");
        let payload = vec![b'x'; 4096];
        let mut answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        answer.extend_from_slice(&payload);
        let server = serve_once(&socket, answer);
        let into = dir.path().join("capture.tar");
        let downloaded = UnixClient
            .request(HttpRequest {
                transfer: Transfer::Download(into.clone()),
                ..request(socket.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(downloaded.status, 200);
        assert!(downloaded.body.is_empty(), "the body went to the file");
        assert_eq!(
            std::fs::read(&into).unwrap(),
            payload,
            "past the 1024-byte limit"
        );
        let _ = server.join();

        let upload = dir.path().join("upload.bin");
        std::fs::write(&upload, br#"{"request_id":"from a file"}"#).unwrap();
        let socket = dir.path().join("load.sock");
        let server = serve_once(
            &socket,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        );
        let uploaded = UnixClient
            .request(HttpRequest {
                body: None,
                transfer: Transfer::Upload(upload),
                ..request(socket, SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(uploaded.body, b"{}");
        let seen = server.join().unwrap();
        assert!(seen.contains("from a file"), "{seen}");
    }

    #[tokio::test]
    async fn an_upgrade_switches_to_bidirectional_raw_stream_with_preread_and_eof() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("pty.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !String::from_utf8_lossy(&req_buf).contains("{\"Detach\":false,\"Tty\":true}") {
                let n = stream.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nprompt$ ",
                )
                .unwrap();
            let mut in_buf = Vec::new();
            loop {
                let n = stream.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                in_buf.extend_from_slice(&tmp[..n]);
                if in_buf.ends_with(b"exit\n") {
                    break;
                }
            }
            stream.write_all(b"got:").unwrap();
            stream.write_all(&in_buf).unwrap();
            String::from_utf8_lossy(&req_buf).into_owned()
        });

        let up = UnixClient
            .upgrade(HttpRequest {
                socket,
                method: "POST".into(),
                path: "/v1.44/exec/e1/start".into(),
                headers: vec![
                    ("Connection".into(), "Upgrade".into()),
                    ("Upgrade".into(), "tcp".into()),
                ],
                body: Some(br#"{"Detach":false,"Tty":true}"#.to_vec()),
                timeout: SignedDuration::from_secs(5),
                limit: 4096,
                transfer: Transfer::InMemory,
            })
            .await
            .unwrap();
        assert_eq!(up.status, 101);
        let first = up.stream.read().await.unwrap();
        assert_eq!(first, b"prompt$ ");
        up.stream
            .write(b"export A=42\necho $A\nexit\n".to_vec())
            .await
            .unwrap();
        up.stream.close_write().await.unwrap();
        let mut rest = Vec::new();
        loop {
            let chunk = up.stream.read().await.unwrap();
            if chunk.is_empty() {
                break;
            }
            rest.extend_from_slice(&chunk);
        }
        assert_eq!(rest, b"got:export A=42\necho $A\nexit\n");
        let seen_req = server.join().unwrap();
        assert!(
            seen_req.to_ascii_lowercase().contains("upgrade: tcp"),
            "{seen_req}"
        );
    }

    #[tokio::test]
    async fn upload_range_streams_exact_slice_and_rejects_out_of_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("source.bin");
        std::fs::write(&src, b"0123456789{\"request_id\":\"slice-ok\"}trailing").unwrap();
        let socket = dir.path().join("range.sock");
        let server = serve_once(
            &socket,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        );
        let uploaded = UnixClient
            .request(HttpRequest {
                body: None,
                transfer: Transfer::UploadRange {
                    path: src.clone(),
                    offset: 10,
                    len: 25,
                },
                ..request(socket.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(uploaded.status, 200);
        let seen = server.join().unwrap();
        assert!(seen.contains("{\"request_id\":\"slice-ok\"}"), "{seen}");
        assert!(!seen.contains("0123456789"), "{seen}");
        assert!(!seen.contains("trailing"), "{seen}");

        let oob = UnixClient
            .request(HttpRequest {
                body: None,
                transfer: Transfer::UploadRange {
                    path: src,
                    offset: 10,
                    len: 500,
                },
                ..request(socket, SignedDuration::from_secs(5))
            })
            .await;
        assert!(oob.is_err());
    }

    #[tokio::test]
    async fn download_bounded_enforces_limit_verifies_sha256_and_cleans_up_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let payload = vec![b'z'; 4096];
        let good_sha: String = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let make_answer = || {
            let mut answer = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            answer.extend_from_slice(&payload);
            answer
        };

        // 1. Valid bounded download past in-memory request.limit (1024) with verified SHA-256.
        let sock_ok = dir.path().join("ok.sock");
        let srv_ok = serve_once(&sock_ok, make_answer());
        let ok_path = dir.path().join("verified.bin");
        let res = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: ok_path.clone(),
                    max_bytes: Some(4096),
                    expected_sha256: Some(good_sha),
                },
                ..request(sock_ok, SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(res.status, 200);
        assert!(res.body.is_empty());
        assert_eq!(std::fs::read(&ok_path).unwrap(), payload);
        let _ = srv_ok.join();

        // 2. Oversized bounded download fails with SW_BROKER_BODY_LIMIT and leaves no partial file.
        let sock_big = dir.path().join("big.sock");
        let srv_big = serve_once(&sock_big, make_answer());
        let big_path = dir.path().join("too-big.bin");
        let err = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: big_path.clone(),
                    max_bytes: Some(2048),
                    expected_sha256: None,
                },
                ..request(sock_big, SignedDuration::from_secs(5))
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SW_BROKER_BODY_LIMIT"), "{err}");
        assert!(
            !big_path.exists(),
            "partial file must be removed on limit error"
        );
        let _ = srv_big.join();

        // 3. SHA-256 mismatch fails with SW_TRANSFER_INTEGRITY and leaves no corrupted file.
        let sock_bad = dir.path().join("bad.sock");
        let srv_bad = serve_once(&sock_bad, make_answer());
        let bad_path = dir.path().join("bad-sha.bin");
        let err = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: bad_path.clone(),
                    max_bytes: Some(8192),
                    expected_sha256: Some("0".repeat(64)),
                },
                ..request(sock_bad, SignedDuration::from_secs(5))
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("SW_TRANSFER_INTEGRITY"), "{err}");
        assert!(
            !bad_path.exists(),
            "corrupted file must be removed on digest mismatch"
        );
        let _ = srv_bad.join();

        // 4. Existing destination is refused without overwriting.
        let sock_exist = dir.path().join("exist.sock");
        let srv_exist = serve_once(&sock_exist, make_answer());
        let exist_path = dir.path().join("existing.bin");
        std::fs::write(&exist_path, b"keep-original").unwrap();
        let err = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: exist_path.clone(),
                    max_bytes: Some(8192),
                    expected_sha256: None,
                },
                ..request(sock_exist, SignedDuration::from_secs(5))
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&exist_path).unwrap(), b"keep-original");
        let _ = srv_exist.join();
    }

    #[tokio::test]
    async fn download_timeout_and_cancellation_leave_no_partial_file_and_allow_retry() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("retryable.bin");

        // 1. Stalled server sends headers + partial body then holds open until client times out.
        let stall_sock = dir.path().join("stall-timeout.sock");
        let stall_listener = tokio::net::UnixListener::bind(&stall_sock).unwrap();
        let (first_chunk_tx, first_chunk_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let mut stall_srv = tokio::task::JoinSet::new();
        stall_srv.spawn(async move {
            let (mut conn, _) = stall_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf).await;
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npartial-chunk")
                .await;
            let _ = conn.flush().await;
            let _ = first_chunk_tx.send(());
            let _ = release_rx.await;
        });

        let timed_out = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: dest.clone(),
                    max_bytes: Some(8192),
                    expected_sha256: None,
                },
                ..request(stall_sock, SignedDuration::from_millis(80))
            })
            .await
            .unwrap_err();
        assert!(
            matches!(timed_out, ProcessError::Timeout { .. }),
            "{timed_out:?}"
        );
        let _ = first_chunk_rx.await;
        let _ = release_tx.send(());
        let _ = stall_srv.join_next().await;
        assert!(
            !dest.exists(),
            "timed-out download must not leave destination"
        );
        let leftover_staging = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains(".sw-dl-"));
        assert!(
            !leftover_staging,
            "timed-out download must remove staging file"
        );

        // 2. Explicit future cancellation mid-body also leaves zero destination or staging files.
        let cancel_sock = dir.path().join("cancel.sock");
        let cancel_listener = tokio::net::UnixListener::bind(&cancel_sock).unwrap();
        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let mut cancel_srv = tokio::task::JoinSet::new();
        cancel_srv.spawn(async move {
            let (mut conn, _) = cancel_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = conn.read(&mut buf).await;
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\npartial-cancel")
                .await;
            let _ = conn.flush().await;
            let _ = sent_tx.send(());
            let _ = done_rx.await;
        });
        let req_fut = UnixClient.request(HttpRequest {
            transfer: Transfer::DownloadBounded {
                path: dest.clone(),
                max_bytes: Some(8192),
                expected_sha256: None,
            },
            ..request(cancel_sock, SignedDuration::from_secs(30))
        });
        tokio::pin!(req_fut);
        tokio::select! {
            _ = &mut req_fut => panic!("stalled server should not complete"),
            _ = sent_rx => {
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }
        }
        drop(done_tx);
        let _ = cancel_srv.join_next().await;
        assert!(
            !dest.exists(),
            "cancelled download must not leave destination"
        );

        // 3. Subsequent retry to the exact same destination path succeeds cleanly.
        let ok_sock = dir.path().join("retry-ok.sock");
        let ok_payload = b"clean-retry-payload";
        let ok_sha: String = Sha256::digest(ok_payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            ok_payload.len()
        )
        .into_bytes();
        answer.extend_from_slice(ok_payload);
        let ok_srv = serve_once(&ok_sock, answer);
        let retried = UnixClient
            .request(HttpRequest {
                transfer: Transfer::DownloadBounded {
                    path: dest.clone(),
                    max_bytes: Some(4096),
                    expected_sha256: Some(ok_sha),
                },
                ..request(ok_sock, SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(retried.status, 200);
        assert_eq!(std::fs::read(&dest).unwrap(), ok_payload);
        let _ = ok_srv.join();
    }

    #[tokio::test]
    async fn unix_client_reuses_keep_alive_connection_and_retries_stale_close() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("keepalive.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            // First connection serves two keep-alive requests, then closes.
            let (mut conn, _) = listener.accept().await.unwrap();
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            for n in 1..=2 {
                let got = conn.read(&mut buf).await.unwrap();
                assert!(got > 0, "expected request {n}");
                let body = format!("ok-{n}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                conn.write_all(resp.as_bytes()).await.unwrap();
                conn.flush().await.unwrap();
            }
            drop(conn);
            let _ = closed_tx.send(());
            // Second connection handles the transparent retry after the first closes.
            let (mut conn, _) = listener.accept().await.unwrap();
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let got = conn.read(&mut buf).await.unwrap();
            assert!(got > 0, "expected retried request");
            conn.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nok-3",
            )
            .await
            .unwrap();
            conn.flush().await.unwrap();
        });

        let r1 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        let r2 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(r1.body, b"ok-1");
        assert_eq!(r2.body, b"ok-2");
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "reused one connection");

        // Wait until the server task has closed the first socket so the pooled conn is stale.
        let _ = closed_rx.await;
        tokio::task::yield_now().await;
        let r3 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(r3.body, b"ok-3");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "retried once on fresh connection"
        );
        server.await.unwrap();
    }

    /// A connection whose every write fails with the given kind and whose reads never end.
    struct Breaking(std::io::ErrorKind);

    impl tokio::io::AsyncRead for Breaking {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for Breaking {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(self.0.into()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    // The helper closed a kept connection as swd wrote to it: the write broke, and one
    // status read in a while failed with "connection error" instead of asking again.
    #[tokio::test]
    async fn a_write_onto_a_closed_connection_counts_as_the_server_hanging_up() {
        use std::io::ErrorKind;

        for (kind, hung_up) in [
            (ErrorKind::BrokenPipe, true),
            (ErrorKind::ConnectionReset, true),
            (ErrorKind::PermissionDenied, false),
        ] {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(Breaking(kind)))
                    .await
                    .unwrap();
            let driver = tokio::spawn(conn);
            let error = sender
                .send_request(hyper::Request::new(Full::new(Bytes::new())))
                .await
                .unwrap_err();
            assert_eq!(server_hung_up(&error), hung_up, "{kind:?}: {error:?}");
            driver.abort();
        }
    }

    #[tokio::test]
    async fn non_idempotent_post_does_not_retry_when_server_disconnects_after_apply() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("no-retry-post.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let applied = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let applied_srv = Arc::clone(&applied);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            // First request warms the keep-alive pool.
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0);
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
                .await
                .unwrap();
            conn.flush().await.unwrap();
            // Second request is a POST: apply it, then drop without sending headers.
            let mut seen = Vec::new();
            while !String::from_utf8_lossy(&seen).contains("request_id") {
                let n = conn.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..n]);
            }
            applied_srv.fetch_add(1, Ordering::SeqCst);
            drop(conn);
            // If the client wrongly retried, accept and count it so the assertion fails clearly.
            tokio::select! {
                accepted = listener.accept() => {
                    if let Ok((mut conn2, _)) = accepted {
                        let mut seen2 = Vec::new();
                        while !String::from_utf8_lossy(&seen2).contains("request_id") {
                            let n = conn2.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            seen2.extend_from_slice(&buf[..n]);
                        }
                        applied_srv.fetch_add(1, Ordering::SeqCst);
                        let _ = conn2
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                }
                _ = done_rx => {}
            }
        });

        let warm = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(warm.body, b"warm");

        let res = UnixClient
            .request(request(sock, SignedDuration::from_secs(5)))
            .await;
        assert!(
            res.is_err(),
            "POST must surface disconnect instead of retrying"
        );
        let _ = done_tx.send(());
        server.await.unwrap();
        assert_eq!(
            applied.load(Ordering::SeqCst),
            1,
            "POST must execute at most once when disconnected before response headers"
        );
    }

    #[tokio::test]
    async fn pool_evicts_on_socket_inode_rebind_and_honours_request_connection_close() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rebind.sock");

        // First listener accepts one keep-alive request and parks the socket open.
        let listener1 = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let srv1_hits_bg = Arc::clone(&srv1_hits);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv1 = tokio::spawn(async move {
            let (mut conn, _) = listener1.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0);
            srv1_hits_bg.fetch_add(1, Ordering::SeqCst);
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv1")
                .await
                .unwrap();
            conn.flush().await.unwrap();
            let _ = done_rx.await;
        });

        let r1 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(r1.body, b"v1");

        // Unlink and rebind a brand new socket file at the exact same path (new inode).
        std::fs::remove_file(&sock).unwrap();
        let listener2 = tokio::net::UnixListener::bind(&sock).unwrap();
        let srv2 = tokio::spawn(async move {
            let (mut conn, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0);
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nv2")
                .await
                .unwrap();
            conn.flush().await.unwrap();
        });

        let r2 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                body: None,
                ..request(sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(
            r2.body, b"v2",
            "rebound socket inode must invalidate pooled conn"
        );
        assert_eq!(srv1_hits.load(Ordering::SeqCst), 1);
        let _ = done_tx.send(());
        srv1.await.unwrap();
        srv2.await.unwrap();

        // Outgoing Connection: close must not leave a connection in the pool.
        let close_sock = dir.path().join("req-close.sock");
        let close_listener = tokio::net::UnixListener::bind(&close_sock).unwrap();
        let (close_done_tx, close_done_rx) = tokio::sync::oneshot::channel::<()>();
        let close_srv = tokio::spawn(async move {
            let (mut conn, _) = close_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0);
            // Intentionally omit Connection: close on the response so only request header stops pooling.
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclose")
                .await
                .unwrap();
            conn.flush().await.unwrap();
            let _ = close_done_rx.await;
        });

        let r3 = UnixClient
            .request(HttpRequest {
                method: "GET".into(),
                headers: vec![("Connection".into(), "close".into())],
                body: None,
                ..request(close_sock.clone(), SignedDuration::from_secs(5))
            })
            .await
            .unwrap();
        assert_eq!(r3.body, b"close");
        let pooled_after_close = pool::conn_pool()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&close_sock);
        assert!(
            !pooled_after_close,
            "outgoing Connection: close must not pool the connection"
        );
        let _ = close_done_tx.send(());
        close_srv.await.unwrap();
    }

    async fn read_http_request_raw(
        mut stream: tokio::net::UnixStream,
    ) -> (Vec<(String, String)>, Vec<u8>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        let header_end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim().to_owned();
                if k_low == "content-length" {
                    content_len = v_trim.parse().unwrap();
                }
                headers.push((k_low, v_trim));
            }
        }
        let body_start = header_end + 4;
        while raw.len() - body_start < content_len {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF before Content-Length");
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[body_start..body_start + content_len].to_vec();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        (headers, body)
    }

    #[tokio::test]
    async fn upload_multipart_frames_exact_content_length_empty_and_multichunk() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Small file with quote/backslash in filename + caller content-type overridden.
        let cases: &[(&str, &str, Vec<u8>, &str)] = &[
            (
                "small.bin",
                "a\"b\\c.bin",
                b"hello multipart".to_vec(),
                "abc.bin",
            ),
            ("empty.bin", "zero.bin", Vec::new(), "zero.bin"),
            (
                "large.bin",
                "big.bin",
                (0..(200 * 1024 + 37)).map(|i| (i % 251) as u8).collect(),
                "big.bin",
            ),
        ];

        for (file_name, raw_filename, payload, want_filename) in cases {
            let src = dir.path().join(file_name);
            std::fs::write(&src, payload).unwrap();
            let sock = dir.path().join(format!("{file_name}.sock"));
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let srv = tokio::spawn(async move {
                let (conn, _) = listener.accept().await.unwrap();
                read_http_request_raw(conn).await
            });

            let resp = UnixClient
                .request(HttpRequest {
                    headers: vec![
                        ("X-Sw-Runtime-Protocol".into(), "1".into()),
                        ("Content-Type".into(), "application/json".into()),
                        ("Content-Length".into(), "999999".into()),
                    ],
                    body: None,
                    transfer: Transfer::UploadMultipart {
                        path: src,
                        field: "file".into(),
                        filename: (*raw_filename).into(),
                    },
                    ..request(sock, SignedDuration::from_secs(5))
                })
                .await
                .unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"{}");

            let (headers, body) = srv.await.unwrap();
            let ct_headers: Vec<&str> = headers
                .iter()
                .filter(|(k, _)| k == "content-type")
                .map(|(_, v)| v.as_str())
                .collect();
            assert_eq!(ct_headers.len(), 1, "must emit single Content-Type header");
            let boundary = ct_headers[0]
                .strip_prefix("multipart/form-data; boundary=")
                .expect("multipart boundary header");
            assert!(boundary.starts_with("----SwTransfer"));
            let cl_headers: Vec<usize> = headers
                .iter()
                .filter(|(k, _)| k == "content-length")
                .map(|(_, v)| v.parse().unwrap())
                .collect();
            assert_eq!(cl_headers, vec![body.len()], "exact Content-Length match");

            let expected_head = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{want_filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            );
            let expected_tail = format!("\r\n--{boundary}--\r\n");
            let mut expected_body = expected_head.into_bytes();
            expected_body.extend_from_slice(payload);
            expected_body.extend_from_slice(expected_tail.as_bytes());
            assert_eq!(body, expected_body, "case {file_name}");
        }
    }

    #[tokio::test]
    async fn upload_multipart_rejects_bad_names_and_detects_file_shrink() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("shrink.bin");
        std::fs::write(&src, vec![b'a'; 128 * 1024]).unwrap();

        for (field, filename) in [
            ("", "ok.bin"),
            ("file\r\nX-Bad: 1", "ok.bin"),
            ("file\n", "ok.bin"),
            ("file\0x", "ok.bin"),
            ("file\"x", "ok.bin"),
            ("file", ""),
            ("file", "bad\rname"),
            ("file", "bad\nname"),
            ("file", "bad\0name"),
            ("file", "\"\\"),
        ] {
            let err = UnixClient
                .request(HttpRequest {
                    body: None,
                    transfer: Transfer::UploadMultipart {
                        path: src.clone(),
                        field: field.into(),
                        filename: filename.into(),
                    },
                    ..request(dir.path().join("unused.sock"), SignedDuration::from_secs(5))
                })
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("invalid multipart"),
                "({field:?}, {filename:?}): {err}"
            );
        }

        // Deterministically simulate file shrinking after metadata len is captured.
        let file = tokio::fs::File::open(&src).await.unwrap();
        let original_len = file.metadata().await.unwrap().len();
        let truncate_file = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
        truncate_file.set_len(1024).unwrap();
        drop(truncate_file);

        let body = multipart_body(
            file,
            original_len,
            b"--b\r\n\r\n".to_vec(),
            b"\r\n--b--\r\n".to_vec(),
        );
        let err = body
            .collect()
            .await
            .expect_err("shrunk file must fail multipart stream");
        assert!(
            err.to_string().contains("SW_TRANSFER_SOURCE_CHANGED"),
            "{err}"
        );
    }
}
