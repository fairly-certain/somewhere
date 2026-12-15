//! Streaming HTTP/1.1 client over the `sw-broker` Unix domain socket.
//!
//! Buffered `Transfer::InMemory` exchanges keep the strict `request.limit` cap (default 4 MiB)
//! and surface `SW_BROKER_BODY_LIMIT` when exceeded. Streaming exchanges (`send_stream`,
//! `Transfer::Upload`, `Transfer::UploadRange`) pump fixed-size chunks directly between files,
//! caller sinks, and the broker socket with natural backpressure and O(1) memory.

use std::io::SeekFrom;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper_util::rt::TokioIo;
use sw_compute::{HttpResponse, ProcessError, Transfer};
use tokio::io::{AsyncRead, AsyncSeekExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use crate::net::{Request, unanswered};

const UPLOAD_CHUNK_BYTES: usize = 256 << 10;

/// A live streaming HTTP response read directly from `sw-broker` with backpressure.
///
/// Dropping `StreamResponse` aborts the underlying HTTP/1 connection driver immediately so
/// no background task or socket leaks.
pub struct StreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    body: Incoming,
    _driver: tokio::task::JoinSet<()>,
}

impl std::fmt::Debug for StreamResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

impl StreamResponse {
    /// Returns the first value of header `name`, matched ASCII case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Reads the next non-empty data chunk from the response body, or `Ok(None)` at clean EOF.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, ProcessError> {
        loop {
            match self.body.frame().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(unanswered(format!("the answer's body: {e}"))),
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                    {
                        return Ok(Some(data.to_vec()));
                    }
                }
            }
        }
    }

    /// Streams every remaining body chunk directly into `sink`, enforcing an optional
    /// `max_bytes` ceiling (`SW_BROKER_BODY_LIMIT`) and flushing `sink` at EOF.
    pub async fn write_to<W: AsyncWrite + Unpin>(
        &mut self,
        sink: &mut W,
        max_bytes: Option<u64>,
    ) -> Result<u64, ProcessError> {
        let mut total = 0u64;
        while let Some(frame) = self.body.frame().await {
            let frame = frame.map_err(|e| unanswered(format!("the answer's body: {e}")))?;
            if let Some(data) = frame.data_ref() {
                let next = total.saturating_add(data.len() as u64);
                if let Some(limit) = max_bytes
                    && next > limit
                {
                    return Err(unanswered(format!(
                        "SW_BROKER_BODY_LIMIT: the answer's body exceeded the {limit}-byte limit"
                    )));
                }
                sink.write_all(data)
                    .await
                    .map_err(|e| unanswered(format!("writing response stream: {e}")))?;
                total = next;
            }
        }
        sink.flush()
            .await
            .map_err(|e| unanswered(format!("flushing response stream: {e}")))?;
        Ok(total)
    }
}

/// Streams `[offset, offset + len)` from an open file without buffering the full file.
struct FileRangeBody {
    file: tokio::fs::File,
    remaining: u64,
    buf: Vec<u8>,
}

impl FileRangeBody {
    async fn open(
        path: &Path,
        offset: u64,
        explicit_len: Option<u64>,
    ) -> Result<(Self, u64), ProcessError> {
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|e| unanswered(format!("{}: {e}", path.display())))?;
        let file_len = file
            .metadata()
            .await
            .map_err(|e| unanswered(format!("{}: {e}", path.display())))?
            .len();
        let len = match explicit_len {
            Some(len) => {
                let end = offset
                    .checked_add(len)
                    .ok_or_else(|| unanswered("upload range overflow"))?;
                if end > file_len {
                    return Err(unanswered(format!(
                        "{}: upload range [{offset}, {end}) exceeds file size {file_len}",
                        path.display()
                    )));
                }
                len
            }
            None => file_len,
        };
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| unanswered(format!("{}: {e}", path.display())))?;
        }
        Ok((
            Self {
                file,
                remaining: len,
                buf: Vec::new(),
            },
            len,
        ))
    }
}

impl Body for FileRangeBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.remaining)
            .unwrap_or(UPLOAD_CHUNK_BYTES)
            .min(UPLOAD_CHUNK_BYTES);
        if this.buf.len() < want {
            this.buf.resize(want, 0);
        }
        let mut read_buf = ReadBuf::new(&mut this.buf[..want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "SW_TRANSFER_SOURCE_CHANGED: source file shrank during upload",
                    ))));
                }
                let n = filled.len();
                this.remaining = this.remaining.saturating_sub(n as u64);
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

type OutBody = BoxBody<Bytes, std::io::Error>;

fn has_header(headers: &[(String, String)], target: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(target))
}

async fn build_outgoing(
    destination: &str,
    path: &str,
    request: &Request,
) -> Result<hyper::Request<OutBody>, ProcessError> {
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(format!("/{destination}{path}"))
        .header("host", "broker");
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let body: OutBody = match &request.transfer {
        Transfer::Upload(file_path) => {
            let (body, len) = FileRangeBody::open(file_path, 0, None).await?;
            if !has_header(&request.headers, "content-type") {
                builder = builder.header("content-type", "application/octet-stream");
            }
            if !has_header(&request.headers, "content-length") {
                builder = builder.header("content-length", len);
            }
            body.boxed()
        }
        Transfer::UploadRange {
            path: file_path,
            offset,
            len,
        } => {
            let (body, exact) = FileRangeBody::open(file_path, *offset, Some(*len)).await?;
            if !has_header(&request.headers, "content-type") {
                builder = builder.header("content-type", "application/octet-stream");
            }
            if !has_header(&request.headers, "content-length") {
                builder = builder.header("content-length", exact);
            }
            body.boxed()
        }
        Transfer::InMemory | Transfer::Download(_) | Transfer::DownloadBounded { .. } => {
            Full::new(Bytes::from(request.body.clone().unwrap_or_default()))
                .map_err(|never| match never {})
                .boxed()
        }
    };
    builder
        .body(body)
        .map_err(|e| unanswered(format!("the request does not build: {e}")))
}

/// Sends a request over the broker Unix socket and returns a streaming [`StreamResponse`] as
/// soon as headers arrive.
pub(super) async fn send_stream(
    socket: &Path,
    destination: &str,
    path: &str,
    request: Request,
) -> Result<StreamResponse, ProcessError> {
    if matches!(
        request.transfer,
        Transfer::Download(_) | Transfer::DownloadBounded { .. }
    ) {
        return Err(unanswered(
            "HTTPS broker downloads must pass Transfer::InMemory to Net::http_stream or Net::download_into (file-handle Download/DownloadBounded is for Unix deps.http only)",
        ));
    }
    let timeout = Duration::try_from(request.timeout).unwrap_or(Duration::from_secs(30));
    let timeout_span = request.timeout;
    let open = async {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|e| unanswered(format!("the broker's socket {}: {e}", socket.display())))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| unanswered(format!("the broker's socket: {e}")))?;
        let mut driver = tokio::task::JoinSet::new();
        driver.spawn(async move {
            let _ = connection.await;
        });
        let sent = build_outgoing(destination, path, &request).await?;
        let answer = sender
            .send_request(sent)
            .await
            .map_err(|e| unanswered(format!("the broker did not answer: {e}")))?;
        let status = answer.status().as_u16();
        let headers = answer
            .headers()
            .iter()
            .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        Ok(StreamResponse {
            status,
            headers,
            body: answer.into_body(),
            _driver: driver,
        })
    };
    tokio::time::timeout(timeout, open)
        .await
        .map_err(|_| ProcessError::Timeout {
            program: "sw-broker".into(),
            timeout: timeout_span,
        })?
}

/// Buffered HTTP/1.1 exchange over the broker socket, preserving `request.limit` (default 4 MiB)
/// for in-memory responses while streaming file-backed uploads.
pub(super) async fn send(
    socket: &Path,
    destination: &str,
    path: &str,
    request: Request,
) -> Result<HttpResponse, ProcessError> {
    if matches!(
        request.transfer,
        Transfer::Download(_) | Transfer::DownloadBounded { .. }
    ) {
        return Err(unanswered(
            "HTTPS broker downloads must use Net::http_stream or Net::download_into",
        ));
    }
    let timeout = Duration::try_from(request.timeout).unwrap_or(Duration::from_secs(30));
    let timeout_span = request.timeout;
    let limit = request.limit;
    let exchange = async {
        let response = send_stream(socket, destination, path, request).await?;
        let status = response.status;
        let headers = response.headers;
        let body = Limited::new(response.body, limit)
            .collect()
            .await
            .map_err(|e| {
                let text = e.to_string();
                if text.contains("length limit exceeded") {
                    unanswered(format!(
                        "SW_BROKER_BODY_LIMIT: the answer's body exceeded the {limit}-byte limit"
                    ))
                } else {
                    unanswered(format!("the answer's body: {text}"))
                }
            })?
            .to_bytes()
            .to_vec();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| ProcessError::Timeout {
            program: "sw-broker".into(),
            timeout: timeout_span,
        })?
}
