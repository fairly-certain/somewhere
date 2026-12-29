//! Synchronous HTTP/1.1 client over a Unix domain socket.
//!
//! Ignores proxy environment variables, never uses TCP, sends `Host: sw-machined`
//! and `X-Sw-Runtime-Protocol: 1`, validates the response protocol header, enforces
//! the 8 MiB response limit, and supports `Content-Length` and chunked bodies.

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use sw_compute::{Clock as _, SystemClock};

use crate::error::{ApiError, CoreError, CoreResult};
use crate::protocol::{
    DEFAULT_SOCKET, MAX_MESSAGE_SIZE, PROTOCOL_HEADER, PROTOCOL_VERSION, Status,
};

/// Maximum raw streaming request body size (64 MiB), e.g. artifact tar uploads.
pub const MAX_STREAM_REQUEST_SIZE: usize = 64 << 20;

/// Metadata emitted to a [`TraceHook`] after each completed request.
#[derive(Debug, Clone)]
pub struct RequestTrace {
    pub method: String,
    pub endpoint: String,
    pub took: Duration,
    pub error: Option<String>,
}

/// Optional callback invoked after each runtime HTTP request completes.
pub type TraceHook = Arc<dyn Fn(RequestTrace) + Send + Sync>;

/// Synchronous Unix-socket HTTP/1.1 client for `sw-machined`.
#[derive(Clone)]
pub struct Client {
    socket: PathBuf,
    timeout: Duration,
    trace: Option<TraceHook>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("socket", &self.socket)
            .field("timeout", &self.timeout)
            .field("has_trace", &self.trace.is_some())
            .finish()
    }
}

impl Client {
    /// Creates a client targeting `socket` (or [`DEFAULT_SOCKET`] if empty).
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        let mut path = socket.into();
        if path.as_os_str().is_empty() {
            path = PathBuf::from(DEFAULT_SOCKET);
        }
        Self {
            socket: path,
            timeout: Duration::from_secs(30),
            trace: None,
        }
    }

    /// Returns the configured Unix socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Sets the per-request read/write timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Installs a request trace hook.
    pub fn set_trace(&mut self, hook: TraceHook) {
        self.trace = Some(hook);
    }

    /// Calls `GET /v1/status`.
    pub fn status(&self) -> CoreResult<Status> {
        self.get_json("/v1/status")
    }

    /// Sends `GET endpoint` and decodes the JSON response.
    pub fn get_json<T: DeserializeOwned>(&self, endpoint: &str) -> CoreResult<T> {
        let body = self.request_raw("GET", endpoint, None, "application/json")?;
        serde_json::from_slice(&body).map_err(CoreError::from)
    }

    /// Sends `POST endpoint` with JSON body and decodes the JSON response.
    pub fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: &B,
    ) -> CoreResult<T> {
        let payload = serde_json::to_vec(body)?;
        let resp = self.request_raw("POST", endpoint, Some(&payload), "application/json")?;
        serde_json::from_slice(&resp).map_err(CoreError::from)
    }

    /// Sends `PUT endpoint` with JSON body and decodes the JSON response.
    pub fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        endpoint: &str,
        body: &B,
    ) -> CoreResult<T> {
        let payload = serde_json::to_vec(body)?;
        let resp = self.request_raw("PUT", endpoint, Some(&payload), "application/json")?;
        serde_json::from_slice(&resp).map_err(CoreError::from)
    }

    /// Sends `POST endpoint` with raw bytes and returns the raw response body.
    pub fn post_raw(&self, endpoint: &str, content_type: &str, body: &[u8]) -> CoreResult<Vec<u8>> {
        self.request_raw("POST", endpoint, Some(body), content_type)
    }

    /// Sends `POST endpoint` with a raw streaming body (up to 64 MiB) and an optional
    /// per-request timeout override, returning the verified response body.
    pub fn post_raw_stream(
        &self,
        endpoint: &str,
        content_type: &str,
        body: &[u8],
        timeout: Option<Duration>,
    ) -> CoreResult<Vec<u8>> {
        self.request_raw_with_limits(
            "POST",
            endpoint,
            Some(body),
            content_type,
            MAX_STREAM_REQUEST_SIZE,
            timeout,
        )
    }

    /// Connects to the daemon Unix socket and opens a chunked full-duplex `POST` stream
    /// matching `routes/guest.rs` (`guest-control` / `credential-control`).
    ///
    /// Writes the HTTP/1.1 request headers with `Transfer-Encoding: chunked` and returns
    /// the live [`std::os::unix::net::UnixStream`] with timeouts cleared so callers can
    /// stream arbitrarily long bidirectional sessions (writing chunked request frames and
    /// reading the HTTP/1.1 response headers and body).
    #[cfg(unix)]
    pub fn open_duplex_stream(
        &self,
        endpoint: &str,
        content_type: &str,
    ) -> CoreResult<std::os::unix::net::UnixStream> {
        validate_request_target("POST", endpoint, content_type)?;
        let mut stream = self.connect_unix()?;
        let _ = stream.set_read_timeout(None);
        let _ = stream.set_write_timeout(None);
        let req = format!(
            "POST {endpoint} HTTP/1.1\r\n\
             Host: sw-machined\r\n\
             {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
             Content-Type: {content_type}\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|err| CoreError::io("write duplex stream request headers", err))?;
        stream
            .flush()
            .map_err(|err| CoreError::io("flush duplex stream request headers", err))?;
        Ok(stream)
    }

    /// Executes an HTTP/1.1 request over the Unix socket and returns the verified body.
    pub fn request_raw(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&[u8]>,
        content_type: &str,
    ) -> CoreResult<Vec<u8>> {
        self.request_raw_with_limits(method, endpoint, body, content_type, MAX_MESSAGE_SIZE, None)
    }

    fn request_raw_with_limits(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&[u8]>,
        content_type: &str,
        max_request_bytes: usize,
        timeout_override: Option<Duration>,
    ) -> CoreResult<Vec<u8>> {
        let started = SystemClock.awake();
        let result = self.exchange(
            method,
            endpoint,
            body,
            content_type,
            max_request_bytes,
            timeout_override,
        );
        if let Some(hook) = &self.trace {
            let trace_path = endpoint.split_once('?').map_or(endpoint, |(path, _)| path);
            hook(RequestTrace {
                method: method.to_owned(),
                endpoint: trace_path.to_owned(),
                took: SystemClock.awake().saturating_sub(started),
                error: result.as_ref().err().map(ToString::to_string),
            });
        }
        result
    }

    #[cfg(unix)]
    fn connect_unix(&self) -> CoreResult<std::os::unix::net::UnixStream> {
        std::os::unix::net::UnixStream::connect(&self.socket).map_err(|err| {
            CoreError::io(
                format!(
                    "contact local Somewhere host runtime at {}",
                    self.socket.display()
                ),
                err,
            )
        })
    }

    #[cfg(unix)]
    fn exchange(
        &self,
        method: &str,
        endpoint: &str,
        body: Option<&[u8]>,
        content_type: &str,
        max_request_bytes: usize,
        timeout_override: Option<Duration>,
    ) -> CoreResult<Vec<u8>> {
        validate_request_target(method, endpoint, content_type)?;
        if let Some(bytes) = body
            && bytes.len() > max_request_bytes
        {
            return Err(CoreError::MessageLimit(
                "runtime request exceeds the message limit".to_owned(),
            ));
        }

        let mut stream = self.connect_unix()?;
        let timeout = timeout_override.unwrap_or(self.timeout);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let mut req = format!(
            "{method} {endpoint} HTTP/1.1\r\n\
             Host: sw-machined\r\n\
             {PROTOCOL_HEADER}: {PROTOCOL_VERSION}\r\n\
             Connection: close\r\n"
        );
        if let Some(bytes) = body {
            req.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                bytes.len()
            ));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|err| CoreError::io("write runtime request headers", err))?;
        if let Some(bytes) = body {
            stream
                .write_all(bytes)
                .map_err(|err| CoreError::io("write runtime request body", err))?;
        }
        stream
            .flush()
            .map_err(|err| CoreError::io("flush runtime request", err))?;

        read_http_response(stream)
    }

    #[cfg(not(unix))]
    fn exchange(
        &self,
        _method: &str,
        _endpoint: &str,
        _body: Option<&[u8]>,
        _content_type: &str,
        _max_request_bytes: usize,
        _timeout_override: Option<Duration>,
    ) -> CoreResult<Vec<u8>> {
        Err(CoreError::Unsupported("Unix socket client requires Unix"))
    }
}

#[cfg(unix)]
fn validate_request_target(method: &str, endpoint: &str, content_type: &str) -> CoreResult<()> {
    if !endpoint.starts_with('/') {
        return Err(CoreError::Protocol(format!(
            "endpoint must start with '/': {endpoint}"
        )));
    }
    if endpoint.contains(['\r', '\n'])
        || method.contains(['\r', '\n', ' '])
        || content_type.contains(['\r', '\n'])
    {
        return Err(CoreError::Protocol(
            "control characters are forbidden in HTTP request headers".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn read_http_response(stream: std::os::unix::net::UnixStream) -> CoreResult<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = read_header_line(&mut reader, &mut status_line, 8192)?;
    if n == 0 {
        return Err(CoreError::Protocol("empty HTTP response".to_owned()));
    }
    let status = parse_status_code(&status_line)?;

    let mut protocol_header_value: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;

    loop {
        let mut line = String::new();
        let read = read_header_line(&mut reader, &mut line, 16 * 1024)?;
        if read == 0 {
            return Err(CoreError::Protocol(
                "unexpected EOF reading HTTP headers".to_owned(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > 128 {
            return Err(CoreError::Protocol("too many response headers".to_owned()));
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            return Err(CoreError::Protocol(format!("malformed header: {trimmed}")));
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case(PROTOCOL_HEADER) {
            protocol_header_value = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = val.parse::<usize>().map_err(|_| {
                CoreError::Protocol(format!("invalid Content-Length header: {val}"))
            })?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }

    let expected_proto = PROTOCOL_VERSION.to_string();
    if protocol_header_value.as_deref() != Some(expected_proto.as_str()) {
        return Err(CoreError::Protocol(
            "host runtime protocol mismatch, install compatible CLI and runtime versions"
                .to_owned(),
        ));
    }

    let body = if chunked {
        read_chunked_body(&mut reader, MAX_MESSAGE_SIZE)?
    } else if let Some(len) = content_length {
        if len > MAX_MESSAGE_SIZE {
            return Err(CoreError::MessageLimit(
                "host runtime response exceeds the message limit".to_owned(),
            ));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|err| CoreError::io("read runtime response body", err))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take((MAX_MESSAGE_SIZE as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| CoreError::io("read runtime response body", err))?;
        if buf.len() > MAX_MESSAGE_SIZE {
            return Err(CoreError::MessageLimit(
                "host runtime response exceeds the message limit".to_owned(),
            ));
        }
        buf
    };

    if status != 200 {
        let api_err: ApiError = serde_json::from_slice(&body).map_err(|err| {
            CoreError::Protocol(format!("host runtime returned HTTP {status}: {err}"))
        })?;
        return Err(CoreError::Runtime(api_err.into_runtime_error(status)));
    }
    Ok(body)
}

#[cfg(unix)]
fn parse_status_code(line: &str) -> CoreResult<u16> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(CoreError::Protocol(format!(
            "unsupported HTTP version in status line: {trimmed}"
        )));
    }
    let code = parts
        .next()
        .ok_or_else(|| CoreError::Protocol(format!("missing HTTP status code: {trimmed}")))?;
    code.parse::<u16>()
        .map_err(|_| CoreError::Protocol(format!("invalid HTTP status code: {code}")))
}

#[cfg(unix)]
fn read_header_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    limit: usize,
) -> CoreResult<usize> {
    let mut total = 0usize;
    loop {
        let mut chunk = Vec::new();
        let bytes = reader
            .by_ref()
            .take((limit.saturating_sub(total) as u64).saturating_add(1))
            .read_until(b'\n', &mut chunk)
            .map_err(|err| CoreError::io("read HTTP line", err))?;
        if bytes == 0 {
            return Ok(total);
        }
        total = total.saturating_add(bytes);
        if total > limit {
            return Err(CoreError::Protocol(
                "HTTP header line exceeds limit".to_owned(),
            ));
        }
        let s = std::str::from_utf8(&chunk)
            .map_err(|_| CoreError::Protocol("HTTP header line is not valid UTF-8".to_owned()))?;
        out.push_str(s);
        if out.ends_with('\n') {
            return Ok(total);
        }
    }
}

#[cfg(unix)]
fn read_chunked_body<R: BufRead>(reader: &mut R, limit: usize) -> CoreResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let read = read_header_line(reader, &mut size_line, 1024)?;
        if read == 0 {
            return Err(CoreError::Protocol(
                "unexpected EOF in chunked response".to_owned(),
            ));
        }
        let token = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let chunk_len = usize::from_str_radix(token, 16)
            .map_err(|_| CoreError::Protocol(format!("invalid chunk size: {token}")))?;
        if chunk_len == 0 {
            // Drain trailing headers until empty line.
            loop {
                let mut trailer = String::new();
                let t = read_header_line(reader, &mut trailer, 4096)?;
                if t == 0 || trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            break;
        }
        let next_len = out.len().saturating_add(chunk_len);
        if next_len > limit {
            return Err(CoreError::MessageLimit(
                "host runtime response exceeds the message limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(next_len, 0);
        reader
            .read_exact(&mut out[start..next_len])
            .map_err(|err| CoreError::io("read HTTP chunk body", err))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|err| CoreError::io("read HTTP chunk terminator", err))?;
        if crlf != *b"\r\n" {
            return Err(CoreError::Protocol("malformed chunk terminator".to_owned()));
        }
    }
    Ok(out)
}
