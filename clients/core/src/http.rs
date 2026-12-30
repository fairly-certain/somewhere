//! A minimal HTTP/1.1 client over a [`ClientStream`]. Bodies are read by `Content-Length`,
//! chunked transfer coding (Go's server uses it for streams and large bodies) or to end of
//! stream. The free functions here send one request per connection with `Connection: close`;
//! a [`crate::session::Session`] keeps its unary requests' connections alive (see
//! [`crate::pool`]), and an event stream always has a connection of its own.

use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::time::Duration;

use crate::transport::{ClientStream, Interrupter, StreamConnector, UnixStreamConnector};

/// The header every request carries (contract README): the daemon refuses a request
/// without it, and one with an `Origin`.
pub const API_HEADER: &str = "X-Sw-API";
/// HTTP header naming the Context a request executes in.
pub const CONTEXT_HEADER: &str = "X-Sw-Context";
/// HTTP header requesting cross-context overview reads for human socket owners.
pub const ALL_CONTEXTS_HEADER: &str = "X-Sw-All-Contexts";

/// The largest body the core reads into memory: a View page is at most 1 MiB.
pub(crate) const MAX_BODY: u64 = 8 << 20;

/// How a request failed.
#[derive(Debug)]
pub enum HttpError {
    /// The connection was never made, so nothing was sent.
    Connect(io::Error),
    /// The request may have reached the daemon and its answer did not arrive.
    Lost(io::Error),
    /// The answer is not HTTP the core can read.
    Malformed(String),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Connect(e) => write!(f, "cannot connect: {e}"),
            HttpError::Lost(e) => write!(f, "the answer was lost: {e}"),
            HttpError::Malformed(e) => write!(f, "malformed answer: {e}"),
        }
    }
}

/// A complete response.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// A response whose body is read as it arrives, for the event streams.
pub struct Streaming {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Box<dyn BufRead + Send>,
    /// Shuts the connection down from another thread.
    pub interrupt: Interrupter,
}

impl std::fmt::Debug for Streaming {
    /// The body is a reader still in flight, so only the head is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

/// A fresh connection with `timeout` bounding its dial, its writes and each read.
pub(crate) fn dial(
    connector: &dyn StreamConnector,
    timeout: Duration,
) -> Result<Box<dyn ClientStream>, HttpError> {
    let stream = connector.connect(timeout).map_err(HttpError::Connect)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(HttpError::Connect)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(HttpError::Connect)?;
    Ok(stream)
}

/// Signs an outgoing HTTP/1.1 request head, returning headers to append (replacing any
/// existing header with the same ASCII case-insensitive name).
pub trait RequestSigner: Send + Sync {
    fn sign(
        &self,
        method: &str,
        target: &str,
        headers: &[(String, String)],
    ) -> io::Result<Vec<(String, String)>>;
}

/// Formats one HTTP/1.1 request into wire bytes, optionally applying `signer`.
pub(crate) fn format_request(
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
    keep_alive: bool,
    signer: Option<&dyn RequestSigner>,
) -> io::Result<Vec<u8>> {
    let connection = if keep_alive { "keep-alive" } else { "close" };
    let mut headers = Vec::with_capacity(extra.len() + 5);
    headers.push(("Host".to_string(), "forged".to_string()));
    headers.push((API_HEADER.to_string(), "1".to_string()));
    headers.push(("Connection".to_string(), connection.to_string()));
    for (name, value) in extra {
        headers.push(((*name).to_string(), (*value).to_string()));
    }
    if let Some(body) = body {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        headers.push(("Content-Length".to_string(), body.len().to_string()));
    }
    if let Some(signer) = signer {
        let signed = signer.sign(method, target, &headers)?;
        for (name, value) in signed {
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&name));
            headers.push((name, value));
        }
    }
    let mut head = format!("{method} {target} HTTP/1.1\r\n");
    for (name, value) in &headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    if let Some(body) = body {
        bytes.extend_from_slice(body);
    }
    Ok(bytes)
}

/// Writes one request. `keep_alive` asks the daemon to keep the connection for another.
#[cfg(test)]
pub(crate) fn write_request<W: std::io::Write + ?Sized>(
    stream: &mut W,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
    keep_alive: bool,
    signer: Option<&dyn RequestSigner>,
) -> io::Result<()> {
    let bytes = format_request(method, target, body, extra, keep_alive, signer)?;
    stream.write_all(&bytes)?;
    stream.flush()
}

/// Writes one request over a [`ClientStream`], applying its [`ClientStream::request_signer`].
pub(crate) fn write_request_stream(
    stream: &mut dyn ClientStream,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
    keep_alive: bool,
) -> io::Result<()> {
    let bytes = {
        let signer = stream.request_signer();
        format_request(method, target, body, extra, keep_alive, signer)?
    };
    stream.write_all(&bytes)?;
    stream.flush()
}

/// One request on its own connection to the Unix socket, and its whole answer.
pub fn request(
    socket: &Path,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<Response, HttpError> {
    request_with_headers(socket, method, target, body, &[], timeout)
}

/// One request with additional headers on its own connection to the Unix socket.
pub fn request_with_headers(
    socket: &Path,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
    timeout: Duration,
) -> Result<Response, HttpError> {
    request_via(
        &UnixStreamConnector::new(socket),
        method,
        target,
        body,
        extra,
        timeout,
    )
}

/// One request on its own connection through `connector`, and its whole answer.
pub fn request_via(
    connector: &dyn StreamConnector,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
    extra: &[(&str, &str)],
    timeout: Duration,
) -> Result<Response, HttpError> {
    let stream = dial(connector, timeout)?;
    let request = crate::pool::Request {
        method,
        target,
        body,
        extra,
    };
    crate::pool::exchange(stream, false, &request, false)
        .map(|(response, _)| response)
        .map_err(crate::pool::Attempt::into_error)
}

/// One request whose body is returned unread. `idle` bounds each read, so a silent stream
/// returns a timeout the caller answers with a fresh request.
pub fn stream(
    socket: &Path,
    target: &str,
    timeout: Duration,
    idle: Duration,
) -> Result<Streaming, HttpError> {
    stream_with_headers(socket, target, &[], timeout, idle)
}

/// One event stream request with additional headers whose body is returned unread.
pub fn stream_with_headers(
    socket: &Path,
    target: &str,
    extra: &[(&str, &str)],
    timeout: Duration,
    idle: Duration,
) -> Result<Streaming, HttpError> {
    stream_via(
        &UnixStreamConnector::new(socket),
        target,
        extra,
        timeout,
        idle,
    )
}

/// One event stream request on a fresh connection through `connector`: never a pooled one,
/// and `Connection: close`, so a long-lived stream neither waits on nor holds a unary
/// request's connection.
pub fn stream_via(
    connector: &dyn StreamConnector,
    target: &str,
    extra: &[(&str, &str)],
    timeout: Duration,
    idle: Duration,
) -> Result<Streaming, HttpError> {
    let mut stream = dial(connector, timeout)?;
    let mut headers = Vec::with_capacity(extra.len() + 1);
    headers.push(("Accept", "text/event-stream"));
    headers.extend_from_slice(extra);
    write_request_stream(&mut *stream, "GET", target, None, &headers, false)
        .map_err(HttpError::Lost)?;
    let interrupt = stream.interrupter().map_err(HttpError::Lost)?;
    let mut reader = BufReader::new(stream);
    let (status, headers) = read_response_head(&mut reader)?;
    reader
        .get_ref()
        .set_read_timeout(Some(idle))
        .map_err(HttpError::Lost)?;
    let body: Box<dyn BufRead + Send> = Box::new(BufReader::new(body_reader(reader, &headers)));
    Ok(Streaming {
        status,
        headers,
        body,
        interrupt,
    })
}

fn read_line<R: BufRead>(reader: &mut R) -> Result<String, HttpError> {
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take(16 << 10)
        .read_line(&mut line)
        .map_err(HttpError::Lost)?;
    if n == 0 {
        return Err(HttpError::Lost(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the connection closed before the answer",
        )));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// The status and headers of a response.
pub fn read_response_head<R: BufRead>(
    reader: &mut R,
) -> Result<(u16, Vec<(String, String)>), HttpError> {
    read_head(reader).map(|(_, status, headers)| (status, headers))
}

/// A response's version, status and headers.
pub(crate) type Head = (String, u16, Vec<(String, String)>);

/// The version, status and headers of a response.
pub(crate) fn read_head<R: BufRead>(reader: &mut R) -> Result<Head, HttpError> {
    let status_line = read_line(reader)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default().to_string();
    let status = parts.next().and_then(|s| s.parse::<u16>().ok());
    let (true, Some(status)) = (version.starts_with("HTTP/1."), status) else {
        return Err(HttpError::Malformed(format!("status line {status_line:?}")));
    };
    Ok((version, status, read_headers(reader)?))
}

/// Header lines up to the blank line.
pub fn read_headers<R: BufRead>(reader: &mut R) -> Result<Vec<(String, String)>, HttpError> {
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            return Ok(headers);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::Malformed(format!("header line {line:?}")));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
        if headers.len() > 100 {
            return Err(HttpError::Malformed("too many headers".into()));
        }
    }
}

/// The body as its framing headers describe it.
pub fn body_reader<R: BufRead + Send + 'static>(
    reader: R,
    headers: &[(String, String)],
) -> Box<dyn Read + Send> {
    if header(headers, "Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        return Box::new(Chunked::new(reader));
    }
    if let Some(length) = header(headers, "Content-Length").and_then(|v| v.parse::<u64>().ok()) {
        return Box::new(reader.take(length));
    }
    Box::new(reader)
}

/// The chunked transfer coding's decoder.
pub(crate) struct Chunked<R> {
    inner: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Chunked<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            left: 0,
            done: false,
        }
    }

    /// True once the last chunk and the trailers were read.
    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    fn size_line(&mut self) -> io::Result<u64> {
        let mut line = String::new();
        if self.inner.by_ref().take(1024).read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the chunked body ended early",
            ));
        }
        let size = line.trim_end_matches(['\r', '\n']);
        let size = size.split(';').next().unwrap_or_default().trim();
        u64::from_str_radix(size, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("chunk size {size:?}")))
    }

    fn crlf(&mut self) -> io::Result<()> {
        let mut line = String::new();
        self.inner.by_ref().take(16).read_line(&mut line)?;
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no CRLF after a chunk",
            ))
        }
    }
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            self.left = self.size_line()?;
            if self.left == 0 {
                self.done = true;
                // Trailers, then the blank line.
                loop {
                    let mut line = String::new();
                    if self.inner.read_line(&mut line)? == 0
                        || line.trim_end_matches(['\r', '\n']).is_empty()
                    {
                        return Ok(0);
                    }
                }
            }
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the chunked body ended early",
            ));
        }
        self.left -= n as u64;
        if self.left == 0 {
            self.crlf()?;
        }
        Ok(n)
    }
}

/// Percent-encodes a path segment or query value.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte))
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_bodies_decode() {
        let text = b"5\r\nhello\r\n7;ext=1\r\n, world\r\n0\r\nTrailer: x\r\n\r\n".to_vec();
        let headers = vec![("Transfer-Encoding".to_string(), "chunked".to_string())];
        let mut out = String::new();
        body_reader(io::Cursor::new(text), &headers)
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "hello, world");
    }

    #[test]
    fn a_truncated_chunk_is_an_error() {
        let headers = vec![("Transfer-Encoding".to_string(), "chunked".to_string())];
        let mut out = String::new();
        let result =
            body_reader(io::Cursor::new(b"a\r\nshort".to_vec()), &headers).read_to_string(&mut out);
        assert!(result.is_err());
    }

    #[test]
    fn escape_keeps_unreserved_characters() {
        assert_eq!(escape("dmn_01:4:4197+2"), "dmn_01%3A4%3A4197%2B2");
        assert_eq!(escape("phone-1.start~x"), "phone-1.start~x");
    }

    struct StubSigner;

    impl RequestSigner for StubSigner {
        fn sign(
            &self,
            method: &str,
            target: &str,
            headers: &[(String, String)],
        ) -> io::Result<Vec<(String, String)>> {
            let has_api = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(API_HEADER) && v == "1");
            assert!(has_api);
            Ok(vec![
                ("X-Sw-Client-Key-Id".to_string(), "p256:abc".to_string()),
                ("X-Signed-For".to_string(), format!("{method} {target}")),
            ])
        }
    }

    struct FailingSigner;

    impl RequestSigner for FailingSigner {
        fn sign(
            &self,
            _method: &str,
            _target: &str,
            _headers: &[(String, String)],
        ) -> io::Result<Vec<(String, String)>> {
            Err(io::Error::other("signer unavailable"))
        }
    }

    #[test]
    fn write_request_applies_signer_and_replaces_existing_headers() {
        let mut buf = Vec::new();
        write_request(
            &mut buf,
            "POST",
            "/v1/intents?x=1",
            Some(b"{\"ok\":true}"),
            &[("x-sw-client-key-id", "spoof")],
            true,
            Some(&StubSigner),
        )
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let (head, body) = wire.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "{\"ok\":true}");
        assert_eq!(
            head.to_ascii_lowercase()
                .matches("x-sw-client-key-id")
                .count(),
            1
        );
        assert!(wire.contains("X-Sw-Client-Key-Id: p256:abc\r\n"));
        assert!(wire.contains("X-Signed-For: POST /v1/intents?x=1\r\n"));
        assert!(!head.contains("spoof"));
    }

    #[test]
    fn write_request_propagates_signer_error_without_writing_bytes() {
        let mut buf = Vec::new();
        let err = write_request(
            &mut buf,
            "GET",
            "/v1/daemon",
            None,
            &[],
            false,
            Some(&FailingSigner),
        )
        .unwrap_err();
        assert!(err.to_string().contains("signer unavailable"));
        assert!(buf.is_empty());
    }
}
