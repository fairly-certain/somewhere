//! Plain HTTP/1.1 GET transport for `sw-testconn` probes.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sw_tools_core::time::monotonic_elapsed;

/// Maximum response body bytes read by the connector.
pub const BODY_LIMIT: usize = 1 << 20;

/// Response returned by a [`Transport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body bytes (truncated to [`BODY_LIMIT`]).
    pub body: Vec<u8>,
}

/// Request handed to a [`Transport`].
#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    /// Destination URL.
    pub url: &'a str,
    /// Extra request headers.
    pub headers: Vec<(&'a str, &'a str)>,
    /// Allowed URLs from the bundle manifest for redirect validation.
    pub permitted: &'a [String],
    /// Cooperative cancellation flag.
    pub cancelled: &'a AtomicBool,
    /// Optional remaining timeout before the invocation deadline.
    pub timeout: Option<Duration>,
}

/// Pluggable HTTP GET transport for testability.
pub trait Transport: Send + Sync {
    /// Performs a single HTTP GET (following permitted redirects only).
    fn get(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String>;
}

/// Default plain HTTP/1.1 GET transport backed by `std::net::TcpStream`.
#[derive(Debug, Default)]
pub struct HttpTransport;

impl Transport for HttpTransport {
    fn get(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
        let total_timeout = req.timeout.unwrap_or(Duration::from_secs(10));
        let started = monotonic_elapsed();
        let remaining = || -> Result<Duration, String> {
            let elapsed = monotonic_elapsed().saturating_sub(started);
            total_timeout
                .checked_sub(elapsed)
                .filter(|d| !d.is_zero())
                .ok_or_else(|| "context deadline exceeded".to_owned())
        };

        let mut current = req.url.to_owned();
        for _ in 0..10 {
            if req.cancelled.load(Ordering::Acquire) {
                return Err("cancelled".to_owned());
            }
            let timeout = remaining()?;
            let (host, port, addr, path) = parse_http_url(&current)?;
            let mut addrs = addr
                .to_socket_addrs()
                .map_err(|e| format!("resolve {addr}: {e}"))?;
            let sock = addrs
                .next()
                .ok_or_else(|| format!("resolve {addr}: no addresses"))?;
            let mut stream = TcpStream::connect_timeout(&sock, timeout)
                .map_err(|e| format!("connect {addr}: {e}"))?;
            let io_timeout = remaining()?;
            let _ = stream.set_read_timeout(Some(io_timeout));
            let _ = stream.set_write_timeout(Some(io_timeout));

            let mut raw_req = format!("GET {path} HTTP/1.1\r\nHost: {host}");
            if port != 80 {
                raw_req.push_str(&format!(":{port}"));
            }
            raw_req.push_str("\r\nConnection: close\r\n");
            for (k, v) in &req.headers {
                raw_req.push_str(&format!("{k}: {v}\r\n"));
            }
            raw_req.push_str("\r\n");
            stream
                .write_all(raw_req.as_bytes())
                .map_err(|e| format!("write request: {e}"))?;
            stream.flush().map_err(|e| format!("flush request: {e}"))?;

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            let n = reader
                .read_line(&mut status_line)
                .map_err(|e| format!("read status: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF reading status line".to_owned());
            }
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("malformed status line: {status_line:?}"))?;

            let headers = read_headers(&mut reader)?;
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(loc) = headers.location
            {
                if !req.permitted.iter().any(|u| u == &loc) {
                    return Err(format!(
                        "a redirect to {loc}, which the manifest does not permit"
                    ));
                }
                current = loc;
                continue;
            }
            let body = if headers.is_chunked {
                read_chunked_body(&mut reader, BODY_LIMIT)?
            } else if let Some(expected) = headers.content_length {
                read_fixed_body(&mut reader, expected, BODY_LIMIT)?
            } else {
                let mut buf = Vec::new();
                reader
                    .take(BODY_LIMIT as u64)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("reading the body failed: {e}"))?;
                buf
            };
            return Ok(HttpResponse { status, body });
        }
        Err("too many redirects".to_owned())
    }
}

struct ResponseHeaders {
    location: Option<String>,
    is_chunked: bool,
    content_length: Option<u64>,
}

fn read_headers<R: BufRead>(reader: &mut R) -> Result<ResponseHeaders, String> {
    let mut location = None;
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading headers".to_owned());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        let value = val.trim();
        if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value
                .parse::<u64>()
                .map_err(|_| format!("malformed Content-Length: {value:?}"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(format!("conflicting Content-Length: {prev} vs {parsed}"));
            }
            content_length = Some(parsed);
        }
    }
    Ok(ResponseHeaders {
        location,
        is_chunked,
        content_length,
    })
}

fn read_fixed_body<R: BufRead>(
    reader: &mut R,
    expected: u64,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let to_read = expected.min(limit as u64);
    let mut body = Vec::new();
    reader
        .take(to_read)
        .read_to_end(&mut body)
        .map_err(|e| format!("reading the body failed: {e}"))?;
    if (body.len() as u64) < to_read {
        return Err(format!(
            "truncated response body: expected {expected} bytes, got {}",
            body.len()
        ));
    }
    Ok(body)
}

fn read_chunked_body<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("reading chunk size failed: {e}"))?;
        if n == 0 || !size_line.ends_with('\n') {
            return Err("truncated chunked body: unexpected EOF reading chunk size".to_owned());
        }
        let trimmed = size_line.trim_end_matches('\n').trim_end_matches('\r');
        let hex = trimmed.split(';').next().unwrap_or("").trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("malformed chunk size: {trimmed:?}"));
        }
        let chunk_len =
            usize::from_str_radix(hex, 16).map_err(|_| format!("invalid chunk size: {hex:?}"))?;
        if chunk_len == 0 {
            loop {
                let mut trailer = String::new();
                let tn = reader
                    .read_line(&mut trailer)
                    .map_err(|e| format!("reading chunk trailer failed: {e}"))?;
                if tn == 0 || !trailer.ends_with('\n') {
                    return Err("truncated chunked body: missing terminating CRLF".to_owned());
                }
                if trailer
                    .trim_end_matches('\n')
                    .trim_end_matches('\r')
                    .is_empty()
                {
                    return Ok(body);
                }
            }
        }
        let room = limit.saturating_sub(body.len());
        let take = chunk_len.min(room);
        let start = body.len();
        body.resize(start + take, 0);
        reader
            .read_exact(&mut body[start..start + take])
            .map_err(|e| format!("truncated chunked body: {e}"))?;
        if body.len() >= limit {
            return Ok(body);
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("truncated chunked body terminator: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed chunked body: missing CRLF after chunk".to_owned());
        }
    }
}

fn parse_http_url(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || authority.starts_with('[') => {
            let parsed = p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?;
            (h.to_owned(), parsed)
        }
        _ => (authority.to_owned(), 80),
    };
    let addr = format!("{host}:{port}");
    Ok((host, port, addr, path))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    fn serve_once(raw_response: &'static [u8]) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(raw_response);
            let _ = stream.flush();
        });
        (format!("http://{addr}/probe"), handle)
    }

    fn run_get(url: &str) -> Result<HttpResponse, String> {
        let cancelled = AtomicBool::new(false);
        let permitted = vec![url.to_owned()];
        let req = HttpRequest {
            url,
            headers: Vec::new(),
            permitted: &permitted,
            cancelled: &cancelled,
            timeout: Some(Duration::from_secs(5)),
        };
        HttpTransport.get(&req)
    }

    #[test]
    fn chunked_response_is_decoded_without_framing() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let (url, handle) = serve_once(raw);
        let resp = run_get(&url).expect("chunked ok");
        handle.join().expect("join");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }

    #[test]
    fn truncated_chunked_response_errors() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let (url, handle) = serve_once(raw);
        let err = run_get(&url).expect_err("truncated chunked must fail");
        handle.join().expect("join");
        assert!(err.contains("truncated"), "unexpected error: {err}");
    }

    #[test]
    fn prematurely_closed_content_length_errors() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        let (url, handle) = serve_once(raw);
        let err = run_get(&url).expect_err("truncated body must fail");
        handle.join().expect("join");
        assert!(err.contains("truncated"), "unexpected error: {err}");
    }

    #[test]
    fn complete_content_length_succeeds() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world";
        let (url, handle) = serve_once(raw);
        let resp = run_get(&url).expect("content-length ok");
        handle.join().expect("join");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }
}
