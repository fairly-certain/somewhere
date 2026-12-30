//! HTTP/1.1 keep-alive for a session's unary requests.
//!
//! A unary request asks for `Connection: keep-alive`. Its connection goes back to the
//! session's pool only when the answer allows another request on it: HTTP/1.1, no
//! `Connection: close`, a body framed by `Content-Length` or chunked coding and read to its
//! end, and nothing unread after it. A body delimited by the end of the stream never goes back.
//!
//! What a lost answer means stays exact:
//!
//!   - Only `GET` and `HEAD` take a pooled connection. When a pooled connection proves stale
//!     before any answer byte (the write fails, or the first read finds the end of stream or
//!     a reset), the pool is emptied and the request goes once more on a fresh connection:
//!     both methods are safe to repeat.
//!   - Every other method (`POST /v1/intents` above all) always dials a fresh connection. A
//!     dial that fails is [`HttpError::Connect`]: nothing was sent, `NotSubmitted`. Any
//!     failure after the dial is [`HttpError::Lost`]: the request may have arrived,
//!     `UnknownAcceptance`. Such a request is never sent twice by this module.
//!
//! Event streams never use the pool: see [`crate::http::stream_via`].

use std::io::{self, BufRead, BufReader, Read};
use std::sync::Mutex;
use std::time::Duration;

use crate::http::{self, Chunked, HttpError, MAX_BODY, Response};
use crate::transport::{ClientStream, StreamConnector};

/// The most idle connections a session keeps.
const MAX_IDLE: usize = 4;

/// One unary request.
pub(crate) struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub body: Option<&'a [u8]>,
    pub extra: &'a [(&'a str, &'a str)],
}

/// How one attempt failed.
pub(crate) enum Attempt {
    /// A pooled connection was found closed before any answer byte: a `GET` goes again.
    Stale(io::Error),
    Failed(HttpError),
}

impl Attempt {
    pub(crate) fn into_error(self) -> HttpError {
        match self {
            Attempt::Stale(e) => HttpError::Lost(e),
            Attempt::Failed(e) => e,
        }
    }
}

/// A session's idle connections.
#[derive(Default)]
pub(crate) struct Pool {
    idle: Mutex<Vec<Box<dyn ClientStream>>>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("idle", &self.len()).finish()
    }
}

impl Pool {
    fn idle(&self) -> std::sync::MutexGuard<'_, Vec<Box<dyn ClientStream>>> {
        self.idle.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn len(&self) -> usize {
        self.idle().len()
    }

    /// The most recently used idle connection that is still alive.
    fn take(&self) -> Option<Box<dyn ClientStream>> {
        loop {
            let mut stream = self.idle().pop()?;
            if stream.idle_alive() {
                return Some(stream);
            }
        }
    }

    fn put(&self, stream: Box<dyn ClientStream>) {
        let mut idle = self.idle();
        if idle.len() < MAX_IDLE {
            idle.push(stream);
        }
    }

    pub(crate) fn clear(&self) {
        self.idle().clear();
    }
}

/// One unary request on the session's pool, by the rules in the module's comment.
pub(crate) fn unary(
    connector: &dyn StreamConnector,
    pool: &Pool,
    timeout: Duration,
    request: &Request<'_>,
) -> Result<Response, HttpError> {
    if matches!(request.method, "GET" | "HEAD")
        && let Some(stream) = pool.take()
    {
        match exchange(stream, true, request, true) {
            Ok((response, back)) => return Ok(returned(pool, response, back)),
            Err(Attempt::Failed(e)) => return Err(e),
            Err(Attempt::Stale(e)) => {
                // The daemon closed its idle connections, as after a restart: drop them all.
                tracing::debug!(error = %e, target = request.target, "a pooled connection was stale; dialing afresh");
                pool.clear();
            }
        }
    }
    let stream = http::dial(connector, timeout)?;
    match exchange(stream, false, request, true) {
        Ok((response, back)) => Ok(returned(pool, response, back)),
        Err(attempt) => Err(attempt.into_error()),
    }
}

fn returned(pool: &Pool, response: Response, back: Option<Box<dyn ClientStream>>) -> Response {
    if let Some(stream) = back {
        pool.put(stream);
    }
    response
}

/// Sends `request` on `stream` and reads its whole answer. It returns the connection too
/// when `keep_alive` asked for it and the answer allows another request on it.
pub(crate) fn exchange(
    mut stream: Box<dyn ClientStream>,
    pooled: bool,
    request: &Request<'_>,
    keep_alive: bool,
) -> Result<(Response, Option<Box<dyn ClientStream>>), Attempt> {
    let lost = |e: io::Error| {
        if pooled && stale(&e) {
            Attempt::Stale(e)
        } else {
            Attempt::Failed(HttpError::Lost(e))
        }
    };
    let Request {
        method,
        target,
        body,
        extra,
    } = *request;
    if let Err(e) =
        http::write_request_stream(&mut *stream, method, target, body, extra, keep_alive)
    {
        // A write to a pooled connection fails when its peer is gone; it is stale whatever
        // the error, and only a GET or HEAD is ever written to one.
        return Err(if pooled {
            Attempt::Stale(e)
        } else {
            Attempt::Failed(HttpError::Lost(e))
        });
    }
    let mut reader = BufReader::new(stream);
    if first_byte(&mut reader).map_err(lost)? {
        return Err(lost(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the connection closed before the answer",
        )));
    }
    let (version, status, headers) = http::read_head(&mut reader).map_err(Attempt::Failed)?;
    let (body, framed) = read_body(&mut reader, method, status, &headers)?;
    let reusable = keep_alive
        && framed
        && version == "HTTP/1.1"
        && !closes(&headers)
        && reader.buffer().is_empty();
    let response = Response {
        status,
        headers,
        body,
    };
    Ok((response, reusable.then(|| reader.into_inner())))
}

/// Waits for the answer's first byte; true when the stream ended before it.
fn first_byte(reader: &mut BufReader<Box<dyn ClientStream>>) -> io::Result<bool> {
    loop {
        match reader.fill_buf() {
            Ok(buf) => return Ok(buf.is_empty()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// The errors a connection the peer closed while idle answers with.
fn stale(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

/// True when the answer's `Connection` header names `close`.
fn closes(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, v)| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

/// The body, and whether its framing was read cleanly to its end.
fn read_body(
    reader: &mut BufReader<Box<dyn ClientStream>>,
    method: &str,
    status: u16,
    headers: &[(String, String)],
) -> Result<(Vec<u8>, bool), Attempt> {
    let lost = |e| Attempt::Failed(HttpError::Lost(e));
    let too_large =
        || Attempt::Failed(HttpError::Malformed("the body is larger than 8 MiB".into()));
    let mut body = Vec::new();
    if method == "HEAD" || (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok((body, true));
    }
    let chunked = http::header(headers, "Transfer-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    if chunked {
        let mut decoder = Chunked::new(&mut *reader);
        (&mut decoder)
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(lost)?;
        if body.len() as u64 > MAX_BODY {
            return Err(too_large());
        }
        return Ok((body, decoder.is_done()));
    }
    if let Some(length) =
        http::header(headers, "Content-Length").and_then(|v| v.parse::<u64>().ok())
    {
        if length > MAX_BODY {
            return Err(too_large());
        }
        reader
            .by_ref()
            .take(length)
            .read_to_end(&mut body)
            .map_err(lost)?;
        let framed = body.len() as u64 == length;
        return Ok((body, framed));
    }
    reader
        .by_ref()
        .take(MAX_BODY + 1)
        .read_to_end(&mut body)
        .map_err(lost)?;
    if body.len() as u64 > MAX_BODY {
        return Err(too_large());
    }
    Ok((body, false))
}
