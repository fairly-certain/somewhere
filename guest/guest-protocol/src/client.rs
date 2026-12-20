//! Host client for `sw-machined`'s chunked guest-control stream over its Unix socket
//! (`cli/internal/machined/guest_stream.go` and `cli/internal/guestcontrol/client.go`).
//!
//! Opens `POST /v1/machines/<id>/guest-control` (or `credential-control`), validates
//! `X-Sw-Runtime-Protocol: 1` and `Content-Type: application/vnd.somewhere.guest-control`,
//! then exchanges protocol v1 frames (`REQUEST`, `READY`, `INPUT`/`INPUT_END`, `OUTPUT`,
//! `ERROR_OUTPUT`, `EXIT`, `FAILURE`) over HTTP/1.1 chunked encoding.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::PROTOCOL_VERSION;
use crate::frame::{self, ERROR_OUTPUT, EXIT, FAILURE, INPUT, INPUT_END, OUTPUT, READY, REQUEST};
use crate::request::{Ready, Request, decode_exit_code, decode_ready, encode_request};

pub const RUNTIME_PROTOCOL_HEADER: &str = "X-Sw-Runtime-Protocol";
pub const RUNTIME_PROTOCOL_VERSION: &str = "1";
pub const GUEST_STREAM_TYPE: &str = "application/vnd.somewhere.guest-control";

/// Output of one executed guest command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub ready: Ready,
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

/// Why opening the guest stream or executing a command failed.
#[derive(Debug)]
pub enum ClientError {
    Timeout,
    Runtime { message: String },
    Protocol { message: String },
    Io(io::Error),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Timeout => f.write_str("guest command timed out"),
            ClientError::Runtime { message } => f.write_str(message),
            ClientError::Protocol { message } => f.write_str(message),
            ClientError::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(err: io::Error) -> Self {
        if matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            ClientError::Timeout
        } else {
            ClientError::Io(err)
        }
    }
}

/// Validates that `id` is a 32-digit lowercase hex runtime machine ID before placing it in
/// the HTTP request target.
pub(crate) fn valid_machine_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// HTTP/1.1 chunked writer that emits each write as one complete chunk, matching Go's
/// `runtimeChunkWriter`.
#[derive(Debug)]
pub struct ChunkedWriter<W: Write> {
    inner: W,
}

impl<W: Write> ChunkedWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub fn finish(&mut self) -> io::Result<()> {
        self.inner.write_all(b"0\r\n\r\n")?;
        self.inner.flush()
    }
}

impl<W: Write> Write for ChunkedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let header = format!("{:x}\r\n", buf.len());
        let mut wire = Vec::with_capacity(header.len() + buf.len() + 2);
        wire.extend_from_slice(header.as_bytes());
        wire.extend_from_slice(buf);
        wire.extend_from_slice(b"\r\n");
        self.inner.write_all(&wire)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const MAX_HTTP_HEADER_LINES: usize = 128;
const MAX_HTTP_TRAILER_LINES: usize = 64;

/// HTTP/1.1 chunked response body reader.
#[derive(Debug)]
pub struct ChunkedReader<R: BufRead> {
    inner: R,
    remaining: usize,
    eof: bool,
}

impl<R: BufRead> ChunkedReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            remaining: 0,
            eof: false,
        }
    }

    fn read_chunk_size(&mut self) -> io::Result<usize> {
        let mut line = String::new();
        let n = self.inner.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if !line.ends_with('\n') {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let hex = trimmed.split(';').next().unwrap_or(trimmed).trim();
        if hex.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty HTTP chunk size line",
            ));
        }
        usize::from_str_radix(hex, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP chunk size {trimmed:?}"),
            )
        })
    }

    fn read_trailers(&mut self) -> io::Result<()> {
        for _ in 0..=MAX_HTTP_TRAILER_LINES {
            let mut trailer = String::new();
            let n = self.inner.read_line(&mut trailer)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            if !trailer.ends_with('\n') {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let trimmed = trailer.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                return Ok(());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many HTTP chunked trailer lines",
        ))
    }
}

impl<R: BufRead> Read for ChunkedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let next = self.read_chunk_size()?;
            if next == 0 {
                self.read_trailers()?;
                self.eof = true;
                return Ok(0);
            }
            self.remaining = next;
        }
        let take = buf.len().min(self.remaining);
        let n = self.inner.read(&mut buf[..take])?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.remaining -= n;
        if self.remaining == 0 {
            let mut crlf = [0u8; 2];
            self.inner.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed HTTP chunk delimiter",
                ));
            }
        }
        Ok(n)
    }
}

/// Opens a duplex chunked guest-control stream to `sw-machined` at `socket` for
/// `machine_id`, then executes `request` with optional `stdin` and returns its captured
/// output capped at `output_cap` bytes per stream.
pub fn execute_via_runtime(
    socket: &Path,
    machine_id: &str,
    credentials: bool,
    mut request: Request,
    stdin: Option<Vec<u8>>,
    output_cap: usize,
    timeout: Duration,
) -> Result<ExecOutput, ClientError> {
    if !valid_machine_id(machine_id) {
        return Err(ClientError::Runtime {
            message: format!("invalid runtime machine ID {machine_id:?}"),
        });
    }
    let (stream, deadline) = connect_with_deadline(socket, timeout)?;

    let endpoint = if credentials {
        format!("/v1/machines/{machine_id}/credential-control")
    } else {
        format!("/v1/machines/{machine_id}/guest-control")
    };
    let mut writer_conn = stream.try_clone()?;
    let shutdown_conn = stream.try_clone()?;
    write!(
        writer_conn,
        "POST {endpoint} HTTP/1.1\r\nHost: forge\r\nContent-Type: {GUEST_STREAM_TYPE}\r\n{RUNTIME_PROTOCOL_HEADER}: {RUNTIME_PROTOCOL_VERSION}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    writer_conn.flush()?;

    let mut reader = BufReader::new(stream);
    let head = read_http_response_head(&mut reader)?;
    if head.protocol.as_deref() != Some(RUNTIME_PROTOCOL_VERSION) {
        return Err(ClientError::Protocol {
            message: "guest stream runtime protocol differs".into(),
        });
    }
    if head.status != 200 {
        let text = read_http_error_body(&mut reader, &head, &writer_conn);
        return Err(ClientError::Runtime {
            message: if text.is_empty() {
                format!("guest stream returned HTTP {}", head.status)
            } else {
                format!("host runtime HTTP {}: {text}", head.status)
            },
        });
    }
    if head.content_type.as_deref() != Some(GUEST_STREAM_TYPE) {
        return Err(ClientError::Protocol {
            message: "unexpected guest stream content type".into(),
        });
    }

    let op_wait = remaining(deadline)?;
    reader.get_ref().set_read_timeout(Some(op_wait))?;
    writer_conn.set_write_timeout(Some(op_wait))?;

    request.protocol = PROTOCOL_VERSION;
    let mut chunk_writer = ChunkedWriter::new(writer_conn);
    frame::write_frame(&mut chunk_writer, REQUEST, &encode_request(&request))?;
    chunk_writer.flush()?;

    if head.is_chunked {
        let mut chunk_reader = ChunkedReader::new(reader);
        execute_frames(
            &mut chunk_reader,
            chunk_writer,
            shutdown_conn,
            &request.method,
            stdin,
            output_cap,
        )
    } else {
        execute_frames(
            &mut reader,
            chunk_writer,
            shutdown_conn,
            &request.method,
            stdin,
            output_cap,
        )
    }
}

fn execute_frames<R: Read, W: Write + Send>(
    reader: &mut R,
    mut writer: ChunkedWriter<W>,
    shutdown_conn: UnixStream,
    method: &str,
    stdin: Option<Vec<u8>>,
    output_cap: usize,
) -> Result<ExecOutput, ClientError> {
    let (kind, data) = frame::read_frame(reader)?;
    if kind == FAILURE {
        return Err(ClientError::Runtime {
            message: format!("guest control: {}", String::from_utf8_lossy(&data)),
        });
    }
    let ready = if kind == READY {
        decode_ready(&data).filter(|r| {
            r.protocol == PROTOCOL_VERSION && !r.boot_id.is_empty() && !r.version.is_empty()
        })
    } else {
        None
    }
    .ok_or_else(|| ClientError::Protocol {
        message: "guest control readiness or protocol mismatch".into(),
    })?;

    if method == "ping" {
        let _ = shutdown_conn.shutdown(Shutdown::Both);
        return Ok(ExecOutput {
            ready,
            status: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
        });
    }

    // Stream stdin on a dedicated thread so large stdin and stdout never deadlock each other.
    // Keep the chunked HTTP request body open after INPUT_END (matching Go's client.go and
    // guestcontrol.Proxy, which closes both sides as soon as request.Body hits EOF).
    std::thread::scope(|scope| {
        let input_thread = scope.spawn(move || -> io::Result<ChunkedWriter<W>> {
            if let Some(bytes) = stdin
                && !bytes.is_empty()
            {
                frame::stream_frames(&mut writer, INPUT, &bytes)?;
            }
            frame::write_frame(&mut writer, INPUT_END, &[])?;
            writer.flush()?;
            Ok(writer)
        });

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        let outcome = loop {
            let (kind, data) = match frame::read_frame(reader) {
                Ok(pair) => pair,
                Err(err) => break Err(ClientError::from(err)),
            };
            match kind {
                OUTPUT => append_capped(&mut stdout, &data, output_cap, &mut truncated),
                ERROR_OUTPUT => append_capped(&mut stderr, &data, output_cap, &mut truncated),
                EXIT => {
                    let Some(code) = decode_exit_code(&data) else {
                        break Err(ClientError::Protocol {
                            message: "invalid guest exit status".into(),
                        });
                    };
                    break Ok(ExecOutput {
                        ready,
                        status: code,
                        stdout,
                        stderr,
                        truncated,
                    });
                }
                FAILURE => {
                    break Err(ClientError::Runtime {
                        message: format!("guest control: {}", String::from_utf8_lossy(&data)),
                    });
                }
                _ => {
                    break Err(ClientError::Protocol {
                        message: "unexpected guest control frame".into(),
                    });
                }
            }
        };

        // Unblock any stalled stdin write if the guest exited or failed before draining stdin.
        let _ = shutdown_conn.shutdown(Shutdown::Both);
        let _ = input_thread.join();
        outcome
    })
}

fn append_capped(target: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    let room = cap.saturating_sub(target.len());
    if chunk.len() > room {
        target.extend_from_slice(&chunk[..room]);
        *truncated = true;
    } else {
        target.extend_from_slice(chunk);
    }
}

pub(crate) fn connect_with_deadline(
    socket: &Path,
    timeout: Duration,
) -> Result<(UnixStream, Instant), ClientError> {
    let deadline = monotonic_now() + timeout;
    let stream = UnixStream::connect(socket)?;
    let handshake_wait = remaining(deadline)?.min(Duration::from_secs(5));
    stream.set_read_timeout(Some(handshake_wait))?;
    stream.set_write_timeout(Some(handshake_wait))?;
    Ok((stream, deadline))
}

fn monotonic_now() -> Instant {
    #[expect(
        clippy::disallowed_methods,
        reason = "home(time): the guest-control client bounds socket I/O on the monotonic clock"
    )]
    Instant::now()
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    deadline
        .checked_duration_since(monotonic_now())
        .filter(|d| !d.is_zero())
        .ok_or(ClientError::Timeout)
}

/// Parsed HTTP/1.1 response status and framing headers from the runtime socket.
pub(crate) struct HttpResponseHead {
    pub(crate) status: u16,
    pub(crate) protocol: Option<String>,
    pub(crate) content_type: Option<String>,
    pub(crate) is_chunked: bool,
    pub(crate) content_length: Option<u64>,
}

pub(crate) fn read_http_response_head<R: BufRead>(
    reader: &mut R,
) -> Result<HttpResponseHead, ClientError> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(ClientError::Protocol {
            message: "empty HTTP response from runtime".into(),
        });
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ClientError::Protocol {
            message: format!("malformed runtime status line: {}", status_line.trim()),
        })?;
    let mut protocol = None;
    let mut content_type = None;
    let mut is_chunked = false;
    let mut content_length = None;
    let mut terminated = false;
    for _ in 0..=MAX_HTTP_HEADER_LINES {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(ClientError::Protocol {
                message: "truncated HTTP response headers from runtime".into(),
            });
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            terminated = true;
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case(RUNTIME_PROTOCOL_HEADER) {
                protocol = Some(val.to_owned());
            } else if name.eq_ignore_ascii_case("Content-Type") {
                content_type = Some(val.to_owned());
            } else if name.eq_ignore_ascii_case("Transfer-Encoding")
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("Content-Length") {
                content_length = val.parse::<u64>().ok();
            }
        }
    }
    if !terminated {
        return Err(ClientError::Protocol {
            message: "HTTP response headers exceeded maximum line count".into(),
        });
    }
    Ok(HttpResponseHead {
        status,
        protocol,
        content_type,
        is_chunked,
        content_length,
    })
}

/// Reads a bounded non-200 HTTP error body without waiting for server EOF when framing
/// (`Content-Length` or `Transfer-Encoding: chunked`) already bounds it. On unframed bodies,
/// shuts down the request write half first so an HTTP/1.1 server waiting for the chunked
/// request body does not stall until the handshake timeout.
pub(crate) fn read_http_error_body<R: BufRead>(
    reader: &mut R,
    head: &HttpResponseHead,
    writer: &UnixStream,
) -> String {
    let mut body = Vec::new();
    if head.is_chunked {
        let chunked = ChunkedReader::new(reader);
        let _ = chunked.take(8192).read_to_end(&mut body);
    } else if let Some(len) = head.content_length {
        let _ = reader.by_ref().take(len.min(8192)).read_to_end(&mut body);
    } else {
        let _ = writer.shutdown(Shutdown::Write);
        let _ = reader.by_ref().take(8192).read_to_end(&mut body);
    }
    String::from_utf8_lossy(&body).trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::{Decoded, decode_request};
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;

    #[test]
    fn executes_command_with_stdin_over_chunked_runtime_unix_socket() {
        let id = "face0000000000000000000000000078";
        let sock = std::env::temp_dir().join(format!("fgp-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let mut writer_conn = conn.try_clone().unwrap();
            let mut reader = BufReader::new(conn);

            // Read HTTP request head.
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            assert!(
                req_line.starts_with(&format!("POST /v1/machines/{id}/guest-control HTTP/1.1")),
                "{req_line}"
            );
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line == "\n" || line.is_empty() {
                    break;
                }
            }

            // Send HTTP 200 chunked guest-control response head.
            write!(
                writer_conn,
                "HTTP/1.1 200 OK\r\n{RUNTIME_PROTOCOL_HEADER}: 1\r\nContent-Type: {GUEST_STREAM_TYPE}\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .unwrap();
            writer_conn.flush().unwrap();

            let mut chunk_reader = ChunkedReader::new(reader);
            let mut chunk_writer = ChunkedWriter::new(writer_conn);

            let (kind, payload) = frame::read_frame(&mut chunk_reader).unwrap();
            assert_eq!(kind, REQUEST);
            let Decoded::Request(req) = decode_request(&payload) else {
                panic!("bad request");
            };
            assert_eq!(req.argv, vec!["cat"]);

            frame::write_frame(
                &mut chunk_writer,
                READY,
                br#"{"protocol":1,"boot_id":"boot-9","version":"rust-test"}"#,
            )
            .unwrap();
            chunk_writer.flush().unwrap();

            let mut echoed = Vec::new();
            loop {
                let (k, d) = frame::read_frame(&mut chunk_reader).unwrap();
                match k {
                    INPUT => echoed.extend_from_slice(&d),
                    INPUT_END => break,
                    other => panic!("unexpected frame {other}"),
                }
            }
            frame::write_frame(&mut chunk_writer, OUTPUT, &echoed).unwrap();
            frame::write_frame(&mut chunk_writer, ERROR_OUTPUT, b"warn\n").unwrap();
            frame::write_frame(&mut chunk_writer, EXIT, b"7").unwrap();
            // The client may close the socket as soon as it reads EXIT before the trailing chunk lands.
            if let Err(err) = chunk_writer.finish() {
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe,
                    "unexpected finish error: {err}"
                );
            }
        });

        let mut env = BTreeMap::new();
        env.insert("SOMEWHERE_MACHINE".into(), "int-7961".into());
        let req = Request {
            method: "exec".into(),
            user: "dev".into(),
            argv: vec!["cat".into()],
            directory: "/home/dev".into(),
            environment: Some(env),
            public_env: vec!["SOMEWHERE_MACHINE".into()],
            ..Request::default()
        };
        let out = execute_via_runtime(
            &sock,
            id,
            false,
            req,
            Some(b"hello guest".to_vec()),
            1024,
            Duration::from_secs(5),
        )
        .unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);

        assert_eq!(out.ready.boot_id, "boot-9");
        assert_eq!(out.status, 7);
        assert_eq!(out.stdout, b"hello guest");
        assert_eq!(out.stderr, b"warn\n");
        assert!(!out.truncated);
    }

    #[test]
    fn http_head_and_chunked_reader_reject_malformed_framing() {
        // Truncated headers without blank terminator line must fail.
        let mut trunc = std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n");
        assert!(read_http_response_head(&mut trunc).is_err());

        // Substring "unchunked" is not the "chunked" transfer-coding token.
        let mut non_chunked =
            std::io::Cursor::new(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: unchunked\r\n\r\n");
        let head = read_http_response_head(&mut non_chunked).unwrap();
        assert_eq!(head.status, 200);
        assert!(!head.is_chunked);

        // Bad chunk delimiter (not CRLF) must fail.
        let mut bad_delim = ChunkedReader::new(std::io::Cursor::new(b"3\r\nabcXX0\r\n\r\n"));
        let mut buf = Vec::new();
        assert!(bad_delim.read_to_end(&mut buf).is_err());

        // Multi-line trailers consume through the terminating empty line.
        let mut trailers = ChunkedReader::new(std::io::Cursor::new(
            b"3\r\nabc\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n",
        ));
        let mut ok_buf = Vec::new();
        trailers.read_to_end(&mut ok_buf).unwrap();
        assert_eq!(ok_buf, b"abc");

        // Truncated trailer section without empty terminator fails.
        let mut trunc_trailer = ChunkedReader::new(std::io::Cursor::new(b"0\r\nX-One: 1\r\n"));
        let mut err_buf = Vec::new();
        assert!(trunc_trailer.read_to_end(&mut err_buf).is_err());
    }
}
