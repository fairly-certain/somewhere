//! HTTP/1.1 chunked duplex stream adapter and Unix-stream bridge for `sw-machined`
//! guest control (`POST /v1/machines/{id}/{guest,credential}-control`) and direct
//! Firecracker vsock connections.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use sw_machined_core::client::Client;
use sw_machined_core::error::ApiError;
use sw_machined_core::protocol::{MAX_MESSAGE_SIZE, PROTOCOL_HEADER, PROTOCOL_VERSION};
use sw_machined_guest::{GUEST_STREAM_CONTENT_TYPE, dial_firecracker_vsock};
use zeroize::Zeroizing;

const BRIDGE_CHUNK_BYTES: usize = 32 << 10;

/// Connection target for guest-control RPCs and file transfers.
pub(crate) enum GuestTarget<'a> {
    Vsock {
        path: &'a Path,
        port: u32,
    },
    Daemon {
        socket: &'a str,
        machine_id: &'a str,
        credentials: bool,
    },
}

/// Chunked HTTP/1.1 request writer paired with a streaming response reader over
/// a Unix socket opened by [`Client::open_duplex_stream`].
pub(crate) struct ChunkedDuplexStream {
    reader: ChunkedResponseReader,
    writer: ChunkedWriter,
}

impl ChunkedDuplexStream {
    pub(crate) fn open(socket: &str, endpoint: &str) -> Result<Self> {
        let stream = Client::new(socket).open_duplex_stream(endpoint, GUEST_STREAM_CONTENT_TYPE)?;
        let write_stream = stream.try_clone()?;
        Ok(Self {
            reader: ChunkedResponseReader::new(stream),
            writer: ChunkedWriter::new(write_stream),
        })
    }

    pub(crate) fn split(self) -> (ChunkedResponseReader, ChunkedWriter) {
        (self.reader, self.writer)
    }
}

impl Read for ChunkedDuplexStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

impl Write for ChunkedDuplexStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub(crate) struct ChunkedWriter {
    stream: UnixStream,
    finished: bool,
}

impl ChunkedWriter {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    pub(crate) fn finish(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.stream.write_all(b"0\r\n\r\n")?;
        self.stream.flush()?;
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }
}

impl Write for ChunkedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "chunked stream already finished",
            ));
        }
        let header = format!("{:x}\r\n", buf.len());
        self.stream.write_all(header.as_bytes())?;
        self.stream.write_all(buf)?;
        self.stream.write_all(b"\r\n")?;
        self.stream.flush()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

enum BodyMode {
    UnreadHeaders,
    Chunked { remaining: usize, done: bool },
    Fixed { remaining: usize },
    UntilEof,
}

pub(crate) struct ChunkedResponseReader {
    reader: BufReader<UnixStream>,
    mode: BodyMode,
}

impl ChunkedResponseReader {
    fn new(stream: UnixStream) -> Self {
        Self {
            reader: BufReader::new(stream),
            mode: BodyMode::UnreadHeaders,
        }
    }

    fn ensure_headers(&mut self) -> io::Result<()> {
        if !matches!(self.mode, BodyMode::UnreadHeaders) {
            return Ok(());
        }
        let mut status_line = String::new();
        if read_header_line(&mut self.reader, &mut status_line, 8192)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty HTTP response from runtime guest stream",
            ));
        }
        let status = parse_status_code(&status_line)?;
        let mut proto: Option<String> = None;
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut header_count = 0usize;

        loop {
            let mut line = String::new();
            let n = read_header_line(&mut self.reader, &mut line, 16 * 1024)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading runtime stream response headers",
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > 128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many response headers",
                ));
            }
            let Some((name, val)) = trimmed.split_once(':') else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("malformed response header: {trimmed}"),
                ));
            };
            let (name, val) = (name.trim(), val.trim());
            if name.eq_ignore_ascii_case(PROTOCOL_HEADER) {
                proto = Some(val.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(val.parse::<usize>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid Content-Length header: {val}"),
                    )
                })?);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val
                    .split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }

        let expected = PROTOCOL_VERSION.to_string();
        if proto.as_deref() != Some(expected.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host runtime protocol mismatch, install compatible CLI and runtime versions",
            ));
        }
        self.mode = if chunked {
            BodyMode::Chunked {
                remaining: 0,
                done: false,
            }
        } else if let Some(len) = content_length {
            BodyMode::Fixed { remaining: len }
        } else {
            BodyMode::UntilEof
        };

        if status != 200 {
            let mut body = Vec::new();
            self.by_ref()
                .take((MAX_MESSAGE_SIZE as u64).saturating_add(1))
                .read_to_end(&mut body)?;
            let detail = serde_json::from_slice::<ApiError>(&body)
                .map(|e| format!("{}: {}", e.code, e.message))
                .unwrap_or_else(|_| String::from_utf8_lossy(&body).trim().to_owned());
            return Err(io::Error::other(format!(
                "host runtime returned HTTP {status}: {detail}"
            )));
        }
        Ok(())
    }
}

impl Read for ChunkedResponseReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.ensure_headers()?;
        match &mut self.mode {
            BodyMode::UnreadHeaders => Ok(0),
            BodyMode::UntilEof => self.reader.read(buf),
            BodyMode::Fixed { remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let max = buf.len().min(*remaining);
                let n = self.reader.read(&mut buf[..max])?;
                *remaining -= n;
                Ok(n)
            }
            BodyMode::Chunked { remaining, done } => {
                if *done {
                    return Ok(0);
                }
                if *remaining == 0 {
                    let mut size_line = String::new();
                    if read_header_line(&mut self.reader, &mut size_line, 1024)? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading HTTP chunk size",
                        ));
                    }
                    let token = size_line
                        .trim_end_matches(['\r', '\n'])
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim();
                    let chunk_len = usize::from_str_radix(token, 16).map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid HTTP chunk size: {token}"),
                        )
                    })?;
                    if chunk_len == 0 {
                        loop {
                            let mut trailer = String::new();
                            let t = read_header_line(&mut self.reader, &mut trailer, 4096)?;
                            if t == 0 || trailer.trim_end_matches(['\r', '\n']).is_empty() {
                                break;
                            }
                        }
                        *done = true;
                        return Ok(0);
                    }
                    *remaining = chunk_len;
                }
                let max = buf.len().min(*remaining);
                let n = self.reader.read(&mut buf[..max])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF inside HTTP chunk body",
                    ));
                }
                *remaining -= n;
                if *remaining == 0 {
                    let mut crlf = [0u8; 2];
                    self.reader.read_exact(&mut crlf)?;
                    if crlf != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed HTTP chunk terminator",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

fn parse_status_code(line: &str) -> io::Result<u16> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HTTP version in status line: {trimmed}"),
        ));
    }
    let code = parts.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing HTTP status code: {trimmed}"),
        )
    })?;
    code.parse::<u16>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status code: {code}"),
        )
    })
}

fn read_header_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    limit: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let mut chunk = Vec::new();
        let bytes = reader
            .by_ref()
            .take((limit.saturating_sub(total) as u64).saturating_add(1))
            .read_until(b'\n', &mut chunk)?;
        if bytes == 0 {
            return Ok(total);
        }
        total = total.saturating_add(bytes);
        if total > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header line exceeds limit",
            ));
        }
        let s = std::str::from_utf8(&chunk).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "HTTP header line is not UTF-8")
        })?;
        out.push_str(s);
        if out.ends_with('\n') {
            return Ok(total);
        }
    }
}

/// Opens either a direct Firecracker vsock stream or a bridged HTTP/1.1 chunked
/// duplex daemon stream and passes a live [`UnixStream`] to `f`.
pub(crate) fn with_guest_stream<T>(
    target: &GuestTarget<'_>,
    timeout: Duration,
    f: impl FnOnce(UnixStream) -> Result<T>,
) -> Result<T> {
    match *target {
        GuestTarget::Vsock { path, port } => {
            let stream = dial_firecracker_vsock(path, port, timeout)?;
            f(stream)
        }
        GuestTarget::Daemon {
            socket,
            machine_id,
            credentials,
        } => {
            let endpoint = if credentials {
                format!("/v1/machines/{machine_id}/credential-control")
            } else {
                format!("/v1/machines/{machine_id}/guest-control")
            };
            let duplex = ChunkedDuplexStream::open(socket, &endpoint)?;
            let (mut http_reader, mut http_writer) = duplex.split();
            let (local_end, bridge_end) = UnixStream::pair()?;
            let mut bridge_writer = bridge_end.try_clone()?;
            let mut bridge_reader = bridge_end;

            std::thread::scope(|scope| {
                let r_task = scope.spawn(move || -> io::Result<()> {
                    let mut buf = Zeroizing::new(vec![0u8; BRIDGE_CHUNK_BYTES]);
                    loop {
                        match http_reader.read(&mut buf) {
                            Ok(0) => {
                                let _ = bridge_writer.shutdown(Shutdown::Write);
                                return Ok(());
                            }
                            Ok(n) => {
                                if let Err(err) = bridge_writer.write_all(&buf[..n]) {
                                    if matches!(
                                        err.kind(),
                                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                                    ) {
                                        return Ok(());
                                    }
                                    return Err(err);
                                }
                            }
                            Err(err) => {
                                let _ = bridge_writer.shutdown(Shutdown::Both);
                                return Err(err);
                            }
                        }
                    }
                });
                let w_task = scope.spawn(move || -> io::Result<()> {
                    let mut buf = Zeroizing::new(vec![0u8; BRIDGE_CHUNK_BYTES]);
                    loop {
                        match bridge_reader.read(&mut buf) {
                            Ok(0) => {
                                let _ = http_writer.finish();
                                return Ok(());
                            }
                            Ok(n) => {
                                if http_writer.write_all(&buf[..n]).is_err() {
                                    return Ok(());
                                }
                            }
                            Err(_) => {
                                let _ = http_writer.finish();
                                return Ok(());
                            }
                        }
                    }
                });

                let op_result = f(local_end);
                let read_result = r_task.join();
                let _ = w_task.join();
                if let Ok(Err(http_err)) = read_result
                    && op_result.is_err()
                {
                    return Err(anyhow::Error::new(http_err));
                }
                op_result
            })
        }
    }
}
