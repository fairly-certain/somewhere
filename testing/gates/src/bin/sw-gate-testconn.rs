//! Compiled gate test connector backed by `sw-testconn`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use sw_testconn::{
    BODY_LIMIT, Config, HttpRequest, HttpResponse, Manifest, Mode, Transport, manifest_digest, run,
};
use sw_tools_core::time::monotonic_elapsed;

struct GateTransport {
    mode: Mode,
    address: String,
}

impl GateTransport {
    fn read_response(reader: &mut BufReader<impl Read>) -> Result<HttpResponse, String> {
        let mut status_line = String::new();
        if reader
            .read_line(&mut status_line)
            .map_err(|e| format!("read status: {e}").to_ascii_lowercase())?
            == 0
        {
            return Err("unexpected eof reading status line".to_owned());
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed status line: {status_line:?}"))?;
        let mut is_chunked = false;
        let mut content_length: Option<u64> = None;
        loop {
            let mut line = String::new();
            if reader
                .read_line(&mut line)
                .map_err(|e| format!("read header: {e}").to_ascii_lowercase())?
                == 0
            {
                return Err("unexpected eof reading headers".to_owned());
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let Some((name, val)) = trimmed.split_once(':') else {
                continue;
            };
            let value = val.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("malformed content-length: {value:?}"))?,
                );
            }
        }
        let body = if is_chunked {
            read_chunked(reader, BODY_LIMIT)?
        } else {
            let limit = content_length.map_or(BODY_LIMIT as u64, |n| n.min(BODY_LIMIT as u64));
            let mut buf = Vec::new();
            reader
                .take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read body: {e}").to_ascii_lowercase())?;
            buf
        };
        Ok(HttpResponse { status, body })
    }

    fn exchange(
        stream: &mut (impl Read + Write),
        host: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, String> {
        let mut raw = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (k, v) in headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        raw.push_str("\r\n");
        stream
            .write_all(raw.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| format!("write request: {e}").to_ascii_lowercase())?;
        let mut reader = BufReader::new(stream);
        Self::read_response(&mut reader)
    }
}

impl Transport for GateTransport {
    fn get(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
        if req.cancelled.load(Ordering::Acquire) {
            return Err("cancelled".to_owned());
        }
        let started = monotonic_elapsed();
        let total = req.timeout.unwrap_or(Duration::from_secs(10));
        let remaining = || {
            total
                .checked_sub(monotonic_elapsed().saturating_sub(started))
                .filter(|d| !d.is_zero())
                .ok_or_else(|| "context deadline exceeded".to_owned())
        };
        let (host, path) = split_http_url(req.url)?;
        if self.mode == Mode::ReachOwner {
            #[cfg(unix)]
            {
                let mut stream = std::os::unix::net::UnixStream::connect(&self.address)
                    .map_err(|e| e.to_string().to_ascii_lowercase())?;
                let timeout = remaining()?;
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Self::exchange(&mut stream, "swd", path, &req.headers);
            }
            #[cfg(not(unix))]
            {
                return Err("unix sockets are not supported on this platform".to_owned());
            }
        }
        let timeout = remaining()?;
        let sock = self
            .address
            .to_socket_addrs()
            .map_err(|e| format!("resolve {}: {e}", self.address).to_ascii_lowercase())?
            .next()
            .ok_or_else(|| format!("resolve {}: no addresses", self.address))?;
        let mut stream = TcpStream::connect_timeout(&sock, timeout)
            .map_err(|e| format!("connect {}: {e}", self.address).to_ascii_lowercase())?;
        let io_timeout = remaining()?;
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        Self::exchange(&mut stream, host, path, &req.headers)
    }
}

fn split_http_url(url: &str) -> Result<(&str, &str), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported url scheme: {url}"))?;
    Ok(match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    })
}

fn read_chunked(reader: &mut impl BufRead, limit: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        if reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size: {e}").to_ascii_lowercase())?
            == 0
        {
            return Err("unexpected eof reading chunk size".to_owned());
        }
        let hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len =
            usize::from_str_radix(hex, 16).map_err(|_| format!("malformed chunk size: {hex:?}"))?;
        if len == 0 {
            return Ok(body);
        }
        let take = len.min(limit.saturating_sub(body.len()));
        let start = body.len();
        body.resize(start + take, 0);
        reader
            .read_exact(&mut body[start..start + take])
            .map_err(|e| format!("read chunk body: {e}").to_ascii_lowercase())?;
        if body.len() >= limit {
            return Ok(body);
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("read chunk terminator: {e}").to_ascii_lowercase())?;
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stderr = io::stderr();
    if args.len() != 3 {
        let _ = writeln!(
            stderr,
            "usage: sw-gate-testconn <mode> <manifest_path> <address>"
        );
        return ExitCode::from(2);
    }
    let result = (|| -> Result<(), String> {
        let mode = match args[0].as_str() {
            "serve" => Mode::Serve,
            "exit-in-hello" => Mode::ExitInHello,
            "silent" => Mode::Silent,
            "flood" => Mode::Flood,
            "killed" => Mode::Killed,
            "reach-owner" => Mode::ReachOwner,
            other => return Err(format!("unknown mode {other:?}")),
        };
        let text =
            fs::read_to_string(&args[1]).map_err(|e| format!("read manifest {}: {e}", args[1]))?;
        let manifest: Manifest =
            serde_json::from_str(&text).map_err(|e| format!("parse manifest {}: {e}", args[1]))?;
        let digest = manifest_digest(&text).map_err(|e| e.to_string())?;
        let transport = Arc::new(GateTransport {
            mode,
            address: args[2].clone(),
        });
        let cfg = Config {
            manifest,
            digest: digest.to_string(),
            mode,
            transport: Some(transport),
        };
        let mut stdin = io::stdin().lock();
        run(&mut stdin, Box::new(io::stdout()), &mut stderr, cfg).map_err(|e| e.to_string())
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(stderr, "forge-testconn: {err}");
            ExitCode::from(1)
        }
    }
}
