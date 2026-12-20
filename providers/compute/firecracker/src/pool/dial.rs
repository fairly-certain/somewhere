//! Runtime guest-control stream dialer for Firecracker protocol v2 sessions.
//!
//! Opens `POST /v1/machines/<id>/guest-control?expected_attempt_id=<boot>` over
//! `sw-machined`'s Unix socket, validates the runtime protocol and content type, and runs the
//! v2 session handshake within the caller's remaining deadline. A `409 launch_changed` answer
//! surfaces as [`PoolError::LaunchChanged`] so callers never fall back or execute against a
//! replacement launch.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use sw_guest_protocol::client::{
    ChunkedReader, ChunkedWriter, GUEST_STREAM_TYPE, RUNTIME_PROTOCOL_HEADER,
    RUNTIME_PROTOCOL_VERSION,
};
use sw_guest_protocol::mux::{CallError, MuxClient};

use super::{BootKey, PoolError};

/// Why dialling a machine's v2 session did not produce a live client.
#[derive(Debug)]
pub(crate) enum DialError {
    /// Confirmed protocol v1-only guest (explicitly refused protocol v2 as unsupported).
    V1Only,
    /// Non-v1 failure (launch changed, timeout, transport or handshake error).
    Pool(PoolError),
}

/// Whether a refused session means the guest speaks v1 only, rather than that this attempt
/// failed (another boot, a busy runtime, or a refused account).
pub(crate) fn speaks_v1_only(message: &str) -> bool {
    message.contains("unsupported guest protocol") || message.starts_with("guest answered protocol")
}

/// Opens a session to a machine's guest as a user, bound to `key.boot` within `timeout`.
pub(crate) trait Dial: Send + Sync {
    fn dial(&self, key: &BootKey, user: &str, timeout: Duration) -> Result<MuxClient, DialError>;
}

/// Dials through `sw-machined`'s guest-control stream at its socket.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeDial {
    pub(crate) socket: PathBuf,
}

fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn map_io(error: io::Error) -> DialError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => DialError::Pool(PoolError::Timeout),
        _ => DialError::Pool(PoolError::Transport(error.to_string())),
    }
}

struct HttpHead {
    status: u16,
    protocol: Option<String>,
    content_type: Option<String>,
    chunked: bool,
    content_length: Option<u64>,
}

fn read_http_head<R: BufRead>(reader: &mut R) -> Result<HttpHead, DialError> {
    let mut status_line = String::new();
    if reader.read_line(&mut status_line).map_err(map_io)? == 0 {
        return Err(DialError::Pool(PoolError::Transport(
            "empty HTTP response from runtime".into(),
        )));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            DialError::Pool(PoolError::Transport(format!(
                "malformed runtime status line: {}",
                status_line.trim()
            )))
        })?;
    let mut protocol = None;
    let mut content_type = None;
    let mut chunked = false;
    let mut content_length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(map_io)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case(RUNTIME_PROTOCOL_HEADER) {
                protocol = Some(val.to_owned());
            } else if name.eq_ignore_ascii_case("Content-Type") {
                content_type = Some(val.to_owned());
            } else if name.eq_ignore_ascii_case("Transfer-Encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("Content-Length") {
                content_length = val.parse::<u64>().ok();
            }
        }
    }
    Ok(HttpHead {
        status,
        protocol,
        content_type,
        chunked,
        content_length,
    })
}

fn is_launch_changed(status: u16, body: &str) -> bool {
    if status != 409 {
        return false;
    }
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body)
        && parsed.get("code").and_then(serde_json::Value::as_str) == Some("launch_changed")
    {
        return true;
    }
    body.contains("launch_changed")
}

impl Dial for RuntimeDial {
    fn dial(&self, key: &BootKey, user: &str, timeout: Duration) -> Result<MuxClient, DialError> {
        if timeout.is_zero() {
            return Err(DialError::Pool(PoolError::Timeout));
        }
        if !crate::runtime_id(&key.machine_id) {
            return Err(DialError::Pool(PoolError::Transport(format!(
                "invalid runtime machine ID {:?}",
                key.machine_id
            ))));
        }
        let stream = UnixStream::connect(&self.socket).map_err(map_io)?;
        stream.set_read_timeout(Some(timeout)).map_err(map_io)?;
        stream.set_write_timeout(Some(timeout)).map_err(map_io)?;
        let path = if key.boot.is_empty() {
            format!("/v1/machines/{}/guest-control", key.machine_id)
        } else {
            format!(
                "/v1/machines/{}/guest-control?expected_attempt_id={}",
                key.machine_id,
                percent_encode(&key.boot)
            )
        };
        let mut head = stream.try_clone().map_err(map_io)?;
        write!(
            head,
            "POST {path} HTTP/1.1\r\nHost: forge\r\nContent-Type: {GUEST_STREAM_TYPE}\r\n{RUNTIME_PROTOCOL_HEADER}: {RUNTIME_PROTOCOL_VERSION}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )
        .map_err(map_io)?;
        head.flush().map_err(map_io)?;
        let mut reader = BufReader::new(stream.try_clone().map_err(map_io)?);
        let response = read_http_head(&mut reader)?;
        if response.status != 200 {
            let mut body = Vec::new();
            if response.chunked {
                let cr = ChunkedReader::new(&mut reader);
                let _ = cr.take(8192).read_to_end(&mut body);
            } else if let Some(len) = response.content_length {
                let _ = reader.by_ref().take(len.min(8192)).read_to_end(&mut body);
            } else {
                let _ = head.shutdown(std::net::Shutdown::Write);
                let _ = reader.by_ref().take(8192).read_to_end(&mut body);
            }
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            if is_launch_changed(response.status, &text) {
                return Err(DialError::Pool(PoolError::LaunchChanged(text)));
            }
            return Err(DialError::Pool(PoolError::Transport(format!(
                "host runtime HTTP {}: {text}",
                response.status
            ))));
        }
        if response.protocol.as_deref() != Some(RUNTIME_PROTOCOL_VERSION)
            || response.content_type.as_deref() != Some(GUEST_STREAM_TYPE)
        {
            return Err(DialError::Pool(PoolError::Transport(
                "unexpected guest stream protocol or content type".into(),
            )));
        }
        let chunked = response.chunked;
        let mut body: Box<dyn Read + Send> = if chunked {
            Box::new(ChunkedReader::new(reader))
        } else {
            Box::new(reader)
        };
        let mut writer = ChunkedWriter::new(stream.try_clone().map_err(map_io)?);
        let ready = MuxClient::handshake(
            &mut body,
            &mut writer,
            &MuxClient::session_request(user, ""),
        )
        .map_err(|error| match error {
            CallError::Unsupported(message) if speaks_v1_only(&message) => DialError::V1Only,
            CallError::Timeout => DialError::Pool(PoolError::Timeout),
            other => DialError::Pool(PoolError::Transport(other.to_string())),
        })?;
        stream.set_read_timeout(None).map_err(map_io)?;
        stream.set_write_timeout(None).map_err(map_io)?;
        MuxClient::from_parts(
            body,
            writer,
            ready,
            Some(Box::new(move || {
                let _ = stream.shutdown(Shutdown::Both);
            })),
        )
        .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))
    }
}
