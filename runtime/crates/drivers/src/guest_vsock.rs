//! Firecracker host-side vsock CONNECT handshake and guest control v1 probes.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sw_machined_core::error::{CoreError, CoreResult};

/// Default guest-agent vsock port matching Go `guestcontrol.Port`.
pub const GUEST_CONTROL_PORT: u32 = 1024;
/// Guest control protocol version matching Go `guestcontrol.ProtocolVersion`.
pub const GUEST_PROTOCOL_VERSION: i32 = 1;

const MAX_FRAME_BYTES: usize = 64 << 10;
const FRAME_REQUEST: u8 = 1;
const FRAME_INPUT_END: u8 = 3;
const FRAME_EXIT: u8 = 6;
const FRAME_READY: u8 = 7;
const FRAME_FAILURE: u8 = 8;

/// Readiness payload returned by the guest agent in a `FRAME_READY` message.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GuestReady {
    pub protocol: i32,
    pub version: String,
    pub boot_id: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Serialize)]
struct GuestRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_boot_id: Option<&'a str>,
    protocol: i32,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<&'a [&'a str]>,
}

/// Connects to Firecracker's vsock Unix socket and executes `CONNECT 1024\n` -> `OK <port>\n`.
pub fn connect_vsock(socket_path: &Path, timeout: Duration) -> CoreResult<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|err| CoreError::io(format!("connect vsock {}", socket_path.display()), err))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|err| CoreError::io("set vsock socket timeout", err))?;

    let cmd = format!("CONNECT {GUEST_CONTROL_PORT}\n");
    stream
        .write_all(cmd.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|err| CoreError::io("write vsock CONNECT", err))?;

    let mut ack = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while ack.len() < 64 {
        stream
            .read_exact(&mut byte)
            .map_err(|err| CoreError::io("read vsock handshake ack", err))?;
        ack.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    if ack.last().copied() != Some(b'\n') {
        return Err(CoreError::process(
            "SW_VSOCK_HANDSHAKE",
            "invalid Firecracker vsock acknowledgement",
        ));
    }
    let text = std::str::from_utf8(&ack)
        .map_err(|_| CoreError::process("SW_VSOCK_HANDSHAKE", "non-utf8 vsock ack"))?;
    let mut fields = text.split_whitespace();
    let (Some("OK"), Some(port_s), None) = (fields.next(), fields.next(), fields.next()) else {
        return Err(CoreError::process(
            "SW_VSOCK_HANDSHAKE",
            "invalid Firecracker vsock acknowledgement",
        ));
    };
    let port: u32 = port_s.parse().map_err(|_| {
        CoreError::process(
            "SW_VSOCK_HANDSHAKE",
            "invalid Firecracker vsock source port",
        )
    })?;
    if port == 0 {
        return Err(CoreError::process(
            "SW_VSOCK_HANDSHAKE",
            "Firecracker vsock source port must be non-zero",
        ));
    }
    Ok(stream)
}

fn write_frame(stream: &mut UnixStream, kind: u8, payload: &[u8]) -> CoreResult<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CoreError::MessageLimit(
            "guest control frame exceeds 64 KiB limit".to_owned(),
        ));
    }
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream
        .write_all(&header)
        .and_then(|()| {
            if payload.is_empty() {
                Ok(())
            } else {
                stream.write_all(payload)
            }
        })
        .and_then(|()| stream.flush())
        .map_err(|err| CoreError::io("write guest control frame", err))
}

fn read_frame(stream: &mut UnixStream) -> CoreResult<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|err| CoreError::io("read guest control frame header", err))?;
    let size = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if size > MAX_FRAME_BYTES {
        return Err(CoreError::MessageLimit(
            "guest control frame exceeds 64 KiB limit".to_owned(),
        ));
    }
    let mut payload = vec![0u8; size];
    if size > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|err| CoreError::io("read guest control frame payload", err))?;
    }
    Ok((header[0], payload))
}

fn read_ready(stream: &mut UnixStream) -> CoreResult<GuestReady> {
    let (kind, payload) = read_frame(stream)?;
    if kind == FRAME_FAILURE {
        return Err(CoreError::process(
            "SW_GUEST_CONTROL",
            format!(
                "guest control failure: {}",
                String::from_utf8_lossy(&payload)
            ),
        ));
    }
    if kind != FRAME_READY {
        return Err(CoreError::process(
            "SW_GUEST_PROTOCOL",
            "expected guest control ready frame",
        ));
    }
    let ready: GuestReady = serde_json::from_slice(&payload).map_err(|err| {
        CoreError::process(
            "SW_GUEST_PROTOCOL",
            format!("invalid guest ready payload: {err}"),
        )
    })?;
    if ready.protocol != GUEST_PROTOCOL_VERSION
        || ready.boot_id.is_empty()
        || ready.version.is_empty()
    {
        return Err(CoreError::process(
            "SW_GUEST_PROTOCOL",
            "guest control readiness or protocol mismatch",
        ));
    }
    Ok(ready)
}

/// Probes guest readiness over vsock using a v1 `ping` request.
pub fn probe_guest_ping(socket_path: &Path, timeout: Duration) -> CoreResult<GuestReady> {
    let mut stream = connect_vsock(socket_path, timeout)?;
    let req = GuestRequest {
        expected_boot_id: None,
        protocol: GUEST_PROTOCOL_VERSION,
        method: "ping",
        user: None,
        argv: None,
    };
    let bytes = serde_json::to_vec(&req)?;
    write_frame(&mut stream, FRAME_REQUEST, &bytes)?;
    read_ready(&mut stream)
}

/// Requests a graceful guest poweroff over vsock via `exec /usr/bin/systemctl poweroff`.
pub fn request_guest_poweroff(
    socket_path: &Path,
    expected_boot_id: Option<&str>,
    timeout: Duration,
) -> CoreResult<GuestReady> {
    let mut stream = connect_vsock(socket_path, timeout)?;
    let argv = ["/usr/bin/systemctl", "poweroff"];
    let req = GuestRequest {
        expected_boot_id: expected_boot_id.filter(|s| !s.is_empty()),
        protocol: GUEST_PROTOCOL_VERSION,
        method: "exec",
        user: Some("root"),
        argv: Some(&argv),
    };
    let bytes = serde_json::to_vec(&req)?;
    write_frame(&mut stream, FRAME_REQUEST, &bytes)?;
    let ready = read_ready(&mut stream)?;
    let _ = write_frame(&mut stream, FRAME_INPUT_END, &[]);
    loop {
        match read_frame(&mut stream) {
            Ok((FRAME_EXIT, payload)) => {
                let code: i32 = serde_json::from_slice(&payload).unwrap_or(1);
                if code != 0 {
                    return Err(CoreError::process(
                        "SW_GUEST_SHUTDOWN",
                        format!("guest refused graceful poweroff (exit {code})"),
                    ));
                }
                return Ok(ready);
            }
            Ok((FRAME_FAILURE, payload)) => {
                return Err(CoreError::process(
                    "SW_GUEST_SHUTDOWN",
                    format!(
                        "guest poweroff failed: {}",
                        String::from_utf8_lossy(&payload)
                    ),
                ));
            }
            Ok(_) => continue,
            // Poweroff frequently closes vsock before emitting its exit frame.
            Err(CoreError::Io { source, .. })
                if matches!(
                    source.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(ready);
            }
            Err(err) => return Err(err),
        }
    }
}
