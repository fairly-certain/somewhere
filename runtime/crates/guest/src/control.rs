//! Guest control protocol v1/v2 transport, Firecracker vsock Unix-mux dialer,
//! duplex stream proxy, and signed `sw-guestd` hot-swap frame helper.
//!
//! Mirrors `runtime/internal/guestcontrol/{protocol,client,proxy}.go` and the
//! binary-verification/streaming portions of `runtime/internal/machined/guest_upgrade.go`.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use sw_guest_protocol::request::{
    Ready, Request, Window, decode_exit_code, decode_ready, encode_request,
};

use sw_guest_protocol::frame::{
    self, ERROR_OUTPUT, EXIT, FAILURE, INPUT, INPUT_END, OUTPUT, READY, REQUEST,
};

use crate::{GuestError, GuestResult};

/// Default Firecracker vsock port for normal guest control requests.
pub const CONTROL_PORT: u32 = 1024;
/// Default Firecracker vsock port for credential-scoped guest control requests.
pub const CREDENTIAL_PORT: u32 = 1025;
/// HTTP content type carried by chunked guest-control streams.
pub const GUEST_STREAM_CONTENT_TYPE: &str = "application/vnd.somewhere.guest-control";
/// Maximum single guest-control frame payload length (64 KiB).
pub const MAX_FRAME_BYTES: usize = frame::MAX_FRAME;
/// Maximum concurrent guest control streams permitted per host runtime.
pub const MAX_GUEST_CONCURRENCY: usize = 64;
/// Capability advertised by `sw-guestd` when core dumps and ptrace are disabled.
pub const NO_CORE_CAPABILITY: &str = "process-dumps-disabled-v1";
/// Guest control protocol version 1 (`ping` and `exec`).
pub const PROTOCOL_VERSION: i64 = sw_guest_protocol::PROTOCOL_VERSION;
/// Guest control protocol version 2 (multiplexed `session`).
pub const SESSION_PROTOCOL_VERSION: i64 = sw_guest_protocol::PROTOCOL_VERSION_V2;
/// Method name for protocol v2 multiplexed workspace sessions.
pub const SESSION_METHOD: &str = "session";
/// Canonical refusal payload returned when protocol/method is unsupported.
pub const UNSUPPORTED_FAILURE: &str = "unsupported guest protocol or method";
/// Default guest rootfs path for the `sw-guestd` binary.
pub const DEFAULT_GUEST_AGENT_INSTALL_PATH: &str = "/usr/local/libexec/sw-guestd";
/// Default systemd service unit managing `sw-guestd` inside the guest.
pub const DEFAULT_GUEST_AGENT_SERVICE_UNIT: &str = "sw-guestd.service";
/// Default guest commit marker path touched after post-swap ping succeeds.
pub const DEFAULT_GUEST_COMMIT_MARKER_PATH: &str = "/run/sw-guestd.upgrade.commit";
/// Maximum accepted size for a `sw-guestd` static binary (128 MiB).
pub const MAX_GUEST_AGENT_BINARY_BYTES: usize = 128 << 20;
/// Default per-stream output capture cap (8 MiB).
pub const DEFAULT_OUTPUT_CAP_BYTES: usize = 8 << 20;

const VSOCK_ACK_MAX_BYTES: usize = 64;

/// Guest readiness metadata returned by `ping` or before `exec` streams start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingResult {
    pub protocol: i64,
    pub guest_boot_id: String,
    pub version: String,
    pub capabilities: Vec<String>,
}

impl PingResult {
    /// Returns true when the guest advertised [`NO_CORE_CAPABILITY`].
    pub fn has_no_core_capability(&self) -> bool {
        self.capabilities.iter().any(|c| c == NO_CORE_CAPABILITY)
    }

    fn from_ready(ready: Ready) -> Self {
        Self {
            protocol: ready.protocol,
            guest_boot_id: ready.boot_id,
            version: ready.version,
            capabilities: ready.capabilities,
        }
    }
}

/// Parameters for a single protocol v1 `exec` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    pub expected_boot_id: String,
    pub user: String,
    pub argv: Vec<String>,
    pub directory: String,
    pub environment: Option<BTreeMap<String, String>>,
    pub unset_env: Vec<String>,
    pub sensitive_args: Vec<i64>,
    pub public_env: Vec<String>,
    pub terminal: Option<Window>,
    pub stdin: Option<Vec<u8>>,
    /// When true, abort before sending stdin if `READY` lacks `process-dumps-disabled-v1`.
    pub require_no_core: bool,
    /// Maximum bytes captured for each of stdout and stderr.
    pub output_cap: usize,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            expected_boot_id: String::new(),
            user: String::new(),
            argv: Vec::new(),
            directory: String::new(),
            environment: None,
            unset_env: Vec::new(),
            sensitive_args: Vec::new(),
            public_env: Vec::new(),
            terminal: None,
            stdin: None,
            require_no_core: false,
            output_cap: DEFAULT_OUTPUT_CAP_BYTES,
        }
    }
}

impl ExecRequest {
    fn into_wire_request(self) -> (Request, Option<Vec<u8>>, bool, usize) {
        let req = Request {
            expected_boot_id: self.expected_boot_id,
            protocol: PROTOCOL_VERSION,
            method: "exec".to_owned(),
            user: self.user,
            argv: self.argv,
            directory: self.directory,
            environment: self.environment,
            unset_env: self.unset_env,
            sensitive_args: self.sensitive_args,
            public_env: self.public_env,
            terminal: self.terminal,
        };
        (req, self.stdin, self.require_no_core, self.output_cap)
    }
}

/// Captured output and exit status of a protocol v1 `exec` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub ready: PingResult,
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

/// Verified static `sw-guestd` binary ready to stream over guest control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGuestAgent {
    pub binary_bytes: Vec<u8>,
    pub binary_sha256: String,
    pub manifest_digest: Option<String>,
}

/// Configuration for streaming a `sw-guestd` upgrade frame sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestUpgradeConfig {
    pub install_path: String,
    pub previous_path: String,
    pub commit_marker_path: String,
    pub restart_command: String,
    pub user: String,
    pub expected_boot_id: String,
    pub output_cap: usize,
}

impl Default for GuestUpgradeConfig {
    fn default() -> Self {
        Self {
            install_path: DEFAULT_GUEST_AGENT_INSTALL_PATH.to_owned(),
            previous_path: format!("{DEFAULT_GUEST_AGENT_INSTALL_PATH}.prev"),
            commit_marker_path: DEFAULT_GUEST_COMMIT_MARKER_PATH.to_owned(),
            restart_command: format!("systemctl restart {DEFAULT_GUEST_AGENT_SERVICE_UNIT}"),
            user: "root".to_owned(),
            expected_boot_id: String::new(),
            output_cap: 64 << 10,
        }
    }
}

/// Outcome returned after streaming a verified `sw-guestd` binary to the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestUpgradeAck {
    pub ready: PingResult,
    pub exit_code: i32,
    pub binary_sha256: String,
    pub manifest_digest: Option<String>,
    pub stderr: Vec<u8>,
}

/// Dials Firecracker's host-owned vsock Unix socket and executes the `CONNECT <port>\n`
/// handshake, validating the `OK <local_port>\n` acknowledgement.
pub fn dial_firecracker_vsock(
    vsock_uds_path: &Path,
    port: u32,
    timeout: Duration,
) -> GuestResult<UnixStream> {
    let stream = UnixStream::connect(vsock_uds_path).map_err(|err| {
        GuestError::io(format!("connect vsock {}", vsock_uds_path.display()), err)
    })?;
    connect_vsock(stream, port, timeout)
}

/// Performs Firecracker's `CONNECT <port>\n` / `OK <local_port>\n` handshake on an
/// already-connected Unix stream, rejecting malformed, zero-port, or oversized banners.
pub fn connect_vsock(stream: UnixStream, port: u32, timeout: Duration) -> GuestResult<UnixStream> {
    if port == 0 {
        return Err(GuestError::invalid(
            "SW_VSOCK_PORT_INVALID",
            "vsock port must be non-zero",
        ));
    }
    let io_timeout = (!timeout.is_zero()).then_some(timeout);
    stream
        .set_read_timeout(io_timeout)
        .and_then(|()| stream.set_write_timeout(io_timeout))
        .map_err(|err| GuestError::io("configure vsock timeout", err))?;

    let mut writer = &stream;
    writeln!(writer, "CONNECT {port}")
        .and_then(|()| writer.flush())
        .map_err(|err| {
            let _ = stream.shutdown(Shutdown::Both);
            GuestError::io("send vsock CONNECT", err)
        })?;

    let mut ack = Vec::with_capacity(VSOCK_ACK_MAX_BYTES);
    let mut reader = &stream;
    let mut got_newline = false;
    while ack.len() < VSOCK_ACK_MAX_BYTES {
        let mut next = [0u8; 1];
        if let Err(err) = reader.read_exact(&mut next) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(GuestError::io("read vsock handshake acknowledgement", err));
        }
        ack.push(next[0]);
        if next[0] == b'\n' {
            got_newline = true;
            break;
        }
    }
    if !got_newline {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(GuestError::Protocol(
            "Firecracker vsock acknowledgement exceeded 64 bytes".to_owned(),
        ));
    }
    let text = std::str::from_utf8(&ack).map_err(|_| {
        let _ = stream.shutdown(Shutdown::Both);
        GuestError::Protocol("Firecracker vsock acknowledgement is not valid UTF-8".to_owned())
    })?;
    let fields: Vec<&str> = text.split_ascii_whitespace().collect();
    if fields.len() != 2 || fields[0] != "OK" {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(GuestError::Protocol(
            "invalid Firecracker vsock acknowledgement".to_owned(),
        ));
    }
    let source_port: u32 = fields[1].parse().map_err(|_| {
        let _ = stream.shutdown(Shutdown::Both);
        GuestError::Protocol("invalid Firecracker vsock source port".to_owned())
    })?;
    if source_port == 0 {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(GuestError::Protocol(
            "Firecracker vsock source port must be non-zero".to_owned(),
        ));
    }
    stream
        .set_read_timeout(None)
        .and_then(|()| stream.set_write_timeout(None))
        .map_err(|err| GuestError::io("clear vsock timeout", err))?;
    Ok(stream)
}

/// Synchronous guest-control protocol v1 client owning one Unix/vsock connection.
#[derive(Debug)]
pub struct GuestClient {
    stream: Option<UnixStream>,
    timeout: Duration,
}

impl GuestClient {
    /// Wraps an already connected stream (for example from [`dial_firecracker_vsock`]
    /// or `UnixStream::pair()` in tests).
    pub fn new(stream: UnixStream, timeout: Duration) -> Self {
        Self {
            stream: Some(stream),
            timeout,
        }
    }

    /// Connects to Firecracker's vsock Unix socket and returns a ready client.
    pub fn connect_vsock(vsock_uds_path: &Path, port: u32, timeout: Duration) -> GuestResult<Self> {
        let stream = dial_firecracker_vsock(vsock_uds_path, port, timeout)?;
        Ok(Self::new(stream, timeout))
    }

    /// Sends a protocol v1 `ping` request and validates the guest's `READY` frame.
    pub fn ping(&mut self) -> GuestResult<PingResult> {
        let stream = self.take_stream()?;
        let io_timeout = (!self.timeout.is_zero()).then_some(self.timeout);
        stream
            .set_read_timeout(io_timeout)
            .and_then(|()| stream.set_write_timeout(io_timeout))
            .map_err(|err| GuestError::io("set ping timeout", err))?;

        let req = Request {
            protocol: PROTOCOL_VERSION,
            method: "ping".to_owned(),
            ..Request::default()
        };
        let mut writer = &stream;
        frame::write_frame(&mut writer, REQUEST, &encode_request(&req))
            .and_then(|()| writer.flush())
            .map_err(|err| GuestError::io("send guest ping request", err))?;

        let mut reader = &stream;
        let ready = read_ready_frame(&mut reader, PROTOCOL_VERSION, "")?;
        let _ = stream.shutdown(Shutdown::Both);
        Ok(PingResult::from_ready(ready))
    }

    /// Executes one protocol v1 `exec` request with bounded stdout/stderr capture.
    pub fn execute(&mut self, req: ExecRequest) -> GuestResult<ExecResult> {
        let stream = self.take_stream()?;
        let (wire_req, stdin, require_no_core, output_cap) = req.into_wire_request();
        execute_on_stream(
            stream,
            wire_req,
            stdin,
            require_no_core,
            output_cap,
            self.timeout,
        )
    }

    pub(crate) fn execute_zeroized(
        &mut self,
        req: Request,
        stdin: zeroize::Zeroizing<Vec<u8>>,
        require_no_core: bool,
        output_cap: usize,
    ) -> GuestResult<ExecResult> {
        let stream = self.take_stream()?;
        execute_on_stream_inner(
            stream,
            req,
            Some(stdin),
            require_no_core,
            output_cap,
            self.timeout,
        )
    }

    fn take_stream(&mut self) -> GuestResult<UnixStream> {
        self.stream
            .take()
            .ok_or_else(|| GuestError::Protocol("guest client connection already consumed".into()))
    }
}

pub(crate) fn execute_on_stream(
    stream: UnixStream,
    request: Request,
    stdin: Option<Vec<u8>>,
    require_no_core: bool,
    output_cap: usize,
    timeout: Duration,
) -> GuestResult<ExecResult> {
    execute_on_stream_inner(
        stream,
        request,
        stdin.map(zeroize::Zeroizing::new),
        require_no_core,
        output_cap,
        timeout,
    )
}

fn execute_on_stream_inner(
    stream: UnixStream,
    mut request: Request,
    stdin: Option<zeroize::Zeroizing<Vec<u8>>>,
    require_no_core: bool,
    output_cap: usize,
    timeout: Duration,
) -> GuestResult<ExecResult> {
    let io_timeout = (!timeout.is_zero()).then_some(timeout);
    stream
        .set_read_timeout(io_timeout)
        .and_then(|()| stream.set_write_timeout(io_timeout))
        .map_err(|err| GuestError::io("set exec timeout", err))?;

    request.protocol = PROTOCOL_VERSION;
    let expected_boot = request.expected_boot_id.clone();
    let mut writer_conn = stream
        .try_clone()
        .map_err(|err| GuestError::io("clone guest stream for writing", err))?;
    let shutdown_conn = stream
        .try_clone()
        .map_err(|err| GuestError::io("clone guest stream for shutdown", err))?;
    let mut reader = stream;

    frame::write_frame(&mut writer_conn, REQUEST, &encode_request(&request))
        .and_then(|()| writer_conn.flush())
        .map_err(|err| GuestError::io("send guest exec request", err))?;

    let ready = read_ready_frame(&mut reader, PROTOCOL_VERSION, &expected_boot)?;
    if require_no_core && !ready.capabilities.iter().any(|c| c == NO_CORE_CAPABILITY) {
        let _ = shutdown_conn.shutdown(Shutdown::Both);
        return Err(GuestError::Protocol(
            "guest agent does not advertise process-dumps-disabled-v1".to_owned(),
        ));
    }
    std::thread::scope(|scope| {
        let input_task = scope.spawn(move || -> io::Result<()> {
            if let Some(bytes) = stdin
                && !bytes.is_empty()
            {
                frame::stream_frames(&mut writer_conn, INPUT, bytes.as_slice())?;
            }
            frame::write_frame(&mut writer_conn, INPUT_END, &[])?;
            writer_conn.flush()
        });

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        let outcome = loop {
            let (kind, data) = match frame::read_frame(&mut reader) {
                Ok(pair) => pair,
                Err(err) => break Err(GuestError::io("read guest exec frame", err)),
            };
            match kind {
                OUTPUT => append_capped(&mut stdout, &data, output_cap, &mut truncated),
                ERROR_OUTPUT => append_capped(&mut stderr, &data, output_cap, &mut truncated),
                EXIT => {
                    let Some(exit_code) = decode_exit_code(&data) else {
                        break Err(GuestError::Protocol("invalid guest exit status".to_owned()));
                    };
                    break Ok(ExecResult {
                        ready: PingResult::from_ready(ready),
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                    });
                }
                FAILURE => {
                    break Err(GuestError::Control(
                        String::from_utf8_lossy(&data).into_owned(),
                    ));
                }
                _ => {
                    break Err(GuestError::Protocol(
                        "unexpected guest control frame".to_owned(),
                    ));
                }
            }
        };

        let _ = shutdown_conn.shutdown(Shutdown::Both);
        let input_result = input_task.join();
        match (outcome, input_result) {
            (Ok(res), _) => Ok(res),
            (Err(err), Ok(Err(input_err))) => Err(GuestError::io(
                format!("send guest input ({err})"),
                input_err,
            )),
            (Err(err), _) => Err(err),
        }
    })
}

fn read_ready_frame<R: Read>(
    reader: &mut R,
    expected_protocol: i64,
    expected_boot_id: &str,
) -> GuestResult<Ready> {
    let (kind, data) =
        frame::read_frame(reader).map_err(|err| GuestError::io("read guest READY frame", err))?;
    if kind == FAILURE {
        return Err(GuestError::Control(
            String::from_utf8_lossy(&data).into_owned(),
        ));
    }
    if kind != READY {
        return Err(GuestError::Protocol(
            "expected guest control READY frame".to_owned(),
        ));
    }
    let ready = decode_ready(&data)
        .ok_or_else(|| GuestError::Protocol("malformed guest control READY payload".to_owned()))?;
    if ready.protocol != expected_protocol
        || ready.boot_id.is_empty()
        || ready.version.is_empty()
        || (!expected_boot_id.is_empty() && ready.boot_id != expected_boot_id)
    {
        return Err(GuestError::Protocol(
            "guest control readiness, identity, or protocol mismatch".to_owned(),
        ));
    }
    Ok(ready)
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

pub(crate) fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
