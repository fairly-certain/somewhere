//! Local `plugged-in-agent` Unix-socket IPC and peer candidate helpers for [`super::devices`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::time::Duration;

use rand::Rng as _;
use serde_json::{Value, json};
use sw_federation::Peer;
use sw_kernel::{Code, EffectError, Reason};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_AGENT_LINE_BYTES: usize = 1024 * 1024;
const MAX_VALIDATED_CANDIDATES: usize = 4;

pub(super) fn fail(code: Code, reason: &str, message: impl Into<String>) -> EffectError {
    EffectError {
        code,
        reason: Reason::read(reason.to_owned()),
        message: message.into(),
        retryable: false,
        chain: Vec::new(),
    }
}

pub(super) fn peer_display_name(peer: &Peer) -> String {
    peer.display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| peer.daemon.clone(), str::to_owned)
}

fn default_seat_socket_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("PLUGGED_IN_SEAT_DIR") {
        let p = PathBuf::from(explicit.trim());
        if p.is_absolute() {
            return Some(p.join("seat.sock"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join("Library/Application Support/plugged-in/run/seat.sock"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(xdg);
            if p.is_absolute() && p != std::path::Path::new("/tmp") {
                return Some(p.join("plugged-in/seat.sock"));
            }
        }
        let home = std::env::var("HOME").ok()?;
        let h = PathBuf::from(home);
        if h.is_absolute() {
            return Some(h.join(".local/state/plugged-in/run/seat.sock"));
        }
    }
    None
}

pub(super) async fn call_local_agent(req: &Value) -> Result<Value, EffectError> {
    let Some(sock_path) = default_seat_socket_path() else {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_AGENT_UNAVAILABLE",
            "could not determine plugged-in-agent seat.sock path",
        ));
    };
    let io_fut = async {
        let meta = std::fs::symlink_metadata(&sock_path).map_err(|e| {
            fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_AGENT_UNAVAILABLE",
                format!(
                    "local plugged-in-agent is not running at {} ({e}); run install-agent script to start it",
                    sock_path.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() || (meta.mode() & 0o077) != 0 {
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_AGENT_UNSAFE_SOCKET",
                format!(
                    "refusing symlink or group/world-accessible seat.sock at {}",
                    sock_path.display()
                ),
            ));
        }
        let mut stream = UnixStream::connect(&sock_path).await.map_err(|e| {
            fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_AGENT_UNAVAILABLE",
                format!(
                    "local plugged-in-agent is not running at {} ({e}); run install-agent script to start it",
                    sock_path.display()
                ),
            )
        })?;
        let cred = stream.peer_cred().map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed verifying plugged-in-agent peer credentials: {e}"),
            )
        })?;
        if cred.uid() != meta.uid() {
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_AGENT_UID_MISMATCH",
                format!(
                    "plugged-in-agent peer uid {} does not match socket owner uid {}",
                    cred.uid(),
                    meta.uid()
                ),
            ));
        }
        let mut payload = serde_json::to_vec(req).map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_SEAT_PROTOCOL",
                format!("failed to serialize seat request: {e}"),
            )
        })?;
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed writing to plugged-in-agent: {e}"),
            )
        })?;
        stream.flush().await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed flushing plugged-in-agent socket: {e}"),
            )
        })?;

        let (read_half, _) = stream.into_split();
        let mut reader = BufReader::new(tokio::io::AsyncReadExt::take(
            read_half,
            MAX_AGENT_LINE_BYTES as u64,
        ));
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                format!("failed reading plugged-in-agent reply: {e}"),
            )
        })?;
        if n == 0 {
            return Err(fail(
                Code::Failed,
                "SW_DEVICE_AGENT_IO",
                "plugged-in-agent closed connection without replying",
            ));
        }
        let resp: Value = serde_json::from_str(line.trim()).map_err(|e| {
            fail(
                Code::Failed,
                "SW_DEVICE_SEAT_PROTOCOL",
                format!("invalid JSON from plugged-in-agent: {e}"),
            )
        })?;
        if resp.get("kind").and_then(Value::as_str) == Some("error") {
            let code_str = resp
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("seat_error");
            let msg = resp
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("plugged-in-agent returned an error");
            let reason = match code_str {
                "needs_consent" => "SW_DEVICE_PERMISSION_REQUIRED",
                _ => "SW_DEVICE_SEAT_ERROR",
            };
            return Err(fail(Code::Failed, reason, msg));
        }
        Ok(resp)
    };

    tokio::time::timeout(AGENT_IO_TIMEOUT, io_fut)
        .await
        .map_err(|_| {
            fail(
                Code::Timeout,
                "SW_DEVICE_AGENT_TIMEOUT",
                "timed out waiting for local plugged-in-agent",
            )
        })?
}

pub(super) fn normalize_edge(raw: &str) -> Result<&'static str, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "left" => Ok("left"),
        "right" => Ok("right"),
        "top" => Ok("top"),
        "bottom" => Ok("bottom"),
        other => Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!("invalid edge {other:?} (expected left|right|top|bottom)"),
        )),
    }
}

pub(super) fn summarize_descriptor(desc: &Value) -> Value {
    json!({
        "protocol_version": desc.get("protocol_version").cloned().unwrap_or_else(|| json!(1)),
        "os": desc.get("os").cloned().unwrap_or_else(|| json!(std::env::consts::OS)),
        "form_factor": desc.get("form_factor").cloned().unwrap_or_else(|| json!("desktop")),
        "roles": desc.get("roles").cloned().unwrap_or_else(|| json!([])),
        "readiness": desc.get("readiness").cloned().unwrap_or_else(|| json!("unavailable")),
    })
}

fn parse_peer_tailscale_ip(peer: &Peer) -> Option<IpAddr> {
    let raw = peer.address.as_deref()?.trim();
    if let Ok(sock) = raw.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    // Strip scheme or port if present (e.g. "https://100.x.y.z:7443").
    let stripped = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let host = stripped.split(':').next().unwrap_or(stripped);
    host.parse::<IpAddr>().ok()
}

fn is_allowed_lan_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
    !is_cgnat && ip.is_private()
}

pub(super) fn sanitize_answer_candidates(
    answer: &mut Value,
    peer: &Peer,
    verified_ts_ips: &[IpAddr],
) {
    let mut allowed_ts_ips: Vec<IpAddr> = verified_ts_ips.to_vec();
    if let Some(parsed) = parse_peer_tailscale_ip(peer)
        && !allowed_ts_ips.contains(&parsed)
    {
        allowed_ts_ips.push(parsed);
    }

    let Some(cands) = answer.get_mut("candidates").and_then(Value::as_array_mut) else {
        return;
    };
    let mut first_nonzero_port: Option<u16> = None;
    let mut kept: Vec<Value> = Vec::new();
    for entry in cands.iter() {
        let Some(addr_str) = entry.get("addr").and_then(Value::as_str) else {
            continue;
        };
        let Ok(sock) = addr_str.parse::<SocketAddr>() else {
            continue;
        };
        if sock.port() == 0 {
            continue;
        }
        if first_nonzero_port.is_none() {
            first_nonzero_port = Some(sock.port());
        }
        if kept.len() >= MAX_VALIDATED_CANDIDATES {
            continue;
        }
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        let allowed = match (kind, sock.ip()) {
            ("tailscale", ip) => allowed_ts_ips.contains(&ip),
            ("direct_lan", IpAddr::V4(v4)) => is_allowed_lan_ipv4(v4),
            _ => false,
        };
        if allowed && !kept.iter().any(|k| k.get("addr") == entry.get("addr")) {
            kept.push(entry.clone());
        }
    }
    if let Some(&ts_ip) = allowed_ts_ips.first()
        && !kept
            .iter()
            .any(|v| v.get("kind").and_then(Value::as_str) == Some("tailscale"))
        && let Some(port) = kept
            .first()
            .and_then(|v| v.get("addr").and_then(Value::as_str))
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .map(|s| s.port())
            .or(first_nonzero_port)
        && kept.len() < MAX_VALIDATED_CANDIDATES
    {
        kept.push(json!({
            "addr": SocketAddr::new(ts_ip, port).to_string(),
            "kind": "tailscale",
        }));
    }
    *cands = kept;
}

pub(super) fn select_enrolled_peer(
    remote_peers: Vec<Peer>,
    query: &str,
) -> Result<Peer, EffectError> {
    let trimmed = query.trim();
    if let Some(exact) = remote_peers.iter().find(|p| p.daemon == trimmed) {
        return Ok(exact.clone());
    }
    let name_matches: Vec<Peer> = remote_peers
        .into_iter()
        .filter(|p| {
            p.display_name
                .as_deref()
                .is_some_and(|n| n.trim().eq_ignore_ascii_case(trimmed))
        })
        .collect();
    match name_matches.len() {
        1 => Ok(name_matches.into_iter().next().expect("checked len == 1")),
        0 => Err(fail(
            Code::AuthorityUnavailable,
            "SW_PEER_UNKNOWN",
            format!("no enrolled remote peer matches {query:?}"),
        )),
        n => Err(fail(
            Code::Failed,
            "SW_PEER_AMBIGUOUS",
            format!("{n} enrolled peers share display name {query:?}; specify the exact daemon ID"),
        )),
    }
}

pub(super) fn generate_session_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::make_rng::<rand::rngs::StdRng>().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(prefix.len() + 32);
    out.push_str(prefix);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(super) fn peer_status_row(
    daemon: &str,
    display_name: &str,
    remembered_edge: &str,
    probe: Result<Result<Value, EffectError>, tokio::time::error::Elapsed>,
) -> Value {
    match probe {
        Ok(Ok(summary)) => json!({
            "daemon": daemon,
            "display_name": display_name,
            "reachable": true,
            "agent_running": true,
            "readiness": summary.get("readiness").and_then(Value::as_str).unwrap_or("ready"),
            "os": summary.get("os").and_then(Value::as_str).unwrap_or("unknown"),
            "form_factor": summary.get("form_factor").and_then(Value::as_str).unwrap_or("desktop"),
            "roles": summary.get("roles").cloned().unwrap_or_else(|| json!([])),
            "remembered_edge": remembered_edge,
        }),
        Ok(Err(err)) => unreachable_peer_row(daemon, display_name, remembered_edge, &err.message),
        Err(_) => unreachable_peer_row(
            daemon,
            display_name,
            remembered_edge,
            "timed out probing peer seat status",
        ),
    }
}

fn unreachable_peer_row(
    daemon: &str,
    display_name: &str,
    remembered_edge: &str,
    error: &str,
) -> Value {
    json!({
        "daemon": daemon,
        "display_name": display_name,
        "reachable": false,
        "agent_running": false,
        "readiness": "unavailable",
        "os": "unknown",
        "form_factor": "desktop",
        "roles": [],
        "remembered_edge": remembered_edge,
        "error": error,
    })
}

pub(super) fn derive_modifier_policy(local_os: &str, remote_os: Option<&str>) -> &'static str {
    let local_mac = local_os.eq_ignore_ascii_case("macos");
    match remote_os {
        Some(r) if r.eq_ignore_ascii_case("macos") == local_mac => "physical",
        Some(_) if local_mac => "swap_gui_ctrl",
        Some(_) | None => "physical",
    }
}

const SCREEN_OFFER_TTL_SECS: u64 = 30;
const SCREEN_PROTOCOL_VERSION: u64 = 1;

pub(super) fn normalize_screen_source_mode(raw: &str) -> Result<&'static str, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "display" => Ok("display"),
        "virtual" => Ok("virtual"),
        "synthetic" => Ok("synthetic"),
        other => Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!("invalid screen source_mode {other:?} (expected display|virtual|synthetic)"),
        )),
    }
}

pub(super) fn normalize_node_id_hex(raw: &str, field: &str) -> Result<String, EffectError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!("{field} must be exactly 64 ASCII hexadecimal characters"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(super) fn build_direct_screen_offer(
    session_id: &str,
    viewer_node_id: &str,
    viewer_label: &str,
    source_mode: &str,
    allow_input: bool,
    now_unix_s: u64,
) -> Value {
    json!({
        "protocol_version": SCREEN_PROTOCOL_VERSION,
        "session_id": session_id,
        "viewer_node_id": viewer_node_id,
        "viewer_label": viewer_label,
        "source_mode": source_mode,
        "allow_input": allow_input,
        "candidates": [],
        "expires_at_unix_s": now_unix_s.saturating_add(SCREEN_OFFER_TTL_SECS),
        "ttl_secs": SCREEN_OFFER_TTL_SECS,
    })
}

pub(super) fn validate_screen_answer(
    answer: &Value,
    expected_session_id: &str,
    peer_label: &str,
    peer_daemon: &str,
) -> Result<(), EffectError> {
    let readiness = answer
        .get("readiness")
        .and_then(Value::as_str)
        .unwrap_or("");
    if readiness == "needs_consent" {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_PERMISSION_REQUIRED",
            format!(
                "peer {peer_label} ({peer_daemon}) needs Screen Recording permission before sharing its screen"
            ),
        ));
    }
    if readiness != "ready" {
        return Err(fail(
            Code::AuthorityUnavailable,
            "SW_DEVICE_SEAT_UNAVAILABLE",
            format!(
                "peer {peer_label} ({peer_daemon}) is not ready for screen sharing (readiness={readiness:?})"
            ),
        ));
    }
    let proto = answer.get("protocol_version").and_then(Value::as_u64);
    if proto != Some(SCREEN_PROTOCOL_VERSION) {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            format!("peer {peer_label} returned unsupported screen protocol version {proto:?}"),
        ));
    }
    let ans_sid = answer
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if ans_sid != expected_session_id {
        return Err(fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            format!(
                "peer {peer_label} answered for mismatched session_id {ans_sid:?} (expected {expected_session_id:?})"
            ),
        ));
    }
    let host_pin = answer
        .get("host_node_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let _ = normalize_node_id_hex(host_pin, "host_node_id").map_err(|_| {
        fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            format!("peer {peer_label} returned malformed host_node_id pin"),
        )
    })?;
    Ok(())
}

#[derive(Debug, Clone)]
pub(super) struct HostedScreenLink {
    pub(super) daemon: String,
    pub(super) node: String,
    pub(super) session_id: String,
    pub(super) viewer_node_id: String,
    pub(super) generation: u64,
    pub(super) pending: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ViewedScreenLink {
    pub(super) daemon: String,
    pub(super) node: String,
    pub(super) session_id: String,
    pub(super) agent_owned: bool,
    pub(super) generation: u64,
}

pub(super) fn screen_answer_has_candidates(answer: &Value) -> bool {
    answer
        .get("candidates")
        .and_then(Value::as_array)
        .is_some_and(|c| !c.is_empty())
}
