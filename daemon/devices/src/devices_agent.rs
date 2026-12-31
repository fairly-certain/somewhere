//! Local `plugged-in-agent` Unix-socket IPC and peer helpers for [`super::devices`].
//! Seat v2 candidate sanitizing and screen offer/answer handling live in `devices/sanitize.rs`.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rand::Rng as _;
use serde_json::{Value, json};
use sw_federation::Peer;
use sw_kernel_types::{Code, EffectError, Reason};
use sw_transport::{ScreenPifsCapabilities, ScreenStartParams, ScreenVideoChromaCapabilities};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use super::devices::{agent_status, sanitize};

const AGENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_AGENT_LINE_BYTES: usize = 1024 * 1024;

pub(super) fn fail(code: Code, reason: &str, message: impl Into<String>) -> EffectError {
    EffectError {
        code,
        reason: Reason::read(reason.to_owned()),
        message: message.into(),
        retryable: false,
        chain: Vec::new(),
    }
}

/// A short synchronous lock that shrugs off poisoning; never held across an `.await`.
pub(super) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
    call_local_agent_at(None, req).await
}

pub(super) async fn call_local_agent_at(
    sock_override: Option<&Path>,
    req: &Value,
) -> Result<Value, EffectError> {
    let sock_path = match sock_override {
        Some(p) => p.to_path_buf(),
        None => match default_seat_socket_path() {
            Some(p) => p,
            None => {
                return Err(fail(
                    Code::Failed,
                    "SW_DEVICE_AGENT_UNAVAILABLE",
                    "could not determine plugged-in-agent seat.sock path",
                ));
            }
        },
    };
    let io_fut = async {
        let meta = std::fs::symlink_metadata(&sock_path)
            .map_err(|e| agent_status::local_unavailable_error(sock_override, &e))?;
        if meta.file_type().is_symlink() || (meta.mode() & 0o077) != 0 {
            return Err(fail(
                Code::DecisionDenied,
                "SW_DEVICE_AGENT_UNSAFE_SOCKET",
                "refusing symlink or group/world-accessible local plugged-in-agent socket",
            ));
        }
        let mut stream = UnixStream::connect(&sock_path)
            .await
            .map_err(|e| agent_status::local_unavailable_error(sock_override, &e))?;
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
        let mut resp: Value = serde_json::from_str(line.trim()).map_err(|e| {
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
        // Local seat listings expose the full descriptor as well as a summary.
        if req["op"] == "status" {
            if let Some(desc) = resp.get_mut("descriptor") {
                ScreenCapabilities::advertise(desc);
            } else if resp.get("protocol_version").is_some() {
                ScreenCapabilities::advertise(&mut resp);
            }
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

/// The host's OS permission report: `os_permissions`, or a legacy object `permissions`.
pub(super) fn os_permissions_of(desc: &Value) -> Option<&Value> {
    desc.get("os_permissions")
        .filter(|v| v.is_object())
        .or_else(|| desc.get("permissions").filter(|v| v.is_object()))
}

/// The capabilities swd itself implements: typed stops, and screen transport replacement
/// (`POST /v1/peers/seat/screen/replace`, D-022).
pub(super) const SWD_SCREEN_CAPABILITIES: [&str; 2] = ["typed_stop_v1", "screen_replace_v1"];

/// Additive metadata on the existing JSON offer, answer and status objects.
/// swd implements [`SWD_SCREEN_CAPABILITIES`]. Media features such as key_state_snapshot_v1
/// are advertised only when the local agent actually offers them.
#[derive(Debug, Default, serde::Deserialize, serde::Serialize)]
pub(super) struct ScreenCapabilities {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
}

impl ScreenCapabilities {
    fn read(value: &Value) -> Self {
        serde::Deserialize::deserialize(value).unwrap_or_default()
    }

    pub(super) fn advertise(value: &mut Value) {
        let mut features = Self::read(value);
        features.add_local_stop(value);
    }

    fn add_local_stop(&mut self, out: &mut Value) {
        for own in SWD_SCREEN_CAPABILITIES {
            if !self.capabilities.iter().any(|name| name == own) {
                self.capabilities.push(own.into());
            }
        }
        self.write_to(out);
    }

    fn write_to(&self, out: &mut Value) {
        if let Some(obj) = out.as_object_mut()
            && let Value::Object(fields) = json!(self)
        {
            obj.extend(fields);
        }
    }
}

pub(super) fn summarize_descriptor(desc: &Value) -> Value {
    let mut summary = json!({
        "protocol_version": desc.get("protocol_version").cloned().unwrap_or_else(|| json!(1)),
        "os": desc.get("os").cloned().unwrap_or_else(|| json!(std::env::consts::OS)),
        "form_factor": desc.get("form_factor").cloned().unwrap_or_else(|| json!("desktop")),
        "roles": desc.get("roles").cloned().unwrap_or_else(|| json!([])),
        "readiness": desc.get("readiness").cloned().unwrap_or_else(|| json!("unavailable")),
    });
    if let (Some(perms), Some(obj)) = (os_permissions_of(desc), summary.as_object_mut()) {
        drop(obj.insert("os_permissions".to_owned(), perms.clone()));
    }
    if let (Some(sources), Some(obj)) = (
        desc.get("sources").filter(|v| v.is_array()),
        summary.as_object_mut(),
    ) {
        drop(obj.insert("sources".to_owned(), sources.clone()));
    }
    ScreenCapabilities::read(desc).add_local_stop(&mut summary);
    summary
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
        Ok(Ok(summary)) => {
            let agent_running = summary
                .get("agent_running")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let default_readiness = if agent_running {
                "ready"
            } else {
                "unavailable"
            };
            let mut row = json!({
                "daemon": daemon,
                "display_name": display_name,
                "reachable": true,
                "agent_running": agent_running,
                "readiness": summary.get("readiness").and_then(Value::as_str).unwrap_or(default_readiness),
                "os": summary.get("os").and_then(Value::as_str).unwrap_or("unknown"),
                "form_factor": summary.get("form_factor").and_then(Value::as_str).unwrap_or("desktop"),
                "roles": summary.get("roles").cloned().unwrap_or_else(|| json!([])),
                "remembered_edge": remembered_edge,
            });
            if !agent_running
                && let (Some(err), Some(obj)) = (
                    summary.get("error").and_then(Value::as_str),
                    row.as_object_mut(),
                )
            {
                drop(obj.insert(
                    "error".to_owned(),
                    json!(agent_status::sanitize_peer_agent_error(err)),
                ));
            }
            if let (Some(perms), Some(obj)) = (
                summary.get("os_permissions").filter(|v| v.is_object()),
                row.as_object_mut(),
            ) {
                drop(obj.insert("os_permissions".to_owned(), perms.clone()));
            }
            if let (Some(sources), Some(obj)) = (
                summary.get("sources").filter(|v| v.is_array()),
                row.as_object_mut(),
            ) {
                drop(obj.insert("sources".to_owned(), sources.clone()));
            }
            if let (Some(controllers), Some(obj)) = (
                summary.get("known_controllers").and_then(Value::as_array),
                row.as_object_mut(),
            ) {
                let sanitized = sanitize_known_controllers(controllers);
                drop(obj.insert("known_controllers".to_owned(), Value::Array(sanitized)));
            }
            if let (Some(route), Some(obj)) = (
                summary.get("direct_route").filter(|v| v.is_object()),
                row.as_object_mut(),
            ) {
                drop(obj.insert("direct_route".to_owned(), route.clone()));
            }
            ScreenCapabilities::read(&summary).write_to(&mut row);
            row
        }
        Ok(Err(err)) if err.reason.as_str() == "SW_DEVICE_AGENT_UNAVAILABLE" => json!({
            "daemon": daemon,
            "display_name": display_name,
            "reachable": true,
            "agent_running": false,
            "readiness": "unavailable",
            "os": "unknown",
            "form_factor": "desktop",
            "roles": [],
            "remembered_edge": remembered_edge,
            "error": agent_status::sanitize_peer_agent_error(&err.message),
        }),
        Ok(Err(err)) => {
            let safe_msg = agent_status::sanitize_peer_agent_error(&err.message);
            unreachable_peer_row(daemon, display_name, remembered_edge, &safe_msg)
        }
        Err(_) => unreachable_peer_row(
            daemon,
            display_name,
            remembered_edge,
            "timed out probing peer seat status",
        ),
    }
}

fn sanitize_known_controllers(controllers: &[Value]) -> Vec<Value> {
    controllers
        .iter()
        .filter_map(|entry| {
            let mut obj = entry.as_object()?.clone();
            let spki = obj.get("controller_spki_b64")?.as_str()?;
            let key_id = obj.get("controller_key_id")?.as_str()?;
            let key = sw_transport::seat_crypto::ControllerKey::from_spki_b64(spki).ok()?;
            key.expect_key_id(key_id).ok()?;
            let code = sw_transport::seat_crypto::controller_short_code(spki).ok()?;
            let _ = obj.insert("verification_code".to_owned(), json!(code));
            Some(Value::Object(obj))
        })
        .collect()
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

pub(super) fn normalize_screen_source_mode(raw: &str) -> Result<&'static str, EffectError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "display" => Ok("display"),
        "virtual" => Ok("virtual"),
        "synthetic" => Ok("synthetic"),
        // The host picks: its display when one is attached, else a virtual one.
        "auto" => Ok("auto"),
        other => Err(fail(
            Code::Failed,
            "SW_INTENT_ARGUMENTS",
            format!(
                "invalid screen source_mode {other:?} (expected auto|display|virtual|synthetic)"
            ),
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

/// A local caller's malformed argument, reported as `SW_INTENT_ARGUMENTS`.
fn intent_args(err: EffectError) -> EffectError {
    fail(Code::Failed, "SW_INTENT_ARGUMENTS", err.message)
}

/// The normalized Seat v2 fields of a local `screen/start` request.
pub(super) struct ScreenSpec {
    pub(super) source_mode: &'static str,
    pub(super) viewer_node_id: Option<String>,
    pub(super) viewer_media_node_id: Option<String>,
    pub(super) pin_scheme: &'static str,
    pub(super) direction: &'static str,
    pub(super) permissions: &'static str,
    pub(super) allow_input: bool,
    pub(super) max_fps: Option<u32>,
    pub(super) video_chroma: Option<ScreenVideoChromaCapabilities>,
    pub(super) pifs_capabilities: Option<ScreenPifsCapabilities>,
    pub(super) viewer_link_local_ipv4: Option<std::net::Ipv4Addr>,
}

impl ScreenSpec {
    pub(super) fn parse(params: &ScreenStartParams) -> Result<Self, EffectError> {
        let node_id = |raw: &Option<String>, field: &str| {
            raw.as_deref()
                .map(|s| normalize_node_id_hex(s, field))
                .transpose()
        };
        let permissions = sanitize::normalize_screen_permission(
            params.permissions.as_deref(),
            params.allow_input,
        )
        .map_err(intent_args)?;
        let max_fps = sanitize::normalize_max_fps(params.max_fps).map_err(intent_args)?;
        let video_chroma = params.video_chroma;
        let viewer_link_local_ipv4 = params
            .viewer_link_local_ipv4
            .as_deref()
            .map(sw_transport::parse_viewer_link_local_ipv4)
            .transpose()
            .map_err(super::devices::seat_model::args)?;
        Ok(Self {
            source_mode: normalize_screen_source_mode(&params.source_mode)?,
            viewer_node_id: node_id(&params.viewer_node_id, "viewer_node_id")?,
            viewer_media_node_id: node_id(&params.viewer_media_node_id, "viewer_media_node_id")?,
            pin_scheme: sanitize::normalize_pin_scheme(params.pin_scheme.as_deref())
                .map_err(intent_args)?,
            direction: sanitize::normalize_screen_direction(params.direction.as_deref())
                .map_err(intent_args)?,
            permissions,
            allow_input: permissions == "interactive",
            max_fps,
            video_chroma,
            pifs_capabilities: params.pifs_capabilities,
            viewer_link_local_ipv4,
        })
    }
}

/// The agent-prepared v2 offer with its binding token and expiry; anything else fails closed.
pub(super) fn agent_screen_offer(prep: &Value) -> Result<(Value, String, u64), EffectError> {
    let protocol = |msg: &str| fail(Code::Failed, "SW_DEVICE_SEAT_PROTOCOL", msg.to_owned());
    let offer = prep
        .get("offer")
        .cloned()
        .ok_or_else(|| protocol("local plugged-in-agent did not return a screen offer"))?;
    if offer.get("protocol_version").and_then(Value::as_u64)
        != Some(sanitize::SCREEN_PROTOCOL_VERSION)
    {
        return Err(protocol(
            "local plugged-in-agent returned a screen offer that is not seat protocol v2",
        ));
    }
    let token = offer
        .get("session_binding_token")
        .or_else(|| prep.get("session_binding_token"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            protocol("local plugged-in-agent screen offer has no session_binding_token")
        })?;
    let token = sanitize::normalize_binding_token(token)?;
    let expires = offer
        .get("expires_at_unix_s")
        .and_then(Value::as_u64)
        .ok_or_else(|| protocol("local plugged-in-agent screen offer has no expires_at_unix_s"))?;
    Ok((offer, token, expires))
}

#[derive(Debug, Clone)]
pub(super) struct HostedScreenLink {
    pub(super) daemon: String,
    pub(super) node: String,
    pub(super) session_id: String,
    pub(super) viewer_node_id: String,
    pub(super) owner_client_device_id: Option<String>,
    /// The verified P-256 controller whose grant admitted this session, if a device's.
    pub(super) controller_key_id: Option<String>,
    pub(super) generation: u64,
    pub(super) pending: bool,
    /// The exact seat whose grant admitted the session; `None` on a pre-D-022 record.
    pub(super) seat: Option<String>,
    /// Whether the admitting grant let the session take input; `None` on a pre-D-022 record.
    pub(super) allow_input: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct ViewedScreenLink {
    pub(super) daemon: String,
    pub(super) node: String,
    pub(super) session_id: String,
    pub(super) owner_client_device_id: Option<String>,
    pub(super) agent_owned: bool,
    pub(super) generation: u64,
}

/// Strips host-local socket paths and binding tokens from a descriptor before returning it to
/// an enrolled remote client device on `GET /v1/devices/seats`.
pub(super) fn sanitize_remote_descriptor(desc: &Value) -> Value {
    let mut out = desc.clone();
    if let Some(obj) = out.as_object_mut() {
        let _ = obj.remove("socket_path");
        let _ = obj.remove("session_binding_token");
        for nested in ["active_session", "active_screen_session"] {
            if let Some(inner) = obj.get_mut(nested).and_then(Value::as_object_mut) {
                let _ = inner.remove("session_binding_token");
            }
        }
        for more in obj
            .get_mut("more_screen_sessions")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .filter_map(Value::as_object_mut)
        {
            let _ = more.remove("session_binding_token");
        }
    }
    out
}
