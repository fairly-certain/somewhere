//! Seat Wire Protocol v2 candidate sanitizer and screen offer/answer/grant builders
//! (ADR-004 §3–§5, `W1-07a`).
//!
//! Every peer-supplied candidate list passes through one fail-closed path, for offers and
//! answers alike: a malformed entry, an unknown `kind` or key, `port == 0`, a duplicate, or a
//! `SocketAddr` shared between `control_candidates` and `media_candidates` rejects the whole
//! message with `SW_DEVICE_SEAT_PROTOCOL`. Well-formed entries whose IP falls outside the
//! allowlists (loopback, metadata, public-reserved, unverified Tailscale) are stripped, so a
//! malicious peer can never steer a `HostDialsViewer` dial at `169.254.169.254` or `127.0.0.1`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use serde_json::{Map, Value, json};
use sw_federation::Peer;
use sw_kernel::{Code, EffectError};
use sw_transport::{ScreenPifsCapabilities, ScreenVideoChromaCapabilities};

use crate::serve::devices_agent::{fail, generate_session_id};

pub(crate) const SCREEN_PROTOCOL_VERSION: u64 = 2;
pub(crate) const SCREEN_OFFER_TTL_SECS: u64 = 30;
pub(crate) const MAX_VALIDATED_CANDIDATES: usize = 8;
/// Upper bound on raw entries per role list before any filtering (bounds the duplicate scan).
const MAX_RAW_CANDIDATES: usize = 64;
const MAX_SESSION_ID_LEN: usize = 128;

const PROTOCOL: &str = "SW_DEVICE_SEAT_PROTOCOL";
pub(super) const NO_CANDIDATES: &str = "SW_DEVICE_SEAT_NO_CANDIDATES";

const PIN_CERT_V1: &str = "cert_der_sha256_v1";
const PIN_SPKI_V2: &str = "spki_der_sha256_v2";
pub(crate) const VIEWER_DIALS_HOST: &str = "viewer_dials_host";
pub(crate) const HOST_DIALS_VIEWER: &str = "host_dials_viewer";
const VIEW_ONLY: &str = "view_only";
const INTERACTIVE: &str = "interactive";

const AWS_METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const ECS_METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 170, 2);
const EC2_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn protocol_err(message: impl Into<String>) -> EffectError {
    fail(Code::Failed, PROTOCOL, message)
}

/// `Err(SW_DEVICE_SEAT_PROTOCOL)` unless `ok`.
pub(super) fn ensure(ok: bool, message: impl Into<String>) -> Result<(), EffectError> {
    if ok {
        Ok(())
    } else {
        Err(protocol_err(message))
    }
}

// ---------------------------------------------------------------------------------------------
// IP allowlists
// ---------------------------------------------------------------------------------------------

/// Tailscale CGNAT range `100.64.0.0/10`.
pub(crate) fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Tailscale ULA range `fd7a:115c:a1e0::/48`.
pub(crate) fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

pub(crate) fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailscale_ipv4(v4),
        IpAddr::V6(v6) => is_tailscale_ipv6(v6),
    }
}

/// RFC 1918 plus link-local `169.254.0.0/16`, minus cloud/container metadata endpoints.
/// Everything else (loopback, CGNAT, multicast, documentation, public) is denied.
pub(crate) fn is_allowed_direct_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip != AWS_METADATA_V4 && ip != ECS_METADATA_V4 && (ip.is_private() || ip.is_link_local())
}

/// ULA `fc00::/7`, link-local `fe80::/10` and global unicast `2000::/3`, minus Tailscale,
/// EC2 metadata, IPv4-mapped, documentation, 6to4 and the IETF special block `2001::/23`
/// (Teredo `2001::/32` and benchmarking `2001:2::/48` included).
pub(crate) fn is_allowed_direct_lan_ipv6(ip: Ipv6Addr) -> bool {
    if ip.to_ipv4_mapped().is_some() || is_tailscale_ipv6(ip) || ip == EC2_METADATA_V6 {
        return false;
    }
    let s = ip.segments();
    let ula = (s[0] & 0xfe00) == 0xfc00;
    let documentation = s[0] == 0x2001 && s[1] == 0x0db8;
    let ietf_special = s[0] == 0x2001 && s[1] < 0x0200;
    let six_to_four = s[0] == 0x2002;
    let gua = (s[0] & 0xe000) == 0x2000 && !documentation && !six_to_four && !ietf_special;
    ula || gua || is_link_local(IpAddr::V6(ip))
}

pub(crate) fn is_allowed_direct_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_direct_lan_ipv4(v4),
        IpAddr::V6(v6) => is_allowed_direct_lan_ipv6(v6),
    }
}

pub(super) fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Zeroes `scope_id` and `flowinfo` on IPv6: interface indices mean nothing on a remote OS.
pub(crate) fn normalize_wire_socket_addr(sock: SocketAddr) -> SocketAddr {
    match sock {
        SocketAddr::V4(_) => sock,
        SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
    }
}

// ---------------------------------------------------------------------------------------------
// Field normalizers
// ---------------------------------------------------------------------------------------------

fn normalize_enum(
    raw: Option<&str>,
    default: &'static str,
    allowed: &[&'static str],
    field: &str,
) -> Result<&'static str, EffectError> {
    let Some(raw) = raw else { return Ok(default) };
    let lowered = raw.trim().to_ascii_lowercase();
    let found = allowed.iter().copied().find(|v| *v == lowered);
    found.ok_or_else(|| protocol_err(format!("invalid {field} {raw:?} ({})", allowed.join("|"))))
}

pub(crate) fn normalize_pin_scheme(raw: Option<&str>) -> Result<&'static str, EffectError> {
    normalize_enum(raw, PIN_SPKI_V2, &[PIN_CERT_V1, PIN_SPKI_V2], "pin_scheme")
}

pub(crate) fn normalize_screen_direction(raw: Option<&str>) -> Result<&'static str, EffectError> {
    let allowed = [VIEWER_DIALS_HOST, HOST_DIALS_VIEWER];
    normalize_enum(raw, VIEWER_DIALS_HOST, &allowed, "direction")
}

/// `None` derives the scope from `allow_input`; an explicit `interactive` without
/// `allow_input` is an escalation and fails closed. `view_only` is always acceptable.
pub(crate) fn normalize_screen_permission(
    raw: Option<&str>,
    allow_input: bool,
) -> Result<&'static str, EffectError> {
    let default = if allow_input { INTERACTIVE } else { VIEW_ONLY };
    let perm = normalize_enum(raw, default, &[VIEW_ONLY, INTERACTIVE], "permissions")?;
    ensure(
        perm == VIEW_ONLY || allow_input,
        "permissions \"interactive\" requires allow_input == true",
    )?;
    Ok(perm)
}

fn normalize_hex(raw: &str, len: usize, field: &str) -> Result<String, EffectError> {
    let trimmed = raw.trim();
    let ok = trimmed.len() == len && trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    ensure(
        ok,
        format!("{field} must be exactly {len} ASCII hexadecimal characters"),
    )?;
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn normalize_binding_token(raw: &str) -> Result<String, EffectError> {
    normalize_hex(raw, 32, "session_binding_token")
}

/// 16 CSPRNG bytes as 32 lowercase hex characters.
pub(crate) fn generate_binding_token() -> String {
    generate_session_id("")
}

pub(crate) fn normalize_node_id_hex(raw: &str, field: &str) -> Result<String, EffectError> {
    normalize_hex(raw, 64, field)
}

pub(super) fn str_field<'v>(msg: &'v Value, key: &str) -> Result<Option<&'v str>, EffectError> {
    match msg.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(protocol_err(format!("{key} must be a string"))),
    }
}

fn required_str<'v>(msg: &'v Value, key: &str) -> Result<&'v str, EffectError> {
    str_field(msg, key)?.ok_or_else(|| protocol_err(format!("missing {key}")))
}

fn bool_field(msg: &Value, key: &str) -> Result<bool, EffectError> {
    match msg.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(protocol_err(format!("{key} must be a boolean"))),
    }
}

/// A required 64-hex node ID and its optional media-leg sibling, both lowercased.
pub(super) fn node_ids(
    msg: &Value,
    field: &str,
    media: &str,
) -> Result<(String, Option<String>), EffectError> {
    let id = normalize_node_id_hex(required_str(msg, field)?, field)?;
    let media_id = str_field(msg, media)?.map(|raw| normalize_node_id_hex(raw, media));
    Ok((id, media_id.transpose()?))
}

pub(super) fn required_session_id(msg: &Value) -> Result<&str, EffectError> {
    let raw = required_str(msg, "session_id")?;
    let ok = !raw.is_empty()
        && raw.len() <= MAX_SESSION_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ensure(
        ok,
        "session_id must be 1..=128 ASCII alphanumeric, '-' or '_'",
    )?;
    Ok(raw)
}

pub(super) fn require_protocol_version(msg: &Value, min: u64, max: u64) -> Result<(), EffectError> {
    let got = msg.get("protocol_version").and_then(Value::as_u64);
    ensure(
        got.is_some_and(|v| (min..=max).contains(&v)),
        format!("unsupported seat protocol_version {got:?} (expected {min}..={max})"),
    )
}

fn object_mut(msg: &mut Value) -> Result<&mut Map<String, Value>, EffectError> {
    msg.as_object_mut()
        .ok_or_else(|| protocol_err("seat message must be a JSON object"))
}

/// Writes normalized fields back; `None` values are left untouched.
pub(super) fn put(msg: &mut Value, fields: Vec<(&str, Option<Value>)>) -> Result<(), EffectError> {
    let obj = object_mut(msg)?;
    for (key, value) in fields {
        if let Some(value) = value {
            obj.insert(key.to_owned(), value);
        }
    }
    Ok(())
}

/// The v2 answer's screen scope: a string, or absent to derive it from `allow_input`. Host OS
/// permissions live in `os_permissions`, so an object here fails closed.
pub(super) fn screen_permission_of(msg: &Value) -> Result<&'static str, EffectError> {
    let allow_input = bool_field(msg, "allow_input")?;
    match msg.get("permissions") {
        Some(Value::String(s)) => normalize_screen_permission(Some(s), allow_input),
        None | Some(Value::Null) => normalize_screen_permission(None, allow_input),
        Some(_) => Err(protocol_err("permissions must be a string")),
    }
}

// ---------------------------------------------------------------------------------------------
// Candidate sanitizer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CandKind {
    DirectLan,
    Tailscale,
}

pub(super) type Cand = (SocketAddr, CandKind);

fn parse_peer_ip(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    let host = match s.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None if s.parse::<IpAddr>().is_ok() => s,
        None => s.rsplit_once(':').map_or(s, |(h, _)| h),
    };
    host.parse::<IpAddr>().ok()
}

/// Verified Tailscale IPs (from `LocalApi::status`) plus a numeric Tailscale `peer.address`.
fn allowed_tailscale_ips(peer: &Peer, verified_ts_ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut allowed: Vec<IpAddr> = Vec::new();
    let from_peer = peer.address.as_deref().and_then(parse_peer_ip);
    for ip in verified_ts_ips.iter().copied().chain(from_peer) {
        if is_tailscale_ip(ip) && !allowed.contains(&ip) {
            allowed.push(ip);
        }
    }
    allowed
}

/// `first` followed by every address in `more` not already listed.
pub(crate) fn merge_ips(first: Option<IpAddr>, more: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = first.into_iter().collect();
    for ip in more {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Parses one role list strictly. Absent or `null` is empty; anything malformed fails closed.
pub(super) fn parse_candidate_list(msg: &Value, key: &str) -> Result<Vec<Cand>, EffectError> {
    let arr = match msg.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(arr)) => arr,
        Some(_) => return Err(protocol_err(format!("{key} must be a JSON array"))),
    };
    let n = arr.len();
    ensure(
        n <= MAX_RAW_CANDIDATES,
        format!("{key} has {n} entries (max {MAX_RAW_CANDIDATES})"),
    )?;
    let mut out: Vec<Cand> = Vec::with_capacity(arr.len());
    for (i, entry) in arr.iter().enumerate() {
        let obj = entry
            .as_object()
            .ok_or_else(|| protocol_err(format!("{key}[{i}] not an object")))?;
        let extra = obj.keys().find(|k| *k != "addr" && *k != "kind");
        ensure(
            extra.is_none(),
            format!("{key}[{i}] has unknown key {extra:?}"),
        )?;
        let kind = match obj.get("kind").and_then(Value::as_str) {
            Some("direct_lan") => CandKind::DirectLan,
            Some("tailscale") => CandKind::Tailscale,
            other => {
                return Err(protocol_err(format!(
                    "{key}[{i}] has unknown kind {other:?}"
                )));
            }
        };
        let parsed = obj
            .get("addr")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().parse().ok());
        let addr: SocketAddr =
            parsed.ok_or_else(|| protocol_err(format!("{key}[{i}] bad addr")))?;
        ensure(addr.port() != 0, format!("{key}[{i}] has port 0"))?;
        let addr = normalize_wire_socket_addr(addr);
        ensure(
            !out.iter().any(|(a, _)| *a == addr),
            format!("{key} repeats {addr}"),
        )?;
        out.push((addr, kind));
    }
    Ok(out)
}

/// Strips untrusted IPs, ranks link-local last (stable) and caps the list.
fn admit_candidates(raw: Vec<Cand>, allowed_ts: &[IpAddr]) -> Vec<Cand> {
    let mut kept: Vec<Cand> = raw
        .into_iter()
        .filter(|(addr, kind)| match kind {
            CandKind::Tailscale => is_tailscale_ip(addr.ip()) && allowed_ts.contains(&addr.ip()),
            CandKind::DirectLan => is_allowed_direct_lan_ip(addr.ip()),
        })
        .collect();
    kept.sort_by_key(|(addr, kind)| *kind == CandKind::DirectLan && is_link_local(addr.ip()));
    kept.truncate(MAX_VALIDATED_CANDIDATES);
    kept
}

/// Appends a verified Tailscale candidate on the port of the first *kept* candidate, never on
/// the port of a dropped one, and never colliding with the other role's list.
pub(super) fn synthesize_tailscale(kept: &mut Vec<Cand>, other: &[Cand], allowed_ts: &[IpAddr]) {
    let has_ts = kept.iter().any(|(_, k)| *k == CandKind::Tailscale);
    let (Some(&ts_ip), Some(&(first, _))) = (allowed_ts.first(), kept.first()) else {
        return;
    };
    let addr = normalize_wire_socket_addr(SocketAddr::new(ts_ip, first.port()));
    let collides = other.iter().chain(kept.iter()).any(|(a, _)| *a == addr);
    if !has_ts && !collides && kept.len() < MAX_VALIDATED_CANDIDATES {
        kept.push((addr, CandKind::Tailscale));
    }
}

pub(super) fn candidates_json(cands: &[Cand]) -> Value {
    let kind = |k: CandKind| {
        if k == CandKind::Tailscale {
            "tailscale"
        } else {
            "direct_lan"
        }
    };
    cands
        .iter()
        .map(|(a, k)| json!({ "addr": a.to_string(), "kind": kind(*k) }))
        .collect()
}

/// Symmetric fail-closed sanitizer for Seat v2 `control_candidates` / `media_candidates`,
/// applied identically to screen offers and answers.
pub(crate) fn sanitize_seat_candidates(
    msg: &mut Value,
    peer: &Peer,
    verified_ts_ips: &[IpAddr],
    require_candidates: bool,
) -> Result<(), EffectError> {
    let allowed_ts = allowed_tailscale_ips(peer, verified_ts_ips);
    sanitize_roles(msg, &allowed_ts, require_candidates)
}

/// The local viewer's own `HostDialsViewer` listeners, through the same fail-closed path;
/// a `tailscale` entry must be one of this host's own tailnet addresses.
pub(crate) fn sanitize_local_candidates(
    control: &[Value],
    media: &[Value],
    own_ts_ips: &[IpAddr],
) -> Result<(Vec<Value>, Vec<Value>), EffectError> {
    let mut msg = json!({
        "protocol_version": SCREEN_PROTOCOL_VERSION,
        "control_candidates": control,
        "media_candidates": media,
    });
    let allowed_ts: Vec<IpAddr> = own_ts_ips
        .iter()
        .copied()
        .filter(|ip| is_tailscale_ip(*ip))
        .collect();
    sanitize_roles(&mut msg, &allowed_ts, true)?;
    let list = |key: &str| msg[key].as_array().cloned().unwrap_or_default();
    Ok((list("control_candidates"), list("media_candidates")))
}

fn sanitize_roles(
    msg: &mut Value,
    allowed_ts: &[IpAddr],
    require_candidates: bool,
) -> Result<(), EffectError> {
    require_protocol_version(msg, SCREEN_PROTOCOL_VERSION, SCREEN_PROTOCOL_VERSION)?;
    ensure(
        msg.get("candidates").is_none_or(Value::is_null),
        "legacy `candidates` is not accepted on seat protocol v2",
    )?;
    let control_raw = parse_candidate_list(msg, "control_candidates")?;
    let media_raw = parse_candidate_list(msg, "media_candidates")?;
    let shared = control_raw
        .iter()
        .find(|(c, _)| media_raw.iter().any(|(m, _)| m == c));
    ensure(
        shared.is_none(),
        format!("{shared:?} appears in both control_candidates and media_candidates"),
    )?;

    let mut control = admit_candidates(control_raw, allowed_ts);
    let mut media = admit_candidates(media_raw, allowed_ts);
    synthesize_tailscale(&mut control, &media, allowed_ts);
    synthesize_tailscale(&mut media, &control, allowed_ts);

    if require_candidates && (control.is_empty() || media.is_empty()) {
        let (c, m) = (control.len(), media.len());
        let message =
            format!("no dialable candidates survived sanitization (control {c}, media {m})");
        return Err(fail(Code::Failed, NO_CANDIDATES, message));
    }
    put(
        msg,
        vec![
            ("control_candidates", Some(candidates_json(&control))),
            ("media_candidates", Some(candidates_json(&media))),
        ],
    )
}

/// KVM `SeatAnswer` (`protocol_version` 1..=2) single-list sanitizer with the same allowlists
/// and fail-closed parsing as [`sanitize_seat_candidates`].
pub(crate) fn sanitize_kvm_candidates(
    answer: &mut Value,
    peer: &Peer,
    verified_ts_ips: &[IpAddr],
) -> Result<(), EffectError> {
    require_protocol_version(answer, 1, 2)?;
    let raw = parse_candidate_list(answer, "candidates")?;
    let allowed_ts = allowed_tailscale_ips(peer, verified_ts_ips);
    let mut kept = admit_candidates(raw, &allowed_ts);
    synthesize_tailscale(&mut kept, &[], &allowed_ts);
    put(answer, vec![("candidates", Some(candidates_json(&kept)))])
}

// ---------------------------------------------------------------------------------------------
// Screen v2 offer / answer / grant
// ---------------------------------------------------------------------------------------------

pub(crate) use super::sanitize_self::{
    DirectScreenOfferParams, build_direct_screen_offer, normalize_max_fps,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedScreenOffer {
    pub(crate) session_id: String,
    pub(crate) viewer_node_id: String,
    pub(crate) viewer_media_node_id: Option<String>,
    pub(crate) pin_scheme: &'static str,
    pub(crate) direction: &'static str,
    pub(crate) permissions: &'static str,
    pub(crate) allow_input: bool,
    pub(crate) max_fps: Option<u32>,
    pub(crate) video_chroma: Option<ScreenVideoChromaCapabilities>,
    pub(crate) pifs_capabilities: Option<ScreenPifsCapabilities>,
    pub(crate) session_binding_token: String,
    pub(crate) expires_at_unix_s: u64,
}

/// Validates an inbound v2 offer and rewrites its normalized fields and candidates in place.
/// Under `host_dials_viewer` the host dials the offer's candidates, so they must survive.
pub(crate) fn validate_screen_offer(
    offer: &mut Value,
    peer: &Peer,
    verified_ts_ips: &[IpAddr],
) -> Result<ValidatedScreenOffer, EffectError> {
    require_protocol_version(offer, SCREEN_PROTOCOL_VERSION, SCREEN_PROTOCOL_VERSION)?;
    let session_id = required_session_id(offer)?.to_owned();
    let (viewer_node_id, viewer_media_node_id) =
        node_ids(offer, "viewer_node_id", "viewer_media_node_id")?;
    let pin_scheme = normalize_pin_scheme(str_field(offer, "pin_scheme")?)?;
    let direction = normalize_screen_direction(str_field(offer, "direction")?)?;
    let allow_input = bool_field(offer, "allow_input")?;
    let permissions = normalize_screen_permission(str_field(offer, "permissions")?, allow_input)?;
    let max_fps = super::sanitize_self::parse_optional_max_fps(offer)?;
    let video_chroma = super::sanitize_self::parse_optional_video_chroma(offer)?;
    let pifs_capabilities = super::sanitize_self::parse_optional_pifs_capabilities(offer)?;
    let token = normalize_binding_token(required_str(offer, "session_binding_token")?)?;
    let expires = offer.get("expires_at_unix_s").and_then(Value::as_u64);
    let expires_at_unix_s = expires.ok_or_else(|| protocol_err("invalid expires_at_unix_s"))?;
    let iroh = super::seat_iroh::sanitize_iroh_field(offer)?;
    let dials = direction == HOST_DIALS_VIEWER && iroh.is_none();
    sanitize_seat_candidates(offer, peer, verified_ts_ips, dials)?;
    super::sanitize_self::apply_optional_offer_fields(
        offer,
        viewer_media_node_id.as_deref(),
        max_fps,
        pifs_capabilities,
        video_chroma,
    );
    put(
        offer,
        vec![
            ("viewer_node_id", Some(json!(viewer_node_id))),
            ("pin_scheme", Some(json!(pin_scheme))),
            ("direction", Some(json!(direction))),
            ("permissions", Some(json!(permissions))),
            ("session_binding_token", Some(json!(token))),
        ],
    )?;
    Ok(ValidatedScreenOffer {
        session_id,
        viewer_node_id,
        viewer_media_node_id,
        pin_scheme,
        direction,
        permissions,
        allow_input,
        max_fps,
        video_chroma,
        pifs_capabilities,
        session_binding_token: token,
        expires_at_unix_s,
    })
}

/// Validates the host's v2 answer and rewrites its normalized fields and candidates in place.
/// Under `viewer_dials_host` the viewer dials the answer's candidates, so they must survive.
pub(crate) fn validate_screen_answer(
    answer: &mut Value,
    expected_session_id: &str,
    expected_direction: &str,
    peer: &Peer,
    peer_label: &str,
    verified_ts_ips: &[IpAddr],
) -> Result<(), EffectError> {
    match answer
        .get("readiness")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "ready" => {}
        "needs_consent" => {
            let message = format!("peer {peer_label} needs Screen Recording permission first");
            return Err(fail(Code::Failed, "SW_DEVICE_PERMISSION_REQUIRED", message));
        }
        other => {
            let message = format!("peer {peer_label} screen seat is not ready ({other:?})");
            return Err(fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_SEAT_UNAVAILABLE",
                message,
            ));
        }
    }
    require_protocol_version(answer, SCREEN_PROTOCOL_VERSION, SCREEN_PROTOCOL_VERSION)?;
    ensure(
        required_session_id(answer)? == expected_session_id,
        format!("peer {peer_label} answered a different session_id"),
    )?;
    let (host_node_id, host_media_node_id) =
        node_ids(answer, "host_node_id", "host_media_node_id")?;
    let pin_scheme = normalize_pin_scheme(str_field(answer, "pin_scheme")?)?;
    let expected = normalize_screen_direction(Some(expected_direction))?;
    let direction = normalize_screen_direction(str_field(answer, "direction")?)?;
    ensure(
        direction == expected,
        format!("peer {peer_label} answered direction {direction} for a {expected} offer"),
    )?;
    let permissions = screen_permission_of(answer)?;
    ensure(
        answer
            .get("session_binding_token")
            .is_none_or(Value::is_null),
        format!("peer {peer_label} echoed session_binding_token in its answer"),
    )?;
    let negotiated_chroma =
        super::sanitize_self::parse_optional_negotiated_chroma(answer, "negotiated_chroma")?;
    let video_chroma = super::sanitize_self::parse_optional_video_chroma(answer)?;
    let iroh = super::seat_iroh::sanitize_iroh_field(answer)?;
    let dials = expected == VIEWER_DIALS_HOST && iroh.is_none();
    sanitize_seat_candidates(answer, peer, verified_ts_ips, dials)?;
    if answer.get("video_chroma").is_some_and(Value::is_null)
        && let Some(obj) = answer.as_object_mut()
    {
        let _ = obj.remove("video_chroma");
    }
    put(
        answer,
        vec![
            ("host_node_id", Some(json!(host_node_id))),
            ("host_media_node_id", host_media_node_id.map(|m| json!(m))),
            ("pin_scheme", Some(json!(pin_scheme))),
            ("direction", Some(json!(direction))),
            ("permissions", Some(json!(permissions))),
            ("negotiated_chroma", negotiated_chroma.map(|c| json!(c))),
            ("video_chroma", video_chroma.map(|c| json!(c))),
        ],
    )
}

/// Builds the viewer's `ViewerSessionGrant` from an answer already passed through
/// [`validate_screen_answer`]. Field names match `plugged_in_protocol::seat::ViewerSessionGrant`.
pub(crate) fn build_viewer_session_grant(
    answer: &Value,
    peer_label: &str,
    session_binding_token: &str,
    expires_at_unix_s: u64,
) -> Result<Value, EffectError> {
    let (host_node_id, host_media_node_id) =
        node_ids(answer, "host_node_id", "host_media_node_id")?;
    let role_list = |key: &str| match answer.get(key) {
        None | Some(Value::Null) => Ok(json!([])),
        Some(v @ Value::Array(_)) => Ok(v.clone()),
        Some(_) => Err(protocol_err(format!("{key} must be a JSON array"))),
    };
    let mut grant = json!({
        "session_id": required_session_id(answer)?,
        "host_label": peer_label,
        "host_node_id": host_node_id,
        "pin_scheme": normalize_pin_scheme(str_field(answer, "pin_scheme")?)?,
        "direction": normalize_screen_direction(str_field(answer, "direction")?)?,
        "permissions": screen_permission_of(answer)?,
        "control_candidates": role_list("control_candidates")?,
        "media_candidates": role_list("media_candidates")?,
        "session_binding_token": normalize_binding_token(session_binding_token)?,
        "expires_at_unix_s": expires_at_unix_s,
    });
    let negotiated_chroma =
        super::sanitize_self::parse_optional_negotiated_chroma(answer, "negotiated_chroma")?;
    let iroh = answer.get("iroh").filter(|v| !v.is_null()).cloned();
    put(
        &mut grant,
        vec![
            ("host_media_node_id", host_media_node_id.map(|m| json!(m))),
            ("negotiated_chroma", negotiated_chroma.map(|c| json!(c))),
            ("iroh", iroh),
        ],
    )?;
    Ok(grant)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use serde_json::{Value, json};
    use sw_federation::Peer;

    use super::*;

    const NODE: &str = "ABCDEFabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123";
    const TOKEN: &str = "0123456789ABCDEF0123456789abcdef";

    fn peer(address: Option<&str>) -> Peer {
        serde_json::from_value(json!({
            "daemon": "dmn_remote",
            "epoch": 1,
            "node": "node_remote",
            "display_name": "Remote Mac",
            "address": address,
            "roles": ["authority"],
            "this": false,
            "enrolled_at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn cand(addr: &str, kind: &str) -> Value {
        json!({ "addr": addr, "kind": kind })
    }

    fn v2(control: Vec<Value>, media: Vec<Value>) -> Value {
        json!({ "protocol_version": 2, "control_candidates": control, "media_candidates": media })
    }

    fn addrs(msg: &Value, key: &str) -> Vec<String> {
        msg[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                format!(
                    "{}|{}",
                    c["addr"].as_str().unwrap(),
                    c["kind"].as_str().unwrap()
                )
            })
            .collect()
    }

    fn reason(err: &EffectError) -> String {
        format!("{:?}", err.reason)
    }

    fn assert_reason(res: Result<impl std::fmt::Debug, EffectError>, want: &str) {
        let err = res.unwrap_err();
        assert!(reason(&err).contains(want), "want {want}, got {err:?}");
    }

    #[test]
    fn ipv4_direct_lan_allowlist() {
        for ok in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "169.254.10.20",
        ] {
            assert!(
                is_allowed_direct_lan_ipv4(ok.parse().unwrap()),
                "{ok} should be allowed"
            );
        }
        for deny in [
            "169.254.169.254",
            "169.254.170.2",
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "100.64.0.5",
            "8.8.8.8",
            "172.32.0.1",
        ] {
            assert!(
                !is_allowed_direct_lan_ipv4(deny.parse().unwrap()),
                "{deny} should be denied"
            );
        }
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 127, 1, 1)));
        assert!(!is_tailscale_ipv4(Ipv4Addr::new(100, 128, 0, 1)));
    }

    #[test]
    fn ipv6_direct_lan_allowlist() {
        for ok in ["fd12::1", "fe80::1", "2606:4700::1", "fc00::5"] {
            assert!(
                is_allowed_direct_lan_ipv6(ok.parse().unwrap()),
                "{ok} should be allowed"
            );
        }
        for deny in [
            "::1",
            "::",
            "::ffff:10.0.0.1",
            "ff02::1",
            "fd7a:115c:a1e0::1",
            "fd00:ec2::254",
            "2001:db8::1",
            "2002:c000:0201::1",
            "2001:0::1",
            "2001:2::1",
            "64:ff9b::1",
        ] {
            assert!(
                !is_allowed_direct_lan_ipv6(deny.parse().unwrap()),
                "{deny} should be denied"
            );
        }
        assert!(is_tailscale_ipv6(
            "fd7a:115c:a1e0::abcd".parse::<Ipv6Addr>().unwrap()
        ));
    }

    #[test]
    fn link_local_scope_is_zeroed_and_ranked_after_ula_and_gua() {
        let mut msg = v2(
            vec![
                cand("[fe80::1%7]:5000", "direct_lan"),
                cand("169.254.10.20:5001", "direct_lan"),
                cand("[fd12::1]:5002", "direct_lan"),
                cand("[2606:4700::1]:5003", "direct_lan"),
                cand("192.168.1.2:5004", "direct_lan"),
            ],
            vec![cand("192.168.1.2:6000", "direct_lan")],
        );
        sanitize_seat_candidates(&mut msg, &peer(None), &[], true).unwrap();
        assert_eq!(
            addrs(&msg, "control_candidates"),
            vec![
                "[fd12::1]:5002|direct_lan",
                "[2606:4700::1]:5003|direct_lan",
                "192.168.1.2:5004|direct_lan",
                "[fe80::1]:5000|direct_lan",
                "169.254.10.20:5001|direct_lan",
            ]
        );
    }

    #[test]
    fn forbidden_ips_are_stripped() {
        let forbidden = [
            "169.254.169.254:5000",
            "169.254.170.2:5001",
            "127.0.0.1:5002",
            "[::1]:5003",
            "8.8.8.8:5004",
            "[::ffff:10.0.0.1]:5005",
            "[fd00:ec2::254]:5006",
        ];
        let mut control: Vec<Value> = forbidden.iter().map(|a| cand(a, "direct_lan")).collect();
        control.push(cand("100.64.9.9:5007", "tailscale"));
        control.push(cand("10.0.0.2:5008", "direct_lan"));
        let mut msg = v2(control, vec![]);
        sanitize_seat_candidates(&mut msg, &peer(None), &[], false).unwrap();
        assert_eq!(
            addrs(&msg, "control_candidates"),
            vec!["10.0.0.2:5008|direct_lan"]
        );
        assert!(addrs(&msg, "media_candidates").is_empty());
    }

    #[test]
    fn verified_tailscale_ips_are_admitted_and_spoofs_stripped() {
        let ts4: IpAddr = "100.100.1.2".parse().unwrap();
        let ts6: IpAddr = "fd7a:115c:a1e0::42".parse().unwrap();
        let mut msg = v2(
            vec![
                cand("100.100.1.2:7000", "tailscale"),
                cand("100.64.66.66:7001", "tailscale"),
            ],
            vec![cand("[fd7a:115c:a1e0::42]:7002", "tailscale")],
        );
        // MagicDNS name in peer.address: the caller resolved it into verified_ts_ips.
        sanitize_seat_candidates(
            &mut msg,
            &peer(Some("remote-mac.tail-scale.ts.net")),
            &[ts4, ts6],
            true,
        )
        .unwrap();
        assert_eq!(
            addrs(&msg, "control_candidates"),
            vec!["100.100.1.2:7000|tailscale"]
        );
        assert_eq!(
            addrs(&msg, "media_candidates"),
            vec!["[fd7a:115c:a1e0::42]:7002|tailscale"]
        );

        // A numeric peer.address (with scheme and port) also counts.
        let mut msg = v2(vec![cand("100.101.0.1:7100", "tailscale")], vec![]);
        sanitize_seat_candidates(
            &mut msg,
            &peer(Some("https://100.101.0.1:7443")),
            &[],
            false,
        )
        .unwrap();
        assert_eq!(
            addrs(&msg, "control_candidates"),
            vec!["100.101.0.1:7100|tailscale"]
        );
        let mut msg = v2(vec![cand("[fd7a:115c:a1e0::9]:7100", "tailscale")], vec![]);
        sanitize_seat_candidates(
            &mut msg,
            &peer(Some("https://[fd7a:115c:a1e0::9]:7443")),
            &[],
            false,
        )
        .unwrap();
        assert_eq!(addrs(&msg, "control_candidates").len(), 1);
    }

    #[test]
    fn tailscale_is_synthesized_on_kept_port_without_collisions() {
        let ts: IpAddr = "100.100.1.2".parse().unwrap();
        let mut msg = v2(
            vec![
                cand("169.254.169.254:9999", "direct_lan"),
                cand("10.0.0.2:5000", "direct_lan"),
            ],
            vec![cand("10.0.0.2:5001", "direct_lan")],
        );
        sanitize_seat_candidates(&mut msg, &peer(None), &[ts], true).unwrap();
        assert_eq!(
            addrs(&msg, "control_candidates"),
            vec!["10.0.0.2:5000|direct_lan", "100.100.1.2:5000|tailscale"]
        );
        assert_eq!(
            addrs(&msg, "media_candidates"),
            vec!["10.0.0.2:5001|direct_lan", "100.100.1.2:5001|tailscale"]
        );

        // Same port on both roles: media's synthesized tailscale would collide with control's.
        let mut msg = v2(
            vec![cand("10.0.0.2:5000", "direct_lan")],
            vec![cand("10.0.0.3:5000", "direct_lan")],
        );
        sanitize_seat_candidates(&mut msg, &peer(None), &[ts], true).unwrap();
        assert_eq!(addrs(&msg, "control_candidates").len(), 2);
        assert_eq!(
            addrs(&msg, "media_candidates"),
            vec!["10.0.0.3:5000|direct_lan"]
        );
    }

    #[test]
    fn lists_are_capped() {
        let control: Vec<Value> = (1..=12)
            .map(|i| cand(&format!("10.0.0.{i}:5000"), "direct_lan"))
            .collect();
        let mut msg = v2(control, vec![]);
        sanitize_seat_candidates(
            &mut msg,
            &peer(None),
            &["100.100.1.2".parse().unwrap()],
            false,
        )
        .unwrap();
        let kept = addrs(&msg, "control_candidates");
        assert_eq!(kept.len(), MAX_VALIDATED_CANDIDATES);
        assert!(kept.iter().all(|k| k.ends_with("direct_lan")));
    }

    #[test]
    fn fail_closed_rejections() {
        let p = peer(None);
        let ok = || cand("10.0.0.2:5000", "direct_lan");
        let cases: Vec<(&str, Value)> = vec![
            (
                "v1",
                json!({ "protocol_version": 1, "control_candidates": [ok()] }),
            ),
            ("legacy", json!({ "protocol_version": 2, "candidates": [] })),
            ("kind", v2(vec![cand("10.0.0.2:5000", "relay")], vec![])),
            (
                "key",
                v2(
                    vec![json!({ "addr": "10.0.0.2:5000", "kind": "direct_lan", "prio": 1 })],
                    vec![],
                ),
            ),
            ("port0", v2(vec![cand("10.0.0.2:0", "direct_lan")], vec![])),
            (
                "malformed",
                v2(vec![cand("not-an-addr", "direct_lan")], vec![]),
            ),
            ("dup", v2(vec![ok(), ok()], vec![])),
            (
                "dup-scope",
                v2(
                    vec![
                        cand("[fe80::1%3]:5000", "direct_lan"),
                        cand("[fe80::1]:5000", "direct_lan"),
                    ],
                    vec![],
                ),
            ),
            ("overlap", v2(vec![ok()], vec![ok()])),
            (
                "overlap-forbidden",
                v2(
                    vec![cand("127.0.0.1:5000", "direct_lan")],
                    vec![cand("127.0.0.1:5000", "direct_lan")],
                ),
            ),
            (
                "non-array",
                json!({ "protocol_version": 2, "control_candidates": {} }),
            ),
        ];
        for (name, mut msg) in cases {
            let res = sanitize_seat_candidates(&mut msg, &p, &[], false);
            assert!(res.is_err(), "{name} should be rejected");
            assert_reason(res, PROTOCOL);
        }
    }

    fn offer(direction: &str, control: Vec<Value>, media: Vec<Value>) -> Value {
        json!({
            "protocol_version": 2,
            "session_id": "scr_0123abcd",
            "viewer_node_id": NODE,
            "viewer_label": "Viewer",
            "source_mode": "display",
            "pin_scheme": "spki_der_sha256_v2",
            "direction": direction,
            "permissions": "view_only",
            "allow_input": false,
            "control_candidates": control,
            "media_candidates": media,
            "session_binding_token": TOKEN,
            "expires_at_unix_s": 1_000_030,
            "ttl_secs": 30,
        })
    }

    #[test]
    fn host_dials_viewer_ssrf_offer_is_rejected_not_synthesized() {
        let ts: IpAddr = "100.100.1.2".parse().unwrap();
        let mut msg = offer(
            HOST_DIALS_VIEWER,
            vec![cand("169.254.169.254:51000", "direct_lan")],
            vec![cand("127.0.0.1:51001", "direct_lan")],
        );
        assert_reason(
            validate_screen_offer(&mut msg, &peer(Some("100.100.1.2")), &[ts]),
            NO_CANDIDATES,
        );

        // Under viewer_dials_host the offer needs no candidates.
        let mut msg = offer(VIEWER_DIALS_HOST, vec![], vec![]);
        let v = validate_screen_offer(&mut msg, &peer(None), &[]).unwrap();
        assert_eq!(v.direction, VIEWER_DIALS_HOST);
        assert_eq!(v.session_binding_token, TOKEN.to_ascii_lowercase());
        assert_eq!(v.viewer_node_id, NODE.to_ascii_lowercase());
        assert_eq!(
            msg["session_binding_token"],
            json!(TOKEN.to_ascii_lowercase())
        );
    }

    #[test]
    fn offer_field_rejections() {
        let p = peer(None);
        let mut v1 = offer(VIEWER_DIALS_HOST, vec![], vec![]);
        v1["protocol_version"] = json!(1);
        assert_reason(validate_screen_offer(&mut v1, &p, &[]), PROTOCOL);
        for bad in [
            Value::Null,
            json!("abc"),
            json!("zz23456789abcdef0123456789abcdef"),
            json!(7),
        ] {
            let mut msg = offer(VIEWER_DIALS_HOST, vec![], vec![]);
            msg["session_binding_token"] = bad;
            assert_reason(validate_screen_offer(&mut msg, &p, &[]), PROTOCOL);
        }
        let mut msg = offer(VIEWER_DIALS_HOST, vec![], vec![]);
        msg["permissions"] = json!("interactive");
        assert_reason(validate_screen_offer(&mut msg, &p, &[]), PROTOCOL);
        let mut msg = offer("sideways", vec![], vec![]);
        assert_reason(validate_screen_offer(&mut msg, &p, &[]), PROTOCOL);
        let mut msg = offer(VIEWER_DIALS_HOST, vec![], vec![]);
        msg["session_id"] = json!("bad id!");
        assert_reason(validate_screen_offer(&mut msg, &p, &[]), PROTOCOL);
    }

    fn answer(direction: &str) -> Value {
        json!({
            "protocol_version": 2,
            "session_id": "scr_0123abcd",
            "host_node_id": NODE,
            "host_label": "Host",
            "pin_scheme": "spki_der_sha256_v2",
            "direction": direction,
            "permissions": "view_only",
            "allow_input": false,
            "control_candidates": [cand("192.168.1.5:41000", "direct_lan"), cand("[fe80::5%4]:41002", "direct_lan")],
            "media_candidates": [cand("192.168.1.5:41001", "direct_lan")],
            "topology": {},
            "readiness": "ready",
        })
    }

    #[test]
    fn answer_validation() {
        let p = peer(None);
        let check = |a: &mut Value| {
            validate_screen_answer(a, "scr_0123abcd", VIEWER_DIALS_HOST, &p, "Host", &[])
        };

        let mut ok = answer(VIEWER_DIALS_HOST);
        check(&mut ok).unwrap();
        assert_eq!(ok["host_node_id"], json!(NODE.to_ascii_lowercase()));

        let mut a = answer(VIEWER_DIALS_HOST);
        a["readiness"] = json!("needs_consent");
        assert_reason(check(&mut a), "SW_DEVICE_PERMISSION_REQUIRED");
        let mut a = answer(VIEWER_DIALS_HOST);
        a["readiness"] = json!("busy");
        assert_reason(check(&mut a), "SW_DEVICE_SEAT_UNAVAILABLE");
        let mut a = answer(VIEWER_DIALS_HOST);
        a["protocol_version"] = json!(1);
        assert_reason(check(&mut a), PROTOCOL);
        let mut a = answer(VIEWER_DIALS_HOST);
        a["session_binding_token"] = json!(TOKEN);
        assert_reason(check(&mut a), PROTOCOL);
        let mut a = answer(VIEWER_DIALS_HOST);
        a["session_id"] = json!("scr_other");
        assert_reason(check(&mut a), PROTOCOL);
        let mut a = answer(HOST_DIALS_VIEWER);
        assert_reason(check(&mut a), PROTOCOL);
        let mut a = answer(VIEWER_DIALS_HOST);
        a["host_node_id"] = json!("abc");
        assert_reason(check(&mut a), PROTOCOL);
        let mut a = answer(VIEWER_DIALS_HOST);
        a["media_candidates"] = json!([cand("127.0.0.1:41001", "direct_lan")]);
        assert_reason(check(&mut a), NO_CANDIDATES);

        // host_dials_viewer: the host's answer need not carry dialable candidates.
        let mut a = answer(HOST_DIALS_VIEWER);
        a["control_candidates"] = json!([]);
        a["media_candidates"] = json!([]);
        validate_screen_answer(&mut a, "scr_0123abcd", HOST_DIALS_VIEWER, &p, "Host", &[]).unwrap();
    }

    #[test]
    fn answer_permissions_normalize_in_place_and_reject_objects() {
        let p = peer(None);
        for (raw, allow_input, want) in [
            ("  VIEW_ONLY  ", false, "view_only"),
            (" INTERACTIVE ", true, "interactive"),
        ] {
            let mut a = answer(HOST_DIALS_VIEWER);
            a["permissions"] = json!(raw);
            a["allow_input"] = json!(allow_input);
            validate_screen_answer(&mut a, "scr_0123abcd", HOST_DIALS_VIEWER, &p, "Host", &[])
                .unwrap();
            assert_eq!(a["permissions"], json!(want), "{raw:?}");
            let grant = build_viewer_session_grant(&a, "Host", TOKEN, 1).unwrap();
            assert_eq!(grant["permissions"], a["permissions"], "{raw:?}");
        }
        let mut a = answer(HOST_DIALS_VIEWER);
        a["permissions"] = json!({ "screen_recording": "granted" });
        assert_reason(
            validate_screen_answer(&mut a, "scr_0123abcd", HOST_DIALS_VIEWER, &p, "Host", &[]),
            PROTOCOL,
        );
        assert_reason(build_viewer_session_grant(&a, "Host", TOKEN, 1), PROTOCOL);
        let mut a = answer(HOST_DIALS_VIEWER);
        a["permissions"] = Value::Null;
        a["allow_input"] = json!(true);
        validate_screen_answer(&mut a, "scr_0123abcd", HOST_DIALS_VIEWER, &p, "Host", &[]).unwrap();
        assert_eq!(a["permissions"], json!("interactive"));
    }

    #[test]
    fn offer_and_grant_round_trip() {
        let control = vec![cand("192.168.1.9:42000", "direct_lan")];
        let media = vec![cand("192.168.1.9:42001", "direct_lan")];
        let (mut built, token) = build_direct_screen_offer(&DirectScreenOfferParams {
            session_id: "scr_0123abcd",
            viewer_node_id: &NODE.to_ascii_lowercase(),
            viewer_media_node_id: Some("b".repeat(64).as_str()),
            viewer_label: "Viewer",
            source_mode: "display",
            pin_scheme: "spki_der_sha256_v2",
            direction: HOST_DIALS_VIEWER,
            permissions: "interactive",
            allow_input: true,
            max_fps: Some(120),
            video_chroma: None,
            pifs_capabilities: Some(ScreenPifsCapabilities {
                eager: true,
                lazy_mount: true,
            }),
            control_candidates: &control,
            media_candidates: &media,
            now_unix_s: 1_000_000,
        });
        assert_eq!(token.len(), 32);
        assert_eq!(normalize_binding_token(&token).unwrap(), token);
        assert_ne!(token, generate_binding_token());
        assert!(built.get("candidates").is_none());
        assert_eq!(built["expires_at_unix_s"], json!(1_000_030));
        assert_eq!(built["max_fps"], json!(120));
        assert_eq!(
            built["pifs_capabilities"],
            json!({ "eager": true, "lazy_mount": true })
        );
        let v = validate_screen_offer(&mut built, &peer(None), &[]).unwrap();
        assert_eq!(v.session_binding_token, token);
        assert_eq!(v.permissions, "interactive");
        assert_eq!(v.max_fps, Some(120));
        assert_eq!(
            v.pifs_capabilities,
            Some(ScreenPifsCapabilities {
                eager: true,
                lazy_mount: true,
            })
        );
        assert_eq!(v.viewer_media_node_id, Some("b".repeat(64)));

        // Invalid `max_fps` values (0, >240, non-integer) must fail closed.
        for bad in [json!(0), json!(241), json!("120"), json!(true)] {
            let mut invalid = built.clone();
            invalid["max_fps"] = bad;
            assert!(validate_screen_offer(&mut invalid, &peer(None), &[]).is_err());
        }

        // Invalid `pifs_capabilities` values must fail closed with `SW_DEVICE_SEAT_PROTOCOL`.
        for bad in [
            json!("yes"),
            json!(123),
            json!({ "eager": 123 }),
            json!({ "lazy_mount": "yes" }),
        ] {
            let mut invalid = built.clone();
            invalid["pifs_capabilities"] = bad;
            assert_reason(
                validate_screen_offer(&mut invalid, &peer(None), &[]),
                PROTOCOL,
            );
        }

        let mut ans = answer(HOST_DIALS_VIEWER);
        ans["host_media_node_id"] = json!("C".repeat(64));
        validate_screen_answer(
            &mut ans,
            "scr_0123abcd",
            HOST_DIALS_VIEWER,
            &peer(None),
            "Host",
            &[],
        )
        .unwrap();
        let grant = build_viewer_session_grant(&ans, "Host", &token, 1_000_030).unwrap();
        let mut keys: Vec<&str> = grant
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "control_candidates",
                "direction",
                "expires_at_unix_s",
                "host_label",
                "host_media_node_id",
                "host_node_id",
                "media_candidates",
                "permissions",
                "pin_scheme",
                "session_binding_token",
                "session_id",
            ]
        );
        assert_eq!(grant["host_media_node_id"], json!("c".repeat(64)));
        assert_eq!(grant["direction"], json!(HOST_DIALS_VIEWER));
        assert_eq!(grant["permissions"], json!("view_only"));
        assert_eq!(
            grant["control_candidates"][1]["addr"],
            json!("[fe80::5]:41002")
        );
        assert_reason(
            build_viewer_session_grant(&ans, "Host", "short", 1),
            PROTOCOL,
        );
    }

    #[test]
    fn offer_answer_and_grant_preserve_valid_chroma_and_reject_invalid() {
        let control = vec![cand("192.168.1.9:42000", "direct_lan")];
        let media = vec![cand("192.168.1.9:42001", "direct_lan")];

        // Real plugged-in-protocol VideoChromaCapabilities JSON fixtures on offers & answers.
        for (raw_obj, expected, expected_json) in [
            (
                json!({ "hevc_444_8": true }),
                ScreenVideoChromaCapabilities {
                    hevc_444_8: true,
                    hevc_p010_10: false,
                },
                json!({ "hevc_444_8": true }),
            ),
            (
                json!({ "hevc_p010_10": true, "hevc_444_8": false }),
                ScreenVideoChromaCapabilities {
                    hevc_444_8: false,
                    hevc_p010_10: true,
                },
                json!({ "hevc_p010_10": true }),
            ),
        ] {
            let (mut built, token) = build_direct_screen_offer(&DirectScreenOfferParams {
                session_id: "scr_0123abcd",
                viewer_node_id: &NODE.to_ascii_lowercase(),
                viewer_media_node_id: Some("b".repeat(64).as_str()),
                viewer_label: "Viewer",
                source_mode: "display",
                pin_scheme: "spki_der_sha256_v2",
                direction: HOST_DIALS_VIEWER,
                permissions: "view_only",
                allow_input: false,
                max_fps: None,
                video_chroma: Some(expected),
                pifs_capabilities: None,
                control_candidates: &control,
                media_candidates: &media,
                now_unix_s: 1_000_000,
            });
            assert_eq!(built["video_chroma"], expected_json);
            built["video_chroma"] = raw_obj;
            let validated = validate_screen_offer(&mut built, &peer(None), &[]).unwrap();
            assert_eq!(validated.video_chroma, Some(expected));
            assert_eq!(built["video_chroma"], expected_json);

            for chroma in ["nv12", "p444_8", "p010"] {
                let mut ans = answer(HOST_DIALS_VIEWER);
                ans["video_chroma"] = expected_json.clone();
                ans["negotiated_chroma"] = json!(chroma);
                validate_screen_answer(
                    &mut ans,
                    "scr_0123abcd",
                    HOST_DIALS_VIEWER,
                    &peer(None),
                    "Host",
                    &[],
                )
                .unwrap();
                assert_eq!(ans["video_chroma"], expected_json);
                assert_eq!(ans["negotiated_chroma"], json!(chroma));
                let grant = build_viewer_session_grant(&ans, "Host", &token, 1_000_030).unwrap();
                assert_eq!(grant["negotiated_chroma"], json!(chroma));
            }
        }

        let mut bad_offer = build_direct_screen_offer(&DirectScreenOfferParams {
            session_id: "scr_0123abcd",
            viewer_node_id: &NODE.to_ascii_lowercase(),
            viewer_media_node_id: None,
            viewer_label: "Viewer",
            source_mode: "display",
            pin_scheme: "spki_der_sha256_v2",
            direction: HOST_DIALS_VIEWER,
            permissions: "view_only",
            allow_input: false,
            max_fps: None,
            video_chroma: None,
            pifs_capabilities: None,
            control_candidates: &control,
            media_candidates: &media,
            now_unix_s: 1_000_000,
        })
        .0;
        for bad_vc in [json!("nv12"), json!("p010_10"), json!({ "hevc_444_8": 1 })] {
            let mut probe = bad_offer.clone();
            probe["video_chroma"] = bad_vc;
            assert_reason(
                validate_screen_offer(&mut probe, &peer(None), &[]),
                PROTOCOL,
            );
        }
        bad_offer["video_chroma"] = json!("i444");
        assert_reason(
            validate_screen_offer(&mut bad_offer, &peer(None), &[]),
            PROTOCOL,
        );

        for bad_nc in ["rgb24", "i444_8", "p010_10"] {
            let mut bad_ans = answer(HOST_DIALS_VIEWER);
            bad_ans["negotiated_chroma"] = json!(bad_nc);
            assert_reason(
                validate_screen_answer(
                    &mut bad_ans,
                    "scr_0123abcd",
                    HOST_DIALS_VIEWER,
                    &peer(None),
                    "Host",
                    &[],
                ),
                PROTOCOL,
            );
        }
    }

    #[test]
    fn offer_pifs_capabilities_round_trip_and_compatibility() {
        let control = vec![cand("192.168.1.9:42000", "direct_lan")];
        let media = vec![cand("192.168.1.9:42001", "direct_lan")];
        let build = |caps: Option<ScreenPifsCapabilities>| {
            build_direct_screen_offer(&DirectScreenOfferParams {
                session_id: "scr_0123abcd",
                viewer_node_id: &NODE.to_ascii_lowercase(),
                viewer_media_node_id: None,
                viewer_label: "Viewer",
                source_mode: "display",
                pin_scheme: "spki_der_sha256_v2",
                direction: HOST_DIALS_VIEWER,
                permissions: "view_only",
                allow_input: false,
                max_fps: None,
                video_chroma: None,
                pifs_capabilities: caps,
                control_candidates: &control,
                media_candidates: &media,
                now_unix_s: 1_000_000,
            })
            .0
        };

        let mut omitted = build(None);
        assert!(omitted.get("pifs_capabilities").is_none());
        let v = validate_screen_offer(&mut omitted, &peer(None), &[]).unwrap();
        assert_eq!(v.pifs_capabilities, None);
        assert!(omitted.get("pifs_capabilities").is_none());

        let mut explicit_null = build(None);
        explicit_null["pifs_capabilities"] = Value::Null;
        let v = validate_screen_offer(&mut explicit_null, &peer(None), &[]).unwrap();
        assert_eq!(v.pifs_capabilities, None);
        assert!(explicit_null.get("pifs_capabilities").is_none());

        for (caps, expected_json) in [
            (
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: true,
                },
                json!({ "eager": true, "lazy_mount": true }),
            ),
            (
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: false,
                },
                json!({ "eager": true, "lazy_mount": false }),
            ),
            (
                ScreenPifsCapabilities::default(),
                json!({ "eager": false, "lazy_mount": false }),
            ),
        ] {
            let mut built = build(Some(caps));
            assert_eq!(built["pifs_capabilities"], expected_json);
            let v = validate_screen_offer(&mut built, &peer(None), &[]).unwrap();
            assert_eq!(v.pifs_capabilities, Some(caps));
            assert_eq!(built["pifs_capabilities"], expected_json);
        }

        for (raw, expected) in [
            (
                json!({ "eager": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: false,
                },
            ),
            (
                json!({}),
                ScreenPifsCapabilities {
                    eager: false,
                    lazy_mount: false,
                },
            ),
            (
                json!({ "eager": true, "bidirectional": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: false,
                },
            ),
        ] {
            let mut msg = build(None);
            msg["pifs_capabilities"] = raw;
            let v = validate_screen_offer(&mut msg, &peer(None), &[]).unwrap();
            assert_eq!(v.pifs_capabilities, Some(expected));
            assert_eq!(msg["pifs_capabilities"], json!(expected));
        }
    }

    #[test]
    fn enum_normalizers() {
        assert_eq!(normalize_pin_scheme(None).unwrap(), "spki_der_sha256_v2");
        assert_eq!(
            normalize_pin_scheme(Some("cert_der_sha256_v1")).unwrap(),
            "cert_der_sha256_v1"
        );
        assert_eq!(
            normalize_pin_scheme(Some("SPKI_DER_SHA256_V2")).unwrap(),
            "spki_der_sha256_v2"
        );
        assert!(normalize_pin_scheme(Some("md5")).is_err());
        assert_eq!(normalize_screen_direction(None).unwrap(), VIEWER_DIALS_HOST);
        assert_eq!(
            normalize_screen_permission(None, true).unwrap(),
            "interactive"
        );
        assert_eq!(
            normalize_screen_permission(Some("view_only"), true).unwrap(),
            "view_only"
        );
        assert!(normalize_screen_permission(Some("interactive"), false).is_err());
        assert!(normalize_node_id_hex(&"g".repeat(64), "n").is_err());
    }

    #[test]
    fn kvm_candidates_accept_v1_and_v2_with_same_rules() {
        let ts: IpAddr = "100.100.1.2".parse().unwrap();
        for version in [1, 2] {
            let mut a = json!({
                "protocol_version": version,
                "candidates": [
                    cand("169.254.169.254:24940", "direct_lan"),
                    cand("[fd00:ec2::254]:24940", "direct_lan"),
                    cand("[fe80::2%9]:24942", "direct_lan"),
                    cand("[fd12::2]:24941", "direct_lan"),
                ],
            });
            sanitize_kvm_candidates(&mut a, &peer(None), &[ts]).unwrap();
            assert_eq!(
                addrs(&a, "candidates"),
                vec![
                    "[fd12::2]:24941|direct_lan",
                    "[fe80::2]:24942|direct_lan",
                    "100.100.1.2:24941|tailscale",
                ]
            );
        }
        let p = peer(None);
        assert_reason(
            sanitize_kvm_candidates(
                &mut json!({ "protocol_version": 3, "candidates": [] }),
                &p,
                &[],
            ),
            PROTOCOL,
        );
        assert_reason(
            sanitize_kvm_candidates(
                &mut json!({ "protocol_version": 1, "candidates": [cand("10.0.0.1:1", "x")] }),
                &p,
                &[],
            ),
            PROTOCOL,
        );
        assert_reason(
            sanitize_kvm_candidates(
                &mut json!({ "protocol_version": 1, "candidates": [cand("10.0.0.1:0", "direct_lan")] }),
                &p,
                &[],
            ),
            PROTOCOL,
        );
        assert_reason(
            sanitize_kvm_candidates(
                &mut json!({ "protocol_version": 2, "candidates": [cand("10.0.0.1:5", "direct_lan"), cand("10.0.0.1:5", "direct_lan")] }),
                &p,
                &[],
            ),
            PROTOCOL,
        );
    }

    #[test]
    fn local_viewer_candidates_admit_only_own_tailnet_and_lan() {
        let own: IpAddr = "100.64.0.2".parse().unwrap();
        let (control, media) = sanitize_local_candidates(
            &[
                cand("192.168.1.2:5000", "direct_lan"),
                cand("100.64.0.99:5000", "tailscale"),
                cand("127.0.0.1:5000", "direct_lan"),
            ],
            &[cand("192.168.1.2:5001", "direct_lan")],
            &[own],
        )
        .unwrap();
        let list = |v: &[Value]| -> Vec<String> {
            v.iter()
                .map(|c| c["addr"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(list(&control), vec!["192.168.1.2:5000", "100.64.0.2:5000"]);
        assert_eq!(list(&media), vec!["192.168.1.2:5001", "100.64.0.2:5001"]);
        assert_reason(
            sanitize_local_candidates(&[cand("169.254.169.254:80", "direct_lan")], &[], &[]),
            NO_CANDIDATES,
        );
        assert_reason(
            sanitize_local_candidates(&[json!({ "addr": "10.0.0.1:5" })], &[], &[]),
            PROTOCOL,
        );
    }
}
