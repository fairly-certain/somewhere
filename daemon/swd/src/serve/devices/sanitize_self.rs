//! Self-target Seat Wire Protocol v2 answer validation and candidate sanitization
//! (`peer == "local"` / own daemon ID / local hostname).
//!
//! Kept beside `sanitize.rs` so `sanitize.rs` stays under Rule 12's 600-line ceiling while
//! sharing the exact same fail-closed candidate parser, Tailscale synthesis, and IP allowlists.

use std::net::IpAddr;

use serde_json::{Value, json};
use sw_kernel::{Code, EffectError};
use sw_transport::{ScreenPifsCapabilities, ScreenVideoChromaCapabilities};

use crate::serve::devices_agent::fail;

use super::sanitize::{
    Cand, CandKind, MAX_VALIDATED_CANDIDATES, NO_CANDIDATES, SCREEN_PROTOCOL_VERSION,
    VIEWER_DIALS_HOST, candidates_json, ensure, is_allowed_direct_lan_ip, is_link_local,
    is_tailscale_ip, node_ids, normalize_pin_scheme, normalize_screen_direction,
    parse_candidate_list, put, require_protocol_version, required_session_id, screen_permission_of,
    str_field, synthesize_tailscale,
};

/// Maximum accepted receiver display frame-rate ceiling (`ScreenShareOffer.max_fps`).
pub(crate) const MAX_SCREEN_FPS: u32 = 240;

/// Validates an optional receiver `max_fps` ceiling (`1..=240`).
pub(crate) fn normalize_max_fps(raw: Option<u32>) -> Result<Option<u32>, EffectError> {
    match raw {
        None => Ok(None),
        Some(fps) if (1..=MAX_SCREEN_FPS).contains(&fps) => Ok(Some(fps)),
        Some(fps) => Err(fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            format!("max_fps must be between 1 and {MAX_SCREEN_FPS} (got {fps})"),
        )),
    }
}

/// Validates an optional Seat v2 negotiated chroma enum string matching `plugged-in-protocol`'s
/// `NegotiatedChroma` (`"nv12"`, `"p444_8"`, or `"p010"`).
pub(crate) fn normalize_negotiated_chroma(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<&'static str>, EffectError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "nv12" => Ok(Some("nv12")),
        "p444_8" => Ok(Some("p444_8")),
        "p010" => Ok(Some("p010")),
        _ => Err(fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            format!("invalid {field} {raw:?} (expected nv12|p444_8|p010)"),
        )),
    }
}

/// Parses and validates an optional `negotiated_chroma` string field on a Seat v2 JSON message.
pub(crate) fn parse_optional_negotiated_chroma(
    msg: &Value,
    field: &str,
) -> Result<Option<&'static str>, EffectError> {
    let raw = str_field(msg, field)?;
    normalize_negotiated_chroma(raw, field)
}

/// Parses and validates an optional `video_chroma` capability object matching
/// `plugged-in-protocol`'s `VideoChromaCapabilities` (`{"hevc_444_8": bool, "hevc_p010_10": bool}`).
///
/// Missing or `null` returns `Ok(None)`. Missing flags inside an object default to `false`,
/// unknown future fields are ignored for N+1 forward compatibility, and non-object values
/// (including strings and arrays) or non-boolean flag values fail closed.
pub(crate) fn parse_optional_video_chroma(
    msg: &Value,
) -> Result<Option<ScreenVideoChromaCapabilities>, EffectError> {
    let Some(raw) = msg.get("video_chroma") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let obj = raw.as_object().ok_or_else(|| {
        fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            "invalid video_chroma (expected object)",
        )
    })?;
    let parse_flag = |key: &str| -> Result<bool, EffectError> {
        match obj.get(key) {
            None => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_PROTOCOL",
                    format!("invalid video_chroma.{key}"),
                )
            }),
        }
    };
    Ok(Some(ScreenVideoChromaCapabilities {
        hevc_444_8: parse_flag("hevc_444_8")?,
        hevc_p010_10: parse_flag("hevc_p010_10")?,
    }))
}

/// Parses and validates an optional `max_fps` field on a Seat v2 JSON offer (`1..=240`).
pub(crate) fn parse_optional_max_fps(offer: &Value) -> Result<Option<u32>, EffectError> {
    match offer.get("max_fps") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| fail(Code::Failed, "SW_DEVICE_SEAT_PROTOCOL", "invalid max_fps"))?;
            normalize_max_fps(Some(raw))
        }
    }
}

/// Parses and validates an optional `pifs_capabilities` object on a Seat v2 JSON offer.
///
/// Missing or `null` returns `Ok(None)`. Missing flags inside an object default to `false`,
/// unknown future fields are ignored for N+1 forward compatibility, and non-object values or
/// non-boolean `eager`/`lazy_mount` values fail closed with `SW_DEVICE_SEAT_PROTOCOL`.
pub(crate) fn parse_optional_pifs_capabilities(
    offer: &Value,
) -> Result<Option<ScreenPifsCapabilities>, EffectError> {
    let Some(raw) = offer.get("pifs_capabilities") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let obj = raw.as_object().ok_or_else(|| {
        fail(
            Code::Failed,
            "SW_DEVICE_SEAT_PROTOCOL",
            "invalid pifs_capabilities",
        )
    })?;
    let parse_flag = |key: &str| -> Result<bool, EffectError> {
        match obj.get(key) {
            None => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| {
                fail(
                    Code::Failed,
                    "SW_DEVICE_SEAT_PROTOCOL",
                    format!("invalid pifs_capabilities.{key}"),
                )
            }),
        }
    };
    Ok(Some(ScreenPifsCapabilities {
        eager: parse_flag("eager")?,
        lazy_mount: parse_flag("lazy_mount")?,
    }))
}

/// Applies optional v2 offer extension fields (`viewer_media_node_id`, `max_fps`,
/// `pifs_capabilities`, `video_chroma`) to a JSON offer object, omitting absent values cleanly.
pub(crate) fn apply_optional_offer_fields(
    offer: &mut Value,
    viewer_media_node_id: Option<&str>,
    max_fps: Option<u32>,
    pifs_capabilities: Option<ScreenPifsCapabilities>,
    video_chroma: Option<ScreenVideoChromaCapabilities>,
) {
    let Some(obj) = offer.as_object_mut() else {
        return;
    };
    if let Some(media_node) = viewer_media_node_id {
        obj.insert(
            "viewer_media_node_id".to_owned(),
            serde_json::json!(media_node),
        );
    }
    if let Some(fps) = max_fps {
        obj.insert("max_fps".to_owned(), serde_json::json!(fps));
    }
    match pifs_capabilities {
        Some(caps) => {
            obj.insert("pifs_capabilities".to_owned(), serde_json::json!(caps));
        }
        None => {
            obj.remove("pifs_capabilities");
        }
    }
    match video_chroma {
        Some(chroma) => {
            obj.insert("video_chroma".to_owned(), serde_json::json!(chroma));
        }
        None => {
            obj.remove("video_chroma");
        }
    }
}

/// Fields for building a direct v2 `ScreenShareOffer` (client-owned viewer identity).
#[derive(Debug)]
pub(crate) struct DirectScreenOfferParams<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) viewer_node_id: &'a str,
    pub(crate) viewer_media_node_id: Option<&'a str>,
    pub(crate) viewer_label: &'a str,
    pub(crate) source_mode: &'a str,
    pub(crate) pin_scheme: &'static str,
    pub(crate) direction: &'static str,
    pub(crate) permissions: &'static str,
    pub(crate) allow_input: bool,
    pub(crate) max_fps: Option<u32>,
    pub(crate) video_chroma: Option<ScreenVideoChromaCapabilities>,
    pub(crate) pifs_capabilities: Option<ScreenPifsCapabilities>,
    pub(crate) control_candidates: &'a [Value],
    pub(crate) media_candidates: &'a [Value],
    pub(crate) now_unix_s: u64,
}

/// Builds a v2 `ScreenShareOffer` and returns it with its fresh `session_binding_token`.
pub(crate) fn build_direct_screen_offer(params: &DirectScreenOfferParams<'_>) -> (Value, String) {
    let token = super::sanitize::generate_binding_token();
    let mut offer = serde_json::json!({
        "protocol_version": super::sanitize::SCREEN_PROTOCOL_VERSION,
        "session_id": params.session_id,
        "viewer_node_id": params.viewer_node_id,
        "viewer_label": params.viewer_label,
        "source_mode": params.source_mode,
        "pin_scheme": params.pin_scheme,
        "direction": params.direction,
        "permissions": params.permissions,
        "allow_input": params.allow_input,
        "control_candidates": params.control_candidates,
        "media_candidates": params.media_candidates,
        "session_binding_token": token,
        "expires_at_unix_s": params.now_unix_s.saturating_add(super::sanitize::SCREEN_OFFER_TTL_SECS),
        "ttl_secs": super::sanitize::SCREEN_OFFER_TTL_SECS,
    });
    apply_optional_offer_fields(
        &mut offer,
        params.viewer_media_node_id,
        params.max_fps,
        params.pifs_capabilities,
        params.video_chroma,
    );
    (offer, token)
}

fn admit_self_candidates(raw: Vec<Cand>, allowed_ts: &[IpAddr], allow_loopback: bool) -> Vec<Cand> {
    let mut kept: Vec<Cand> = raw
        .into_iter()
        .filter(|(addr, kind)| match kind {
            CandKind::Tailscale => is_tailscale_ip(addr.ip()) && allowed_ts.contains(&addr.ip()),
            CandKind::DirectLan => {
                is_allowed_direct_lan_ip(addr.ip()) || (allow_loopback && addr.ip().is_loopback())
            }
        })
        .collect();
    // Rank non-loopback LAN/Tailscale first, link-local next, and loopback last.
    kept.sort_by_key(|(addr, kind)| {
        if addr.ip().is_loopback() {
            2u8
        } else if *kind == CandKind::DirectLan && is_link_local(addr.ip()) {
            1u8
        } else {
            0u8
        }
    });
    kept.truncate(MAX_VALIDATED_CANDIDATES);
    kept
}

pub(crate) fn sanitize_self_candidates(
    answer: &mut Value,
    own_ts_ips: &[IpAddr],
    allow_loopback: bool,
    has_iroh: bool,
) -> Result<(), EffectError> {
    require_protocol_version(answer, SCREEN_PROTOCOL_VERSION, SCREEN_PROTOCOL_VERSION)?;
    ensure(
        answer.get("candidates").is_none_or(Value::is_null),
        "legacy `candidates` is not accepted on seat protocol v2",
    )?;
    let control_raw = parse_candidate_list(answer, "control_candidates")?;
    let media_raw = parse_candidate_list(answer, "media_candidates")?;
    let shared = control_raw
        .iter()
        .find(|(c, _)| media_raw.iter().any(|(m, _)| m == c));
    ensure(
        shared.is_none(),
        format!("{shared:?} appears in both control_candidates and media_candidates"),
    )?;

    let allowed_ts: Vec<IpAddr> = own_ts_ips
        .iter()
        .copied()
        .filter(|ip| is_tailscale_ip(*ip))
        .collect();
    let mut control = admit_self_candidates(control_raw, &allowed_ts, allow_loopback);
    let mut media = admit_self_candidates(media_raw, &allowed_ts, allow_loopback);
    synthesize_tailscale(&mut control, &media, &allowed_ts);
    synthesize_tailscale(&mut media, &control, &allowed_ts);

    // A valid `iroh` block carries the session off-LAN, so it needs no LAN candidate.
    if (control.is_empty() || media.is_empty()) && !has_iroh {
        let (c, m) = (control.len(), media.len());
        return Err(fail(
            Code::Failed,
            NO_CANDIDATES,
            format!(
                "no dialable local host candidates survived sanitization (control {c}, media {m})"
            ),
        ));
    }
    put(
        answer,
        vec![
            ("control_candidates", Some(candidates_json(&control))),
            ("media_candidates", Some(candidates_json(&media))),
        ],
    )
}

/// Validates and sanitizes the local `plugged-in-agent`'s v2 answer for a self-targeted
/// (`peer == "local"`) screen session. When `allow_loopback` is `false` (always for enrolled
/// remote client devices), `127.0.0.1` and `::1` are stripped so a mobile device never receives
/// an undialable loopback endpoint.
pub(crate) fn validate_self_screen_answer(
    answer: &mut Value,
    expected_session_id: &str,
    host_label: &str,
    own_ts_ips: &[IpAddr],
    allow_loopback: bool,
) -> Result<(), EffectError> {
    match answer
        .get("readiness")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "ready" => {}
        "needs_consent" => {
            return Err(fail(
                Code::Failed,
                "SW_DEVICE_PERMISSION_REQUIRED",
                format!("local host {host_label} needs Screen Recording permission first"),
            ));
        }
        other => {
            return Err(fail(
                Code::AuthorityUnavailable,
                "SW_DEVICE_SEAT_UNAVAILABLE",
                format!("local host {host_label} screen seat is not ready ({other:?})"),
            ));
        }
    }
    require_protocol_version(answer, SCREEN_PROTOCOL_VERSION, SCREEN_PROTOCOL_VERSION)?;
    ensure(
        required_session_id(answer)? == expected_session_id,
        format!("local host {host_label} answered a different session_id"),
    )?;
    let (host_node_id, host_media_node_id) =
        node_ids(answer, "host_node_id", "host_media_node_id")?;
    let pin_scheme = normalize_pin_scheme(str_field(answer, "pin_scheme")?)?;
    let direction = normalize_screen_direction(str_field(answer, "direction")?)?;
    ensure(
        direction == VIEWER_DIALS_HOST,
        format!("local self-target answered direction {direction} (expected {VIEWER_DIALS_HOST})"),
    )?;
    let permissions = screen_permission_of(answer)?;
    ensure(
        answer
            .get("session_binding_token")
            .is_none_or(Value::is_null),
        format!("local host {host_label} echoed session_binding_token in its answer"),
    )?;

    let negotiated_chroma = parse_optional_negotiated_chroma(answer, "negotiated_chroma")?;
    let video_chroma = parse_optional_video_chroma(answer)?;
    let iroh = super::seat_iroh::sanitize_iroh_field(answer)?;
    sanitize_self_candidates(answer, own_ts_ips, allow_loopback, iroh.is_some())?;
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

#[cfg(test)]
mod seat_v2_contract_tests {
    use super::*;

    /// Golden Seat Wire Protocol v2 `max_fps` contract matching `plugged-in-seat`:
    /// - Omitted or `null` preserves legacy `None` (downstream falls back to 60 fps).
    /// - Inclusive `1..=240` (including low ceilings such as `15` and ProMotion `120`) passes
    ///   unchanged without clamping.
    /// - `0`, `> 240`, negative, floating-point, string, boolean, and object values fail closed.
    #[test]
    fn seat_v2_max_fps_wire_contract_matches_plugged_in_seat() {
        assert_eq!(MAX_SCREEN_FPS, 240);
        assert_eq!(parse_optional_max_fps(&json!({})).unwrap(), None);
        assert_eq!(
            parse_optional_max_fps(&json!({ "max_fps": null })).unwrap(),
            None
        );

        for valid in [1u32, 15, 24, 30, 60, 120, 240] {
            assert_eq!(
                normalize_max_fps(Some(valid)).unwrap(),
                Some(valid),
                "normalize_max_fps must preserve valid ceiling {valid}"
            );
            assert_eq!(
                parse_optional_max_fps(&json!({ "max_fps": valid })).unwrap(),
                Some(valid),
                "parse_optional_max_fps must preserve valid JSON ceiling {valid}"
            );
        }

        for invalid_u32 in [0u32, 241, 1000, u32::MAX] {
            assert!(
                normalize_max_fps(Some(invalid_u32)).is_err(),
                "normalize_max_fps must reject {invalid_u32}"
            );
        }
        for invalid_json in [
            json!(0),
            json!(241),
            json!(-1),
            json!(120.5),
            json!("120"),
            json!(true),
            json!({}),
            json!([120]),
        ] {
            assert!(
                parse_optional_max_fps(&json!({ "max_fps": invalid_json })).is_err(),
                "parse_optional_max_fps must fail closed on {invalid_json}"
            );
        }
    }

    /// Golden Seat Wire Protocol v2 `pifs_capabilities` contract matching `plugged-in-protocol`:
    /// - Omitted or `null` parses as `None` (N-1 compatible).
    /// - `{ "eager": true, "lazy_mount": true }`, `{ "eager": true }`, and `{}` parse cleanly
    ///   with omitted flags defaulting to `false`.
    /// - Unknown future fields (e.g. `"bidirectional": true`) are tolerated for N+1 compatibility.
    /// - Non-object values and non-boolean `eager` / `lazy_mount` values fail closed with
    ///   `SW_DEVICE_SEAT_PROTOCOL`.
    #[test]
    fn seat_v2_pifs_capabilities_wire_contract_matches_plugged_in_seat() {
        assert_eq!(parse_optional_pifs_capabilities(&json!({})).unwrap(), None);
        assert_eq!(
            parse_optional_pifs_capabilities(&json!({ "pifs_capabilities": null })).unwrap(),
            None
        );

        for (raw, expected) in [
            (
                json!({ "eager": true, "lazy_mount": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: true,
                },
            ),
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
            assert_eq!(
                parse_optional_pifs_capabilities(&json!({ "pifs_capabilities": raw })).unwrap(),
                Some(expected),
                "parse_optional_pifs_capabilities must accept {raw}"
            );
        }

        for invalid in [
            json!("yes"),
            json!(123),
            json!(true),
            json!([]),
            json!({ "eager": 123 }),
            json!({ "lazy_mount": "true" }),
            json!({ "eager": null }),
            json!({ "lazy_mount": {} }),
        ] {
            let err = parse_optional_pifs_capabilities(&json!({ "pifs_capabilities": invalid }))
                .expect_err("invalid pifs_capabilities must fail closed");
            assert_eq!(
                err.reason.as_str(),
                "SW_DEVICE_SEAT_PROTOCOL",
                "wrong error reason for {invalid}"
            );
        }
    }

    #[test]
    fn seat_v2_chroma_contract_matches_plugged_in_protocol() {
        assert_eq!(parse_optional_video_chroma(&json!({})).unwrap(), None);
        assert_eq!(
            parse_optional_video_chroma(&json!({ "video_chroma": null })).unwrap(),
            None
        );
        for (raw, expected) in [
            (
                json!({ "hevc_444_8": true }),
                ScreenVideoChromaCapabilities {
                    hevc_444_8: true,
                    hevc_p010_10: false,
                },
            ),
            (
                json!({ "hevc_p010_10": true, "hevc_444_8": false }),
                ScreenVideoChromaCapabilities {
                    hevc_444_8: false,
                    hevc_p010_10: true,
                },
            ),
            (
                json!({ "hevc_444_8": true, "hevc_p010_10": true, "future_flag": true }),
                ScreenVideoChromaCapabilities {
                    hevc_444_8: true,
                    hevc_p010_10: true,
                },
            ),
        ] {
            assert_eq!(
                parse_optional_video_chroma(&json!({ "video_chroma": raw })).unwrap(),
                Some(expected),
                "must accept {raw}"
            );
        }
        for bad_obj in [
            json!("nv12"),
            json!("p010_10"),
            json!([]),
            json!(true),
            json!({ "hevc_444_8": "yes" }),
            json!({ "hevc_p010_10": 1 }),
        ] {
            let err = parse_optional_video_chroma(&json!({ "video_chroma": bad_obj }))
                .expect_err("invalid video_chroma must fail closed");
            assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL");
        }

        assert_eq!(
            normalize_negotiated_chroma(None, "negotiated_chroma").unwrap(),
            None
        );
        for (raw, expected) in [("nv12", "nv12"), ("P444_8", "p444_8"), ("P010", "p010")] {
            assert_eq!(
                normalize_negotiated_chroma(Some(raw), "negotiated_chroma").unwrap(),
                Some(expected)
            );
        }
        for bad in ["rgb24", "i444", "i444_8", "p010_10", ""] {
            let err = normalize_negotiated_chroma(Some(bad), "negotiated_chroma").unwrap_err();
            assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL");
        }

        // Self-targeted answer preserves real plugged-in negotiated_chroma and video_chroma.
        let mut self_ans = json!({
            "protocol_version": 2,
            "session_id": "scr_self_chroma",
            "readiness": "ready",
            "host_node_id": "a".repeat(64),
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "viewer_dials_host",
            "permissions": "view_only",
            "allow_input": false,
            "negotiated_chroma": "p010",
            "video_chroma": { "hevc_p010_10": true, "hevc_444_8": false },
            "control_candidates": [{ "addr": "192.168.1.9:42000", "kind": "direct_lan" }],
            "media_candidates": [{ "addr": "192.168.1.9:42001", "kind": "direct_lan" }],
        });
        validate_self_screen_answer(&mut self_ans, "scr_self_chroma", "mac", &[], false).unwrap();
        assert_eq!(self_ans["negotiated_chroma"], json!("p010"));
        assert_eq!(self_ans["video_chroma"], json!({ "hevc_p010_10": true }));
    }
}
