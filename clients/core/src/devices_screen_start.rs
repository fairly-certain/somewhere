//! Validation and unknown-field fallback helpers for `POST /v1/devices/screen/start`.

use serde_json::json;

use crate::devices::SeatScreenStart;
use crate::error::{CoreError, Result};

/// The capture sources a seat screen session may ask for.
const SEAT_SOURCE_MODES: [&str; 3] = ["auto", "display", "virtual"];

/// Returns `true` for a host-assignable IPv4 link-local address under RFC 3927 §2.1:
/// `169.254.0.0/16` excluding `169.254.0.0/24`, `169.254.255.0/24`, and metadata endpoints.
fn is_usable_link_local_v4(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_link_local()
        && octets[2] != 0
        && octets[2] != 255
        && ip != std::net::Ipv4Addr::new(169, 254, 169, 254)
        && ip != std::net::Ipv4Addr::new(169, 254, 170, 2)
}

/// Parses and validates an optional `viewer_link_local_ipv4` against RFC 3927 §2.1.
fn parse_viewer_link_local_ipv4(raw: &str) -> Result<std::net::Ipv4Addr> {
    let ip: std::net::Ipv4Addr = raw.trim().parse().map_err(|_| CoreError::Invalid {
        detail: format!("viewer_link_local_ipv4 must be an IPv4 address (got {raw:?})"),
    })?;
    if !is_usable_link_local_v4(ip) {
        return Err(CoreError::Invalid {
            detail: format!(
                "viewer_link_local_ipv4 {ip} must be a usable RFC 3927 link-local address (169.254.1.0..=169.254.254.255, excluding metadata endpoints)"
            ),
        });
    }
    Ok(ip)
}

/// Strict wire shape for Seat v2 `video_chroma` capabilities matching `swd`'s
/// `ScreenVideoChromaCapabilities` (`{"hevc_444_8": bool, "hevc_p010_10": bool}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct VideoChromaWire {
    #[serde(default)]
    hevc_444_8: bool,
    #[serde(default)]
    hevc_p010_10: bool,
}

/// Strictly parses a `video_chroma` JSON object (`{"hevc_444_8": bool, "hevc_p010_10": bool}`),
/// rejecting non-object JSON, unknown fields, duplicate fields, and non-boolean values
/// fail-closed with [`CoreError::Invalid`], and normalising back to a JSON object.
pub(crate) fn parse_video_chroma_json(raw: &str) -> Result<serde_json::Value> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') {
        return Err(CoreError::Invalid {
            detail: "video_chroma_json must be a JSON object".into(),
        });
    }
    let caps: VideoChromaWire = serde_json::from_str(trimmed).map_err(|e| CoreError::Invalid {
        detail: format!("video_chroma_json is invalid: {e}"),
    })?;
    serde_json::to_value(caps).map_err(|e| CoreError::Invalid {
        detail: format!("video_chroma_json failed to encode: {e}"),
    })
}

/// Parses optional `video_chroma_json`, omitting it (`Ok(None)`) when `None` or whitespace-empty.
pub(crate) fn optional_video_chroma_json(raw: Option<&str>) -> Result<Option<serde_json::Value>> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_video_chroma_json)
        .transpose()
}

/// Returns `true` when `text` reports `field` as an unknown field in an `"unknown field"`
/// clause (bounded before `,` / ` expected` / newline so valid fields listed in serde's
/// `expected one of ...` suffix never false-positive).
fn mentions_unknown_field(text: &str, field: &str) -> bool {
    let backticked = format!("`{field}`");
    let quoted = format!("\"{field}\"");
    let escaped_quoted = format!("\\\"{field}\\\"");
    let mut rest = text;
    while let Some(idx) = rest.find("unknown field") {
        let after = &rest[idx + "unknown field".len()..];
        let clause_end = [after.find([',', '\n', '\r']), after.find(" expected")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(after.len());
        let clause = &after[..clause_end];
        if clause.contains(&backticked)
            || clause.contains(&quoted)
            || clause.contains(&escaped_quoted)
        {
            return true;
        }
        rest = after;
    }
    false
}

/// Returns `true` ONLY when `err` is an HTTP 400 [`CoreError::Refused`] whose `message` or
/// `body` identifies `field` as an unknown JSON field.
pub(crate) fn is_unknown_field_400(err: &CoreError, field: &str) -> bool {
    let CoreError::Refused {
        status: 400,
        message,
        body,
        ..
    } = err
    else {
        return false;
    };
    mentions_unknown_field(message, field) || mentions_unknown_field(body, field)
}

/// The `POST /v1/devices/screen/start` body for a signed seat screen start with optional
/// validated RFC 3927 §2.1 IPv4 link-local address and viewer `video_chroma` capabilities
/// (each omitted when absent for older `swd`s).
pub(crate) fn seat_screen_start_body_with_options(
    start: &SeatScreenStart,
    viewer_link_local_ipv4: Option<&str>,
    video_chroma_json: Option<&str>,
) -> Result<serde_json::Value> {
    let invalid = |detail: String| CoreError::Invalid { detail };
    if start.target_daemon.trim().is_empty() || start.target_seat.trim().is_empty() {
        return Err(invalid(
            "target_daemon and target_seat must not be empty".into(),
        ));
    }
    if !SEAT_SOURCE_MODES.contains(&start.source_mode.as_str()) {
        return Err(invalid(format!(
            "source_mode {:?} must be auto, display or virtual",
            start.source_mode
        )));
    }
    let req = &start.seat_request;
    if req.target_daemon != start.target_daemon || req.target_seat != start.target_seat {
        return Err(invalid(
            "the signed seat request names a different daemon or seat".into(),
        ));
    }
    if start.interactive && !req.requested_caps.input {
        return Err(invalid(
            "an interactive start needs a seat request that asks for input".into(),
        ));
    }
    req.verify(None)?;
    let validated_ll = viewer_link_local_ipv4
        .map(parse_viewer_link_local_ipv4)
        .transpose()?;
    let validated_chroma = optional_video_chroma_json(video_chroma_json)?;
    let mut payload = json!({
        "peer": start.target_daemon,
        "seat": start.target_seat,
        "source_mode": start.source_mode,
        "allow_input": start.interactive,
        "permissions": if start.interactive { "interactive" } else { "view_only" },
        "seat_request": req,
    });
    // The signed pins are the Seat v2 viewer node IDs `swd` holds an enrolled remote client to:
    // the viewer dials the host, pinned to both its control and media keys.
    if !req.viewer_vo_pin.trim().is_empty() && !req.viewer_vi_pin.trim().is_empty() {
        payload["viewer_node_id"] = json!(req.viewer_vo_pin);
        payload["viewer_media_node_id"] = json!(req.viewer_vi_pin);
        payload["pin_scheme"] = json!("spki_der_sha256_v2");
        payload["direction"] = json!("viewer_dials_host");
    }
    if let Some(viewer) = &start.viewer_iroh {
        viewer.validate()?;
        payload["viewer_iroh"] = json!(viewer);
    }
    if let Some(ip) = validated_ll {
        payload["viewer_link_local_ipv4"] = json!(ip.to_string());
    }
    if let Some(chroma) = validated_chroma {
        payload["video_chroma"] = chroma;
    }
    Ok(payload)
}
