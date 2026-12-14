//! Screen transport replacement (D-022): `POST /v1/devices/screen/replace`.
//!
//! The local viewer asks the host of the screen session it views to replace the session's
//! transport pair with fresh viewer pins, a fresh binding token and fresh candidates. The
//! session's own request timeout bounds the call; `swd` bounds its hop to the host.

use serde_json::{Value, json};

use crate::Core;
use crate::core::Inner;
use crate::error::{CoreError, Result};

const SCREEN_REPLACE_PATH: &str = "/v1/devices/screen/replace";

/// A replacement for the transport pair of the screen session this host views.
/// `session_binding_token` is a secret: the `Debug` form hides it.
#[derive(Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct ScreenReplace {
    /// The host daemon of the viewed session (`"local"` for this host's own screen).
    pub peer: String,
    pub session_id: String,
    /// The replacement pair's generation: the initial pair is 1, so the first replacement
    /// is 2, rising with each replacement (as in `plugged-in-seat`).
    pub pair_generation: u64,
    /// The new viewer pins, 64 hexadecimal characters each.
    pub viewer_node_id: String,
    pub viewer_media_node_id: String,
    /// The new binding token, 32 hexadecimal characters.
    pub session_binding_token: String,
    pub pin_scheme: Option<String>,
    /// `viewer_dials_host` (the default) or `host_dials_viewer`.
    pub direction: Option<String>,
    /// The viewer's own `[{ "addr", "kind" }]` listeners under `host_dials_viewer`, as JSON.
    pub control_candidates_json: Option<String>,
    pub media_candidates_json: Option<String>,
    /// The seat: `host` (the default) or `machine:<provider>/<name>`.
    pub seat: Option<String>,
}

impl std::fmt::Debug for ScreenReplace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenReplace")
            .field("peer", &self.peer)
            .field("session_id", &self.session_id)
            .field("pair_generation", &self.pair_generation)
            .field("session_binding_token", &"<redacted>")
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}

fn invalid(detail: impl Into<String>) -> CoreError {
    CoreError::Invalid {
        detail: detail.into(),
    }
}

fn hex(raw: &str, len: usize, field: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.len() != len || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(format!(
            "{field} must be exactly {len} hexadecimal characters"
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

fn candidates(raw: Option<&str>, field: &str) -> Result<Value> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(json!([]));
    };
    match serde_json::from_str::<Value>(raw) {
        Ok(list @ Value::Array(_)) => Ok(list),
        _ => Err(invalid(format!("{field} must be a JSON array"))),
    }
}

/// The `POST /v1/devices/screen/replace` body, checked before it is sent.
pub(crate) fn screen_replace_body(r: &ScreenReplace) -> Result<Value> {
    let peer = r.peer.trim();
    let session_id = r.session_id.trim();
    if peer.is_empty() || session_id.is_empty() {
        return Err(invalid("peer and session_id must not be empty"));
    }
    if r.pair_generation < 2 {
        return Err(invalid(
            "pair_generation must be 2 or more: the initial pair is generation 1",
        ));
    }
    let mut body = json!({
        "peer": peer,
        "session_id": session_id,
        "pair_generation": r.pair_generation,
        "viewer_node_id": hex(&r.viewer_node_id, 64, "viewer_node_id")?,
        "viewer_media_node_id": hex(&r.viewer_media_node_id, 64, "viewer_media_node_id")?,
        "session_binding_token": hex(&r.session_binding_token, 32, "session_binding_token")?,
        "control_candidates": candidates(r.control_candidates_json.as_deref(), "control_candidates_json")?,
        "media_candidates": candidates(r.media_candidates_json.as_deref(), "media_candidates_json")?,
    });
    let optional = [
        ("pin_scheme", &r.pin_scheme),
        ("direction", &r.direction),
        ("seat", &r.seat),
    ];
    for (key, value) in optional {
        if let Some(v) = value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body[key] = json!(v);
        }
    }
    Ok(body)
}

impl Inner {
    /// `POST /v1/devices/screen/replace`: replaces the viewed session's transport pair.
    pub fn devices_screen_replace(&self, replace: &ScreenReplace) -> Result<String> {
        let body = screen_replace_body(replace)?.to_string();
        self.devices_call("POST", SCREEN_REPLACE_PATH, Some(body.as_bytes()), &[])
    }
}

#[uniffi::export]
impl Core {
    /// Replaces the transport pair of the screen session this host views, with fresh pins,
    /// binding token and candidates (`POST /v1/devices/screen/replace`). A host that cannot
    /// answers `SW_UNSUPPORTED`; restart the session then.
    pub fn devices_screen_replace(&self, replace: ScreenReplace) -> Result<String> {
        self.inner.devices_screen_replace(&replace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replace() -> ScreenReplace {
        ScreenReplace {
            peer: " dmn_host ".into(),
            session_id: "screen-1".into(),
            pair_generation: 2,
            viewer_node_id: "A".repeat(64),
            viewer_media_node_id: "b".repeat(64),
            session_binding_token: "c".repeat(32),
            direction: Some("host_dials_viewer".into()),
            control_candidates_json: Some(
                r#"[{"addr":"192.168.1.5:41000","kind":"direct_lan"}]"#.into(),
            ),
            ..ScreenReplace::default()
        }
    }

    #[test]
    fn replace_body_normalizes_and_carries_every_field() {
        let body = screen_replace_body(&replace()).unwrap();
        assert_eq!(body["peer"], "dmn_host");
        assert_eq!(body["pair_generation"], 2);
        assert_eq!(body["viewer_node_id"], "a".repeat(64));
        assert_eq!(body["session_binding_token"], "c".repeat(32));
        assert_eq!(body["direction"], "host_dials_viewer");
        assert_eq!(body["control_candidates"][0]["kind"], "direct_lan");
        assert_eq!(body["media_candidates"], json!([]));
        assert!(body.get("pin_scheme").is_none());
        assert!(body.get("seat").is_none());
    }

    #[test]
    fn replace_body_refuses_bad_arguments_before_sending() {
        let cases: [fn(&mut ScreenReplace); 7] = [
            |r| r.peer = " ".into(),
            |r| r.session_id = String::new(),
            |r| r.pair_generation = 0,
            |r| r.pair_generation = 1,
            |r| r.viewer_media_node_id = "z".repeat(64),
            |r| r.session_binding_token = "c".repeat(31),
            |r| r.media_candidates_json = Some(r#"{"addr":"x"}"#.into()),
        ];
        for (i, case) in cases.into_iter().enumerate() {
            let mut r = replace();
            case(&mut r);
            assert!(screen_replace_body(&r).is_err(), "case {i}");
        }
    }

    #[test]
    fn replace_debug_hides_the_binding_token() {
        let shown = format!("{:?}", replace());
        assert!(!shown.contains(&"c".repeat(32)));
        assert!(shown.contains("<redacted>"));
    }
}
