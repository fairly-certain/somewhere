//! Ephemeral Plugged-In device-seat control routes (`/v1/devices/*`).
//!
//! Talks to `swd` over its local Unix socket without writing ephemeral focus/session state
//! to the client SQLite cache or daemon Operation journal.

use serde_json::json;

use crate::core::Inner;
use crate::error::{CoreError, Result};
use crate::session;

impl Inner {
    /// Returns the raw JSON snapshot from `GET /v1/devices/seats` (`{ local, peers }`).
    pub fn devices_seats_json(&self) -> Result<String> {
        let (response, _) = self.session.json("GET", "/v1/devices/seats", None)?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices seats snapshot: {e}"),
        })
    }

    /// Starts a 1-click mutually-pinned mouse & keyboard sharing session with `peer` on `edge`
    /// (`left|right|top|bottom`), returning the daemon response JSON.
    pub fn devices_share(&self, peer: &str, edge: &str, enable_clipboard: bool) -> Result<String> {
        if peer.trim().is_empty() {
            return Err(CoreError::Invalid {
                detail: "peer must not be empty".into(),
            });
        }
        let body = json!({
            "peer": peer,
            "edge": edge,
            "enable_clipboard": enable_clipboard,
        })
        .to_string();
        let (response, _) =
            self.session
                .json("POST", "/v1/devices/share", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices share response: {e}"),
        })
    }

    /// Stops any active device sharing session locally and signals the remote peer.
    pub fn devices_stop(&self, peer: Option<&str>, session_id: Option<&str>) -> Result<String> {
        let mut payload = json!({});
        if let Some(p) = peer.filter(|s| !s.trim().is_empty()) {
            payload["peer"] = json!(p);
        }
        if let Some(s) = session_id.filter(|s| !s.trim().is_empty()) {
            payload["session_id"] = json!(s);
        }
        let body = payload.to_string();
        let (response, _) = self
            .session
            .json("POST", "/v1/devices/stop", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices stop response: {e}"),
        })
    }

    /// Routes focus to the remote peer (`remote = true`) or returns focus locally (`false`).
    pub fn devices_focus(&self, remote: bool) -> Result<String> {
        let body = json!({ "remote": remote }).to_string();
        let (response, _) =
            self.session
                .json("POST", "/v1/devices/focus", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices focus response: {e}"),
        })
    }

    /// Asks the local `plugged-in-agent` to prompt/open settings for `kind` (or `"reveal"`).
    pub fn devices_permission(&self, kind: &str) -> Result<String> {
        let body = json!({ "kind": kind }).to_string();
        let (response, _) =
            self.session
                .json("POST", "/v1/devices/permission", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices permission response: {e}"),
        })
    }

    /// Starts a 1-click mutually-pinned screen-sharing session with `peer` (`POST /v1/devices/screen/start`).
    pub fn devices_screen_start(
        &self,
        peer: &str,
        source_mode: &str,
        allow_input: bool,
        viewer_node_id: Option<&str>,
    ) -> Result<String> {
        self.devices_screen_start_v2(
            peer,
            source_mode,
            allow_input,
            viewer_node_id,
            None,
            None,
            None,
        )
    }

    /// Starts a Seat Wire Protocol v2 dual-channel (`VO` + `VI`) mutually-pinned screen-sharing
    /// session with `peer` (`POST /v1/devices/screen/start`).
    #[expect(
        clippy::too_many_arguments,
        reason = "v2 dual-channel viewer parameters map 1:1 onto ScreenStartParams"
    )]
    pub fn devices_screen_start_v2(
        &self,
        peer: &str,
        source_mode: &str,
        allow_input: bool,
        viewer_node_id: Option<&str>,
        viewer_media_node_id: Option<&str>,
        pin_scheme: Option<&str>,
        direction: Option<&str>,
    ) -> Result<String> {
        if peer.trim().is_empty() {
            return Err(CoreError::Invalid {
                detail: "peer must not be empty".into(),
            });
        }
        let mut payload = json!({
            "peer": peer,
            "source_mode": source_mode,
            "allow_input": allow_input,
            "permissions": if allow_input { "interactive" } else { "view_only" },
        });
        if let Some(node_id) = viewer_node_id.filter(|s| !s.trim().is_empty()) {
            payload["viewer_node_id"] = json!(node_id);
        }
        if let Some(media_id) = viewer_media_node_id.filter(|s| !s.trim().is_empty()) {
            payload["viewer_media_node_id"] = json!(media_id);
        }
        if let Some(scheme) = pin_scheme.filter(|s| !s.trim().is_empty()) {
            payload["pin_scheme"] = json!(scheme);
        }
        if let Some(dir) = direction.filter(|s| !s.trim().is_empty()) {
            payload["direction"] = json!(dir);
        }
        let body = payload.to_string();
        let (response, _) =
            self.session
                .json("POST", "/v1/devices/screen/start", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices screen start response: {e}"),
        })
    }

    /// Stops an active screen-sharing session locally and on the remote peer (`POST /v1/devices/screen/stop`).
    pub fn devices_screen_stop(
        &self,
        peer: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<String> {
        let mut payload = json!({});
        if let Some(p) = peer.filter(|s| !s.trim().is_empty()) {
            payload["peer"] = json!(p);
        }
        if let Some(s) = session_id.filter(|s| !s.trim().is_empty()) {
            payload["session_id"] = json!(s);
        }
        let body = payload.to_string();
        let (response, _) =
            self.session
                .json("POST", "/v1/devices/screen/stop", Some(body.as_bytes()))?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding devices screen stop response: {e}"),
        })
    }
}

/// The read-only device diagnostics scope a delegated run names (`Sw-Device-Scope`).
pub(crate) const SCOPE_DIAGNOSTICS_READ: &str = "diagnostics:read";

impl Inner {
    /// One devices call whose answer is a contract JSON body, re-encoded for the host.
    fn devices_call(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> Result<String> {
        let (_, value) = self
            .session
            .json_with_headers(method, target, body, extra)?;
        self.answered();
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding the {target} answer: {e}"),
        })
    }

    /// The read-only device diagnostics (`GET /v1/devices/status`) as the local socket owner.
    pub fn devices_status_json(&self) -> Result<String> {
        self.devices_call("GET", "/v1/devices/status", None, &[])
    }

    /// The read-only device diagnostics as a delegated run: `Sw-Delegation` names the
    /// grant's Decision, and `Sw-Device-Scope: diagnostics:read` the only scope a run may use.
    pub fn devices_status_json_delegated(&self, delegation: &str) -> Result<String> {
        let delegation = delegation.trim();
        if delegation.is_empty() || delegation.bytes().any(|b| b.is_ascii_control()) {
            return Err(CoreError::Invalid {
                detail: "delegation must name the grant's Decision (dec_…)".into(),
            });
        }
        let extra = [
            ("Sw-Delegation", delegation),
            ("Sw-Device-Scope", SCOPE_DIAGNOSTICS_READ),
        ];
        self.devices_call("GET", "/v1/devices/status", None, &extra)
    }

    /// Says goodbye to every enrolled peer before the host sleeps (`action` `sleep`), or
    /// that it woke (`wake`), through `POST /v1/devices/presleep`.
    pub fn devices_presleep(&self, action: &str, reason: Option<&str>) -> Result<String> {
        let Some(action) = presleep_action(action) else {
            return Err(CoreError::Invalid {
                detail: format!("presleep action {action:?} must be sleep or wake"),
            });
        };
        let mut payload = json!({ "action": action });
        if let Some(reason) = reason.map(str::trim).filter(|r| !r.is_empty()) {
            payload["reason"] = json!(reason);
        }
        let body = payload.to_string();
        self.devices_call("POST", "/v1/devices/presleep", Some(body.as_bytes()), &[])
    }
}

/// `sleep` or `wake`, trimmed and ASCII case-insensitive.
fn presleep_action(raw: &str) -> Option<&'static str> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("sleep") {
        Some("sleep")
    } else if raw.eq_ignore_ascii_case("wake") {
        Some("wake")
    } else {
        None
    }
}

#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_screen(op: &str, raw: &[u8]) -> serde_json::Value {
    if op == "stop" {
        return json!({
            "contract_version": crate::session::CONTRACT_VERSION,
            "message": "Screen sharing stopped cleanly",
        });
    }
    let body: serde_json::Value = serde_json::from_slice(raw).unwrap_or_else(|_| json!({}));
    let peer = body
        .get("peer")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("fake-peer");
    let source_mode = body
        .get("source_mode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("display");
    let allow_input = body
        .get("allow_input")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let perms = if allow_input {
        "interactive"
    } else {
        "view_only"
    };
    let pin_scheme = body
        .get("pin_scheme")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("spki_der_sha256_v2");
    let ctrl_cands = json!([{ "addr": "127.0.0.1:51000", "kind": "direct_lan" }]);
    let media_cands = json!([{ "addr": "127.0.0.1:51001", "kind": "direct_lan" }]);
    let host_pin = "0".repeat(64);
    json!({
        "contract_version": crate::session::CONTRACT_VERSION,
        "session_id": "screen-fake-01",
        "peer": peer,
        "peer_label": peer,
        "answer": {
            "protocol_version": 2,
            "session_id": "screen-fake-01",
            "pin_scheme": pin_scheme,
            "direction": "viewer_dials_host",
            "host_node_id": host_pin,
            "host_label": peer,
            "source_mode": source_mode,
            "permissions": perms,
            "allow_input": allow_input,
            "control_candidates": ctrl_cands,
            "media_candidates": media_cands,
            "topology": { "generation": 1, "displays": [] },
            "readiness": "ready",
            "os_permissions": { "os_label": "fake", "responsible_app": "fake", "entries": [] }
        },
        "viewer_grant": {
            "session_id": "screen-fake-01",
            "host_label": peer,
            "host_node_id": "0".repeat(64),
            "pin_scheme": pin_scheme,
            "direction": "viewer_dials_host",
            "permissions": perms,
            "control_candidates": [{ "addr": "127.0.0.1:51000", "kind": "direct_lan" }],
            "media_candidates": [{ "addr": "127.0.0.1:51001", "kind": "direct_lan" }],
            "session_binding_token": "a".repeat(32),
            "expires_at_unix_s": 0
        },
        "message": format!("Screen sharing ready with {peer}")
    })
}

#[cfg(feature = "fake-daemon")]
fn fake_refusal(status: u16, code: &str, reason: &str, message: &str) -> (u16, serde_json::Value) {
    let body = json!({
        "contract_version": crate::session::CONTRACT_VERSION,
        "error": { "code": code, "reason": reason, "message": message },
    });
    (status, body)
}

/// The fake daemon's `GET /v1/devices/status`, as the daemon projects it: a direct read, or
/// a delegated one under the diagnostics scope.
#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_devices_status(headers: &[(String, String)]) -> (u16, serde_json::Value) {
    let delegation = crate::http::header(headers, "Sw-Delegation");
    if delegation.is_some_and(|d| d.trim().is_empty()) {
        return fake_refusal(
            400,
            "invalid",
            "SW_INVALID_ARGUMENT",
            "the Sw-Delegation header is empty",
        );
    }
    let delegated = delegation.is_some();
    if delegated && crate::http::header(headers, "Sw-Device-Scope") != Some(SCOPE_DIAGNOSTICS_READ)
    {
        return fake_refusal(
            403,
            "decision-denied",
            "SW_DEVICE_SCOPE",
            "a delegated run may read device status only under the read-only diagnostics scope",
        );
    }
    let body = json!({
        "contract_version": crate::session::CONTRACT_VERSION,
        "scope": SCOPE_DIAGNOSTICS_READ,
        "delegated": delegated,
        "policy": { "allow_router_portmapping_hints": false },
        "local": {
            "daemon": "dmn_00000000000000000000000001",
            "draining": false,
            "agent_running": true,
            "readiness": "ready",
            "os": "macos",
            "form_factor": "laptop",
            "roles": ["host", "viewer"],
            "os_permissions": { "accessibility": "granted", "screen_recording": "granted" },
            "tailscale": { "reachable": true, "backend_state": "Running", "health_warnings": [] },
        },
        "peers": [
            {
                "daemon": "dmn_00000000000000000000000002",
                "display_name": "Desk",
                "reachable": true,
                "agent_running": true,
                "readiness": "ready",
                "os": "linux",
                "form_factor": "desktop",
                "roles": ["host"],
                "draining": false,
                "network_path": { "kind": "direct_lan" },
                "network_path_kind": "direct_lan",
                "remediation_hints": [],
            },
            {
                "daemon": "dmn_00000000000000000000000003",
                "display_name": "Travel",
                "reachable": true,
                "agent_running": true,
                "readiness": "needs_consent",
                "os": "macos",
                "form_factor": "laptop",
                "roles": ["viewer"],
                "draining": true,
                "network_path": { "kind": "tailscale_derp", "region": "fra" },
                "network_path_kind": "tailscale_derp",
                "remediation_hints": ["The peer is going to sleep; it rejoins when it wakes."],
            },
        ],
    });
    (200, body)
}

/// The fake daemon's `POST /v1/devices/presleep`: a report as the federation writes it.
#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_devices_presleep(
    headers: &[(String, String)],
    raw: &[u8],
) -> (u16, serde_json::Value) {
    if crate::http::header(headers, "Sw-Delegation").is_some() {
        return fake_refusal(
            403,
            "decision-denied",
            "SW_DEVICE_DELEGATION",
            "a delegated run may only read GET /v1/devices/status",
        );
    }
    let request: serde_json::Value = if raw.iter().all(u8::is_ascii_whitespace) {
        json!({})
    } else {
        match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(e) => return fake_refusal(400, "invalid", "SW_INVALID_ARGUMENT", &e.to_string()),
        }
    };
    let action = match request.get("action").and_then(serde_json::Value::as_str) {
        None => Some("sleep"),
        Some(a) => presleep_action(a),
    };
    let Some(action) = action else {
        return fake_refusal(
            400,
            "invalid",
            "SW_INVALID_ARGUMENT",
            "invalid presleep action (expected sleep|wake)",
        );
    };
    let body = json!({
        "contract_version": crate::session::CONTRACT_VERSION,
        "action": action,
        "daemon": "dmn_00000000000000000000000001",
        "epoch": 1,
        "draining": action == "sleep",
        "hlc": { "wall_ms": 1_780_000_000_000_u64, "logical": 0, "daemon_id": "dmn_00000000000000000000000001" },
        "peers_notified": 2,
        "peers_failed": 0,
    });
    (200, body)
}
