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
        if peer.trim().is_empty() {
            return Err(CoreError::Invalid {
                detail: "peer must not be empty".into(),
            });
        }
        let mut payload = json!({
            "peer": peer,
            "source_mode": source_mode,
            "allow_input": allow_input,
        });
        if let Some(node_id) = viewer_node_id.filter(|s| !s.trim().is_empty()) {
            payload["viewer_node_id"] = json!(node_id);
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

#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_screen(op: &str, raw: &[u8]) -> serde_json::Value {
    if op == "stop" {
        return json!({ "message": "Screen sharing stopped cleanly" });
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
    json!({
        "session_id": "screen-fake-01",
        "peer": peer,
        "peer_label": peer,
        "answer": {
            "protocol_version": 1,
            "session_id": "screen-fake-01",
            "host_node_id": "0".repeat(64),
            "host_label": peer,
            "source_mode": source_mode,
            "allow_input": false,
            "candidates": [],
            "topology": { "displays": [] },
            "readiness": "ready",
            "permissions": { "os_label": "fake", "responsible_app": "fake", "entries": [] }
        },
        "message": format!("Screen sharing ready with {peer}")
    })
}
