//! Non-journaled host Tailscale status & LocalAPI re-authentication routes (`/v1/host/tailscale/*`).
//!
//! Ephemeral interactive `auth_url` values are returned strictly in memory to the direct
//! socket owner and never written to the client SQLite store or daemon Operation journal.

use crate::core::Inner;
use crate::error::{CoreError, Result};
use crate::session;

impl Inner {
    /// Returns the raw JSON snapshot from `GET /v1/host/tailscale/status`.
    pub fn host_tailscale_status_json(&self) -> Result<String> {
        let (response, _) = self
            .session
            .json("GET", "/v1/host/tailscale/status", None)?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding host tailscale status response: {e}"),
        })
    }

    /// Triggers Tailscale LocalAPI `login-interactive` via `POST /v1/host/tailscale/reauth`,
    /// returning the daemon response JSON containing the ephemeral `auth_url`.
    pub fn host_tailscale_reauth(&self) -> Result<String> {
        let (response, _) = self
            .session
            .json("POST", "/v1/host/tailscale/reauth", None)?;
        self.answered();
        let value = session::answer(&response)?;
        serde_json::to_string(&value).map_err(|e| CoreError::Protocol {
            detail: format!("failed encoding host tailscale reauth response: {e}"),
        })
    }
}

/// The fake daemon's ephemeral routes: a status and body, or `None` for no such path.
#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_ephemeral_route(
    method: &str,
    parts: &[&str],
    request: &crate::fake::Request,
) -> Option<(u16, serde_json::Value)> {
    let (headers, body) = (&request.headers, &request.body);
    match (method, parts) {
        ("POST", ["v1", "devices", "screen", op @ ("start" | "stop")]) => {
            Some((200, fake_screen(op, body)))
        }
        ("GET" | "POST", ["v1", "devices", "seat", op]) => {
            Some(crate::devices::fake_seat(op, body))
        }
        ("POST", ["v1", "devices", "seat", "access-request", "dismiss"]) => {
            Some(crate::devices::fake_seat("access-request/dismiss", body))
        }
        ("GET", ["v1", "devices", "seats"]) => Some(fake_devices_seats(&request.query)),
        ("GET", ["v1", "devices", "status"]) => Some(crate::devices::fake_devices_status(headers)),
        ("POST", ["v1", "devices", "presleep"]) => {
            Some(crate::devices::fake_devices_presleep(headers, body))
        }
        ("GET", ["v1", "host", "tailscale", "status"]) => {
            Some((200, fake_host_tailscale("status")))
        }
        ("POST", ["v1", "host", "tailscale", "reauth"]) => {
            Some((200, fake_host_tailscale("reauth")))
        }
        _ => None,
    }
}

#[cfg(feature = "fake-daemon")]
fn fake_devices_seats(
    query: &std::collections::HashMap<String, String>,
) -> (u16, serde_json::Value) {
    let refreshed = matches!(
        query.get("refresh").map(String::as_str),
        Some("1" | "true" | "yes")
    );
    let body = serde_json::json!({
        "contract_version": crate::session::CONTRACT_VERSION,
        "refreshed": refreshed,
        "seat_locked_down": false,
        "local": {
            "daemon": "dmn_00000000000000000000000001",
            "display_name": "Local",
            "peer": "local",
            "is_self": true,
            "agent_running": true,
            "readiness": "ready",
            "os": "macos",
            "form_factor": "laptop",
            "roles": ["host", "viewer"],
        },
        "peers": [],
    });
    (200, body)
}

#[cfg(feature = "fake-daemon")]
fn fake_screen(op: &str, raw: &[u8]) -> serde_json::Value {
    if op == "stop" {
        return serde_json::json!({
            "contract_version": crate::session::CONTRACT_VERSION,
            "message": "Screen sharing stopped cleanly",
        });
    }
    let body: serde_json::Value =
        serde_json::from_slice(raw).unwrap_or_else(|_| serde_json::json!({}));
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
    let ctrl_cands = serde_json::json!([{ "addr": "127.0.0.1:51000", "kind": "direct_lan" }]);
    let media_cands = serde_json::json!([{ "addr": "127.0.0.1:51001", "kind": "direct_lan" }]);
    let host_pin = "0".repeat(64);
    serde_json::json!({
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
pub(crate) fn fake_host_tailscale(op: &str) -> serde_json::Value {
    if op == "reauth" {
        return serde_json::json!({
            "backend_state": "NeedsLogin",
            "version": "1.90.0",
            "dns_name": "fake-host.example.ts.net",
            "node_id": "nFakeHost01",
            "key_expiry": "2026-12-08T16:23:36Z",
            "key_expiry_disabled": false,
            "auth_url": "https://login.tailscale.com/a/fake-reauth-01",
            "admin_machines_url": "https://login.tailscale.com/admin/machines",
        });
    }
    serde_json::json!({
        "backend_state": "Running",
        "version": "1.90.0",
        "dns_name": "fake-host.example.ts.net",
        "node_id": "nFakeHost01",
        "key_expiry": null,
        "key_expiry_disabled": true,
        "admin_machines_url": "https://login.tailscale.com/admin/machines",
    })
}
