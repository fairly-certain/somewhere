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
            Some((200, crate::devices::fake_screen(op, body)))
        }
        ("GET" | "POST", ["v1", "devices", "seat", op]) => {
            Some(crate::devices::fake_seat(op, body))
        }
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
