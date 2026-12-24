//! Ephemeral Plugged-In device-seat control routes (`/v1/devices/*`).
//!
//! Talks to `swd` over its local Unix socket without writing ephemeral focus/session state
//! to the client SQLite cache or daemon Operation journal.

use serde_json::json;

use crate::Core;
use crate::core::Inner;
use crate::error::{CoreError, Result};
use crate::seat_auth::{
    IrohMediaEndpoints, SeatLockdownRequest, SeatPairRedeemRequest, SeatSessionRequest,
};

impl Inner {
    /// Returns the raw JSON snapshot from `GET /v1/devices/seats` (`{ local, peers }`).
    pub fn devices_seats_json(&self) -> Result<String> {
        self.devices_call("GET", "/v1/devices/seats", None, &[])
    }

    /// Returns a freshly probed JSON snapshot from `GET /v1/devices/seats?refresh=1`,
    /// bypassing the daemon's peer discovery cache.
    pub fn devices_seats_refresh_json(&self) -> Result<String> {
        self.devices_call("GET", "/v1/devices/seats?refresh=1", None, &[])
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
        self.devices_call("POST", "/v1/devices/share", Some(body.as_bytes()), &[])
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
        self.devices_call("POST", "/v1/devices/stop", Some(body.as_bytes()), &[])
    }

    /// Routes focus to the remote peer (`remote = true`) or returns focus locally (`false`).
    pub fn devices_focus(&self, remote: bool) -> Result<String> {
        let body = json!({ "remote": remote }).to_string();
        self.devices_call("POST", "/v1/devices/focus", Some(body.as_bytes()), &[])
    }

    /// Asks the local `plugged-in-agent` to prompt/open settings for `kind` (or `"reveal"`).
    pub fn devices_permission(&self, kind: &str) -> Result<String> {
        let body = json!({ "kind": kind }).to_string();
        self.devices_call("POST", "/v1/devices/permission", Some(body.as_bytes()), &[])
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
        self.devices_call(
            "POST",
            "/v1/devices/screen/start",
            Some(body.as_bytes()),
            &[],
        )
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
        self.devices_call(
            "POST",
            "/v1/devices/screen/stop",
            Some(body.as_bytes()),
            &[],
        )
    }
}

/// The capture sources a seat screen session may ask for.
const SEAT_SOURCE_MODES: [&str; 3] = ["auto", "display", "virtual"];

/// A Wave 6 zero-trust screen start on one seat: the signed request travels with it, and
/// the host's `swd` verifies it against the controller's grant before any offer is made.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct SeatScreenStart {
    /// The host daemon (`"local"` for this one).
    pub target_daemon: String,
    /// The seat on that daemon (`host`, or `machine:<name>`).
    pub target_seat: String,
    /// `auto`, `display` or `virtual`.
    pub source_mode: String,
    /// Whether the viewer drives input.
    pub interactive: bool,
    pub seat_request: SeatSessionRequest,
    pub viewer_iroh: Option<IrohMediaEndpoints>,
}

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

/// The `POST /v1/devices/screen/start` body for a signed seat screen start.
#[cfg(test)]
pub(crate) fn seat_screen_start_body(start: &SeatScreenStart) -> Result<serde_json::Value> {
    seat_screen_start_body_with_link_local(start, None)
}

/// The `POST /v1/devices/screen/start` body for a signed seat screen start with an optional
/// validated RFC 3927 §2.1 IPv4 link-local address (omitted when `None` for older `swd`s).
pub(crate) fn seat_screen_start_body_with_link_local(
    start: &SeatScreenStart,
    viewer_link_local_ipv4: Option<&str>,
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
    Ok(payload)
}

/// Parses `raw` as a JSON object for a seat custody route.
fn json_object(raw: &str, what: &str) -> Result<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(raw).map_err(|e| CoreError::Invalid {
        detail: format!("{what} must be a JSON object: {e}"),
    })?;
    if !value.is_object() {
        return Err(CoreError::Invalid {
            detail: format!("{what} must be a JSON object"),
        });
    }
    Ok(value)
}

impl Inner {
    /// `GET /v1/devices/seat/list`: this host's seats, grants and lockdown state.
    pub fn devices_seat_list_json(&self) -> Result<String> {
        self.devices_call("GET", "/v1/devices/seat/list", None, &[])
    }

    /// `POST /v1/devices/seat/{op}` with a JSON object body.
    fn devices_seat_post(&self, op: &str, body: &serde_json::Value) -> Result<String> {
        let target = format!("/v1/devices/seat/{op}");
        let body = body.to_string();
        self.devices_call("POST", &target, Some(body.as_bytes()), &[])
    }

    /// `POST /v1/devices/seat/grant`: binds a `p256:` controller (or a daemon) to a seat.
    pub fn devices_seat_grant_json(&self, req_json: &str) -> Result<String> {
        self.devices_seat_post("grant", &json_object(req_json, "a seat grant")?)
    }

    /// `POST /v1/devices/seat/revoke`: revokes a grant by ID or principal.
    pub fn devices_seat_revoke_json(&self, req_json: &str) -> Result<String> {
        self.devices_seat_post("revoke", &json_object(req_json, "a seat revoke")?)
    }

    /// `POST /v1/devices/seat/pair`: mints a single-use `sw://pair?...` URI.
    pub fn devices_seat_pair_json(&self, req_json: &str) -> Result<String> {
        self.devices_seat_post("pair", &json_object(req_json, "a seat pair request")?)
    }

    /// `POST /v1/devices/seat/redeem`: redeems a pairing token with a signed body.
    pub fn devices_seat_redeem_json(&self, req_json: &str) -> Result<String> {
        let body = json_object(req_json, "a seat redeem")?;
        if let Ok(signed) = serde_json::from_value::<SeatPairRedeemRequest>(body.clone()) {
            signed.verify()?;
        }
        self.devices_seat_post("redeem", &body)
    }

    /// `POST /v1/devices/seat/access-request`: asks a federated peer to record a pending
    /// seat access request for a controller device.
    pub fn devices_seat_access_request_json(&self, req_json: &str) -> Result<String> {
        self.devices_seat_post(
            "access-request",
            &json_object(req_json, "a seat access request")?,
        )
    }

    /// `POST /v1/devices/seat/access-request/dismiss`: dismisses a pending local seat access
    /// request on the host's local socket.
    pub fn devices_seat_dismiss_access_request_json(&self, req_json: &str) -> Result<String> {
        self.devices_seat_post(
            "access-request/dismiss",
            &json_object(req_json, "a seat access request dismiss")?,
        )
    }

    /// `POST /v1/devices/seat/lockdown` (`{"locked": locked}`): `true` tears down every
    /// session and revokes every unattended lease; `false` clears the lockdown.
    pub fn devices_seat_lockdown_json(&self, locked: bool) -> Result<String> {
        self.devices_seat_post("lockdown", &json!({ "locked": locked }))
    }

    /// `POST /v1/devices/seat/lockdown` with a remote controller's signed engage.
    pub fn devices_seat_lockdown_signed_json(
        &self,
        signed: &SeatLockdownRequest,
    ) -> Result<String> {
        signed.verify()?;
        let body = serde_json::to_value(signed).map_err(|e| CoreError::Invalid {
            detail: format!("the signed lockdown does not encode: {e}"),
        })?;
        self.devices_seat_post("lockdown", &body)
    }

    /// `POST /v1/devices/screen/start` with caller-built parameters that carry a signed
    /// `seat_request`, checked here before it is sent.
    pub fn devices_screen_start_signed_json(&self, params_json: &str) -> Result<String> {
        let body = json_object(params_json, "signed screen start parameters")?;
        let req = body.get("seat_request").ok_or_else(|| CoreError::Invalid {
            detail: "signed screen start parameters need a seat_request".into(),
        })?;
        let req: SeatSessionRequest =
            serde_json::from_value(req.clone()).map_err(|e| CoreError::Invalid {
                detail: format!("seat_request is not a SeatSessionRequest: {e}"),
            })?;
        req.verify(None)?;
        let body = body.to_string();
        self.devices_call(
            "POST",
            "/v1/devices/screen/start",
            Some(body.as_bytes()),
            &[],
        )
    }

    /// `POST /v1/devices/screen/start` for a signed seat screen start.
    pub fn devices_screen_start_seat(&self, start: &SeatScreenStart) -> Result<String> {
        self.devices_screen_start_seat_with_link_local(start, None)
    }

    /// `POST /v1/devices/screen/start` for a signed seat screen start with an optional
    /// RFC 3927 §2.1 IPv4 link-local address for off-link USB bridge activation.
    pub fn devices_screen_start_seat_with_link_local(
        &self,
        start: &SeatScreenStart,
        viewer_link_local_ipv4: Option<&str>,
    ) -> Result<String> {
        let body =
            seat_screen_start_body_with_link_local(start, viewer_link_local_ipv4)?.to_string();
        self.devices_call(
            "POST",
            "/v1/devices/screen/start",
            Some(body.as_bytes()),
            &[],
        )
    }
}

#[uniffi::export]
impl Core {
    /// Queries local + federated Plugged-In device seats with cache bypass
    /// (`GET /v1/devices/seats?refresh=1`) as JSON.
    pub fn devices_seats_refresh_json(&self) -> Result<String> {
        self.inner.devices_seats_refresh_json()
    }

    /// Lists this host's seats, grants and lockdown state (`GET /v1/devices/seat/list`).
    pub fn devices_seat_list_json(&self) -> Result<String> {
        self.inner.devices_seat_list_json()
    }

    /// Grants a controller or daemon a seat (`POST /v1/devices/seat/grant`).
    pub fn devices_seat_grant_json(&self, req_json: String) -> Result<String> {
        self.inner.devices_seat_grant_json(&req_json)
    }

    /// Revokes a seat grant (`POST /v1/devices/seat/revoke`).
    pub fn devices_seat_revoke_json(&self, req_json: String) -> Result<String> {
        self.inner.devices_seat_revoke_json(&req_json)
    }

    /// Mints a single-use pairing URI (`POST /v1/devices/seat/pair`).
    pub fn devices_seat_pair_json(&self, req_json: String) -> Result<String> {
        self.inner.devices_seat_pair_json(&req_json)
    }

    /// Redeems a pairing token with a signed body (`POST /v1/devices/seat/redeem`).
    pub fn devices_seat_redeem_json(&self, req_json: String) -> Result<String> {
        self.inner.devices_seat_redeem_json(&req_json)
    }

    /// Requests seat access on a federated peer (`POST /v1/devices/seat/access-request`).
    pub fn devices_seat_access_request_json(&self, req_json: String) -> Result<String> {
        self.inner.devices_seat_access_request_json(&req_json)
    }

    /// Dismisses a pending local access request (`POST /v1/devices/seat/access-request/dismiss`).
    pub fn devices_seat_dismiss_access_request_json(&self, req_json: String) -> Result<String> {
        self.inner
            .devices_seat_dismiss_access_request_json(&req_json)
    }

    /// Locks (`true`) or unlocks (`false`) every seat (`POST /v1/devices/seat/lockdown`).
    pub fn devices_seat_lockdown_json(&self, locked: bool) -> Result<String> {
        self.inner.devices_seat_lockdown_json(locked)
    }

    /// Engages the lockdown as a remote controller, with its signed `sw-seat-lockdown-v1`
    /// body (`POST /v1/devices/seat/lockdown`).
    pub fn devices_seat_lockdown_signed_json(&self, signed: SeatLockdownRequest) -> Result<String> {
        self.inner.devices_seat_lockdown_signed_json(&signed)
    }

    /// Starts screen sharing with caller-built parameters carrying a signed `seat_request`.
    pub fn devices_screen_start_signed_json(&self, params_json: String) -> Result<String> {
        self.inner.devices_screen_start_signed_json(&params_json)
    }

    /// Starts screen sharing on one seat with a signed seat session request.
    pub fn devices_screen_start_seat(&self, start: SeatScreenStart) -> Result<String> {
        self.inner.devices_screen_start_seat(&start)
    }

    /// Starts screen sharing on one seat with a signed seat session request and an optional
    /// RFC 3927 §2.1 IPv4 link-local address for off-link USB bridge activation.
    pub fn devices_screen_start_seat_with_link_local(
        &self,
        start: SeatScreenStart,
        viewer_link_local_ipv4: Option<String>,
    ) -> Result<String> {
        self.inner
            .devices_screen_start_seat_with_link_local(&start, viewer_link_local_ipv4.as_deref())
    }
}

/// The read-only device diagnostics scope a delegated run names (`Sw-Device-Scope`).
pub(crate) const SCOPE_DIAGNOSTICS_READ: &str = "diagnostics:read";

impl Inner {
    /// One devices call whose answer is a contract JSON body, re-encoded for the host.
    /// Propagates the client's active Context (`X-Sw-Context`) so enrolled remote client devices
    /// scoped to specific Contexts succeed cleanly alongside local socket callers.
    pub(crate) fn devices_call(
        &self,
        method: &str,
        target: &str,
        body: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> Result<String> {
        let ctx_owned = self.context_headers();
        let mut headers: Vec<(&str, &str)> =
            ctx_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
        headers.extend_from_slice(extra);
        let (_, value) = self
            .session
            .json_with_headers(method, target, body, &headers)?;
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

/// The fake daemon's `/v1/devices/seat/*` routes: each echoes its request as the daemon
/// would project it.
#[cfg(feature = "fake-daemon")]
pub(crate) fn fake_seat(op: &str, raw: &[u8]) -> (u16, serde_json::Value) {
    let request: serde_json::Value = serde_json::from_slice(raw).unwrap_or_else(|_| json!({}));
    let body = match op {
        "list" => json!({
            "seats": [{ "seat": "host", "grants": [] }],
            "pending_access_requests": [],
            "locked": false,
        }),
        "lockdown" => json!({
            "locked": request.get("locked").and_then(serde_json::Value::as_bool).unwrap_or(true),
            "sessions_closed": 0,
            "leases_revoked": 0,
        }),
        "pair" => json!({
            "pair_uri": "sw://pair?daemon=dmn_00000000000000000000000001&token=fake-token",
            "expires_at_unix_s": 0,
            "request": request,
        }),
        "access-request" => json!({
            "status": "pending",
            "request": request,
        }),
        "access-request/dismiss" => json!({
            "dismissed": true,
            "request": request,
        }),
        _ => json!({ "ok": true, "op": op, "request": request }),
    };
    let mut body = body;
    body["contract_version"] = json!(crate::session::CONTRACT_VERSION);
    (200, body)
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::seat_auth::{
        ControllerKey, SeatCapabilities, SeatSessionParams, SoftwareP256Identity,
    };

    fn start(interactive: bool, caps: SeatCapabilities) -> SeatScreenStart {
        let key = ControllerKey::new(Arc::new(SoftwareP256Identity::generate().unwrap())).unwrap();
        let seat_request = SeatSessionRequest::sign(
            &key,
            SeatSessionParams {
                target_daemon: "dmn_host".into(),
                target_seat: "host".into(),
                requested_caps: caps,
                viewer_vo_pin: "vo".into(),
                viewer_vi_pin: "vi".into(),
                issued_at_unix_s: 1_796_832_000,
                ttl_s: 60,
            },
        )
        .unwrap();
        SeatScreenStart {
            target_daemon: "dmn_host".into(),
            target_seat: "host".into(),
            source_mode: "auto".into(),
            interactive,
            seat_request,
            viewer_iroh: Some(IrohMediaEndpoints {
                vo_endpoint_id: "vo-id".into(),
                vi_endpoint_id: "vi-id".into(),
                relay_urls: vec!["https://relay.example.org".into()],
                admission_token: None,
            }),
        }
    }

    #[test]
    fn seat_screen_start_body_carries_the_signed_request() {
        let s = start(true, SeatCapabilities::interactive());
        let body = seat_screen_start_body(&s).unwrap();
        assert_eq!(body["peer"], "dmn_host");
        assert_eq!(body["seat"], "host");
        assert_eq!(body["permissions"], "interactive");
        assert_eq!(body["seat_request"]["requested_caps"]["input"], true);
        assert_eq!(body["viewer_iroh"]["vo_endpoint_id"], "vo-id");
        assert_eq!(body["viewer_node_id"], "vo");
        assert_eq!(body["viewer_media_node_id"], "vi");
        assert_eq!(body["pin_scheme"], "spki_der_sha256_v2");
        assert_eq!(body["direction"], "viewer_dials_host");
        let back: SeatSessionRequest =
            serde_json::from_value(body["seat_request"].clone()).unwrap();
        back.verify(None).unwrap();
    }

    #[test]
    fn seat_screen_start_body_handles_optional_link_local_ipv4() {
        let s = start(false, SeatCapabilities::view_only());
        let omitted = seat_screen_start_body_with_link_local(&s, None).unwrap();
        assert!(omitted.get("viewer_link_local_ipv4").is_none());

        for (raw, expected) in [
            ("169.254.121.132", "169.254.121.132"),
            (" 169.254.121.132 ", "169.254.121.132"),
            ("169.254.10.0", "169.254.10.0"),
            ("169.254.10.255", "169.254.10.255"),
        ] {
            let body = seat_screen_start_body_with_link_local(&s, Some(raw)).unwrap();
            assert_eq!(body["viewer_link_local_ipv4"], json!(expected));
        }

        for bad in [
            "",
            "   ",
            "not-an-ip",
            "192.168.1.5",
            "169.254.0.1",
            "169.254.255.1",
            "169.254.169.254",
            "169.254.170.2",
        ] {
            assert!(
                matches!(
                    seat_screen_start_body_with_link_local(&s, Some(bad)),
                    Err(CoreError::Invalid { .. })
                ),
                "expected CoreError::Invalid for {bad:?}"
            );
        }
    }

    #[test]
    fn seat_screen_start_body_refuses_mismatches() {
        assert!(seat_screen_start_body(&start(true, SeatCapabilities::view_only())).is_err());
        let mut other_seat = start(false, SeatCapabilities::view_only());
        other_seat.target_seat = "machine:dev".into();
        assert!(seat_screen_start_body(&other_seat).is_err());
        let mut bad_mode = start(false, SeatCapabilities::view_only());
        bad_mode.source_mode = "physical_display".into();
        assert!(seat_screen_start_body(&bad_mode).is_err());
        let mut n0 = start(false, SeatCapabilities::view_only());
        if let Some(v) = n0.viewer_iroh.as_mut() {
            v.relay_urls = vec!["https://euw1-1.relay.iroh.network".into()];
        }
        assert!(seat_screen_start_body(&n0).is_err());
        let mut tampered = start(false, SeatCapabilities::view_only());
        tampered.seat_request.nonce = "0".repeat(32);
        assert!(seat_screen_start_body(&tampered).is_err());
    }

    #[cfg(feature = "fake-daemon")]
    #[test]
    fn fake_seat_handles_access_request_and_dismiss() {
        let (status, body) = fake_seat("access-request", br#"{"peer":"dmn_peer"}"#);
        assert_eq!(status, 200);
        assert_eq!(body["status"], "pending");
        assert_eq!(body["request"]["peer"], "dmn_peer");

        let (status, body) = fake_seat(
            "access-request/dismiss",
            br#"{"controller_key_id":"p256:00"}"#,
        );
        assert_eq!(status, 200);
        assert_eq!(body["dismissed"], true);
        assert_eq!(body["request"]["controller_key_id"], "p256:00");

        let (status, list) = fake_seat("list", b"");
        assert_eq!(status, 200);
        assert_eq!(list["pending_access_requests"], json!([]));
    }

    #[cfg(feature = "fake-daemon")]
    #[test]
    fn devices_seats_refresh_json_hits_refresh_query_on_fake_daemon() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("fake.sock");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let setup = crate::fixture::FixtureSetup {
            clock_ms: 1_764_104_400_000,
            daemon_id: "dmn_00000000000000000000000001".to_owned(),
            epoch: 1,
            build: "0.42.0-test".to_owned(),
            samples: crate::fixture::FixtureSamples {
                daemon: "contract/samples/kernel-view-daemon.json".to_owned(),
                registry: "contract/samples/kernel-view-registry.json".to_owned(),
                machines: "contract/samples/kernel-view-machines.json".to_owned(),
                operation: "contract/samples/kernel-operation-start-accepted.json".to_owned(),
                journal: "contract/samples/kernel-journal-start-machine.json".to_owned(),
            },
            client: "seats-refresh-test".to_owned(),
            receipt_ttl_ms: 7 * 24 * 3600 * 1000,
        };
        let _daemon = crate::fake::FakeDaemon::start(
            socket.display().to_string(),
            root.display().to_string(),
            setup,
            Arc::new(crate::SystemClock),
        )
        .expect("fake daemon");
        let cfg = crate::default_config(
            socket.display().to_string(),
            dir.path().join("store.sqlite").display().to_string(),
            "seats-refresh-test".into(),
        );
        let core = Core::new(cfg).expect("core");
        let normal: serde_json::Value =
            serde_json::from_str(&core.devices_seats_json().expect("seats")).expect("json");
        assert_eq!(normal["refreshed"], json!(false));

        let refreshed: serde_json::Value =
            serde_json::from_str(&core.devices_seats_refresh_json().expect("seats refresh"))
                .expect("json");
        assert_eq!(refreshed["refreshed"], json!(true));
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "test: local Unix socket listener thread is joined before returning"
    )]
    fn devices_seats_refresh_json_requests_refresh_query_path() {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("sw.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            reader.read_line(&mut request_line).expect("request line");
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("header");
                if line.trim().is_empty() {
                    break;
                }
            }
            let body = json!({
                "contract_version": crate::session::CONTRACT_VERSION,
                "local": { "daemon": "dmn_local", "is_self": true },
                "peers": [],
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            stream.flush().expect("flush");
            request_line
        });

        let cfg = crate::default_config(
            sock.to_string_lossy().into_owned(),
            dir.path().join("store.sqlite").display().to_string(),
            "seats-refresh-path-test".into(),
        );
        let core = Core::new(cfg).expect("core");
        let raw = core.devices_seats_refresh_json().expect("refresh seats");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(parsed["local"]["daemon"], json!("dmn_local"));

        let request_line = server.join().expect("server thread");
        assert!(
            request_line.starts_with("GET /v1/devices/seats?refresh=1 "),
            "expected GET /v1/devices/seats?refresh=1, got {request_line:?}"
        );
    }
}
