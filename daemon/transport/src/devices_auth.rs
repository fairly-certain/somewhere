//! Authorization and fail-closed guards for `/v1/devices/*` routes.
//!
//! Enforces three distinct caller boundaries:
//! 1. Local socket owner: full access to KVM, diagnostics, and screen-sharing routes.
//! 2. Delegated agent runs (`Sw-Delegation`): refused (`403`) on every route except a
//!    local-socket `GET /v1/devices/status` carrying `Sw-Device-Scope: diagnostics:read` under a
//!    diagnostics ceiling. Remote clients carrying `Sw-Delegation` are refused on every route,
//!    including `GET /v1/devices/status`.
//! 3. Enrolled remote client devices (`Caller::is_remote_client()`): refused (`403`) on all
//!    host-local KVM mutation and admin routes (`share`, `stop`, `focus`, `permission`,
//!    `presleep`); permitted on `seats`, `status`, `screen/start` (strictly client-owned Seat v2
//!    `spki_der_sha256_v2` + `viewer_dials_host` with both control and media pins), and
//!    `screen/stop` (strictly naming a `session_id` owned by that client device).

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sw_kernel::{Code, Reason, Refusal};

use crate::client_devices::{SW_CLIENT_DEVICE_FORBIDDEN, forbidden};
use crate::devices::ScreenStartParams;
use crate::errors;
use crate::guard::Caller;

/// The request header naming a delegated run's device scope.
pub const HEADER_DEVICE_SCOPE: &str = "Sw-Device-Scope";
/// The only device scope a delegated run may name: read-only seat diagnostics.
pub const SCOPE_DIAGNOSTICS_READ: &str = "diagnostics:read";
/// Grant ceilings that permit a delegated run to read `GET /v1/devices/status`.
pub const DIAGNOSTIC_DELEGATION_CEILINGS: &[&str] = &[
    "device-diagnostics",
    "devices-diagnostics",
    "devices.status.read",
    "devices:status:read",
];
/// The View name a delegated diagnostics read is recorded under on its grant.
pub const DEVICES_STATUS_VIEW: &str = "devices.status";

pub(crate) const DELEGATION_FORBIDDEN: &str = "SW_DEVICE_DELEGATION_FORBIDDEN";
/// A remote screen start without a signed seat request by the client device's own key.
pub(crate) const SW_SEAT_REQUEST_REQUIRED: Reason = Reason::new("SW_SEAT_REQUEST_REQUIRED");

const REMOTE_REQUIRED_PIN_SCHEME: &str = "spki_der_sha256_v2";
const REMOTE_REQUIRED_DIRECTION: &str = "viewer_dials_host";

/// The exact `/v1/devices/*` paths an enrolled remote client device may reach.
/// Host-local KVM mutation and admin routes stay strictly local-socket-only.
pub(crate) const REMOTE_ALLOWED_DEVICE_PATHS: &[&str] = &[
    "/v1/devices/seats",
    "/v1/devices/status",
    "/v1/devices/screen/start",
    "/v1/devices/screen/stop",
    crate::devices_seat::SEAT_LOCKDOWN_PATH,
    crate::devices_seat::SEAT_REDEEM_PATH,
    crate::devices_seat::SEAT_ACCESS_REQUEST_PATH,
];

/// Whether `path` is one of the scoped screen-viewer or roster `/v1/devices/*` endpoints
/// permitted to an enrolled remote client device.
#[must_use]
pub(crate) fn is_remote_allowed_device_path(path: &str) -> bool {
    REMOTE_ALLOWED_DEVICE_PATHS.contains(&path)
}

/// Whether `ceiling` names a read-only device diagnostics ceiling (trimmed, ASCII
/// case-insensitive).
#[must_use]
pub fn is_diagnostic_delegation_ceiling(ceiling: &str) -> bool {
    let trimmed = ceiling.trim();
    DIAGNOSTIC_DELEGATION_CEILINGS
        .iter()
        .any(|allowed| trimmed.eq_ignore_ascii_case(allowed))
}

pub(crate) fn delegation_forbidden(message: impl Into<String>, hint: &str) -> Response {
    let refusal = Refusal::new(
        Code::DecisionDenied,
        Reason::new(DELEGATION_FORBIDDEN),
        message.into(),
    )
    .with_hint(hint.to_owned());
    errors::raw(StatusCode::FORBIDDEN, &refusal)
}

/// Every route but a local `GET /v1/devices/status` refuses a delegated run, whatever scope or
/// grant it presents.
pub(crate) fn refuse_if_delegated(headers: &HeaderMap) -> Option<Response> {
    headers.contains_key(crate::mcp::HEADER_DELEGATION).then(|| {
        delegation_forbidden(
            "delegated agent runs cannot control or enumerate physical device seats",
            "A delegated run may only read GET /v1/devices/status with Sw-Device-Scope: diagnostics:read under a device-diagnostics grant.",
        )
    })
}

pub(crate) fn names_diagnostics_scope(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_DEVICE_SCOPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(SCOPE_DIAGNOSTICS_READ))
}

/// Fail-closed check for `POST /v1/devices/screen/start` when invoked by an enrolled remote
/// client device: requires client-owned Seat v2 pins (`viewer_node_id` and
/// `viewer_media_node_id`), `pin_scheme == "spki_der_sha256_v2"`, and
/// `direction == "viewer_dials_host"`. Never allows a remote client to trigger an
/// `agent_owned` viewer window on the host or steer the host to dial back (`host_dials_viewer`).
pub(crate) fn validate_remote_screen_start(
    caller: &Caller,
    params: &ScreenStartParams,
    enrolled_controller: &dyn Fn(&str) -> bool,
) -> Option<Response> {
    if !caller.is_remote_client() {
        return None;
    }
    let has_ctrl_pin = params
        .viewer_node_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_ctrl_pin {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "enrolled remote client devices must supply viewer_node_id; host-owned viewer windows are forbidden for remote clients",
        ));
    }
    let has_media_pin = params
        .viewer_media_node_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_media_pin {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "enrolled remote client devices must supply viewer_media_node_id for Seat v2 dual-channel custody",
        ));
    }
    let pin_ok = params
        .pin_scheme
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(REMOTE_REQUIRED_PIN_SCHEME));
    if !pin_ok {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            format!(
                "enrolled remote client devices must request pin_scheme {REMOTE_REQUIRED_PIN_SCHEME:?}"
            ),
        ));
    }
    let dir_ok = params
        .direction
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(REMOTE_REQUIRED_DIRECTION));
    if !dir_ok {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            format!(
                "enrolled remote client devices must request direction {REMOTE_REQUIRED_DIRECTION:?}"
            ),
        ));
    }
    validate_remote_seat_request(caller, params, enrolled_controller)
}

/// Closes the confused-deputy relay (G2): an enrolled remote client device must present a
/// signed `seat_request` by the very key it authenticated with, so a relaying daemon can never
/// start a session on another host in its own name. The target verifies the signature.
/// A device enrolled under a legacy carrier key (`tailscale:` or `iroh:`) may instead present a
/// request by a P-256 controller whose SPKI this host has enrolled in a seat grant.
fn validate_remote_seat_request(
    caller: &Caller,
    params: &ScreenStartParams,
    enrolled_controller: &dyn Fn(&str) -> bool,
) -> Option<Response> {
    let device_key = caller.remote_client().map(|rc| rc.device_key.as_str())?;
    let Some(request) = params.seat_request.as_ref() else {
        return Some(forbidden(
            SW_SEAT_REQUEST_REQUIRED,
            "enrolled remote client devices must present a signed seat_request (SeatSessionRequest v1)",
        ));
    };
    let claimed = request.claimed_key_id();
    let own_key = claimed.as_deref() == Some(device_key);
    let legacy_device = !crate::seat_crypto::is_key_id(device_key);
    let enrolled = legacy_device && claimed.as_deref().is_some_and(enrolled_controller);
    if !own_key && !enrolled {
        return Some(forbidden(
            SW_SEAT_REQUEST_REQUIRED,
            format!(
                "the seat_request's controller_key_id {:?} is not this client device's key {device_key}",
                request.controller_key_id
            ),
        ));
    }
    None
}

/// Fail-closed check for `POST /v1/devices/screen/stop` when invoked by an enrolled remote
/// client device: requires an explicit `session_id` so a remote client can never issue a
/// wildcard stop against a local desktop or sibling client session.
pub(crate) fn validate_remote_screen_stop(
    caller: &Caller,
    session_id: Option<&str>,
) -> Option<Response> {
    if !caller.is_remote_client() {
        return None;
    }
    let has_sid = session_id.is_some_and(|s| !s.trim().is_empty());
    if !has_sid {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "enrolled remote client devices must specify session_id when stopping a screen session",
        ));
    }
    None
}
