//! Seat access administration, headless pairing and emergency lockdown
//! (`/v1/devices/seat/*`), served by the composition root's [`DeviceSeats::seat_admin`].
//!
//! - `list`, `grant`, `revoke` and `pair` are local-socket-only: a remote client device and a
//!   delegated run are refused with `403`.
//! - `lockdown` clears only on the local socket. An enrolled remote controller may engage it
//!   (`locked: true`) with a P-256 signature over `sw-seat-lockdown-v1` by its own device key.
//! - `redeem` enrols the caller, so the tailnet and `iroh` carriers serve it through
//!   [`seat_redeem_app`] ahead of the enrolment guard; the redeemer proves itself with the
//!   single-use token and its signature.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{Code, EffectError, Reason, Refusal};

use crate::client_devices::{SW_CLIENT_DEVICE_FORBIDDEN, forbidden};
use crate::devices::DeviceSeats;
use crate::devices_auth::refuse_if_delegated;
use crate::errors;
use crate::guard::{API_HEADER, Caller, reason};
use crate::seat_crypto::{self, ControllerKey, MAX_SIGNED_TIMESTAMP_AGE_S};
use crate::seat_wire::{
    SeatAccessRequestDismiss, SeatAccessRequestSubmit, SeatAdminOp, SeatGrantRequest,
    SeatLockdownRequest, SeatPairRequest, SeatRedeemRequest, SeatRevokeRequest,
};
use crate::server::Transport;

/// The seat admin path the tailnet and `iroh` carriers serve before enrolment.
pub const SEAT_REDEEM_PATH: &str = "/v1/devices/seat/redeem";
/// Seat admin path an enrolled remote controller may reach to engage lockdown.
pub const SEAT_LOCKDOWN_PATH: &str = "/v1/devices/seat/lockdown";
/// Seat admin path an enrolled remote controller or local socket may reach to request peer access.
pub const SEAT_ACCESS_REQUEST_PATH: &str = "/v1/devices/seat/access-request";
/// Local-socket-only path to dismiss a pending seat access request.
pub const SEAT_ACCESS_REQUEST_DISMISS_PATH: &str = "/v1/devices/seat/access-request/dismiss";
const MAX_REDEEM_BODY: usize = 16 << 10;

#[derive(Debug)]
struct SeatRoutes {
    daemon: Daemon,
    device_seats: Option<Arc<dyn DeviceSeats>>,
}

/// The composition root's answer when it serves no seat administration.
pub fn unsupported() -> EffectError {
    EffectError::new(
        Code::Failed,
        Reason::new("SW_DEVICE_SEAT_UNSUPPORTED"),
        "this daemon has no seat access administration attached",
    )
}

fn refusal(daemon: &Daemon, error: EffectError) -> Response {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    let refusal = match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    };
    errors::raw(errors::status_of(&refusal), &refusal)
}

fn bad_request(msg: String) -> Response {
    let refusal = Refusal::new(Code::Failed, Reason::new("SW_INTENT_ARGUMENTS"), msg);
    errors::raw(StatusCode::BAD_REQUEST, &refusal)
}

fn parse<T: DeserializeOwned + Default>(body: &Bytes, what: &str) -> Result<T, Box<Response>> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body)
        .map_err(|e| Box::new(bad_request(format!("invalid seat {what}: {e}"))))
}

async fn run(routes: &SeatRoutes, op: SeatAdminOp) -> Response {
    let Some(seats) = &routes.device_seats else {
        return refusal(&routes.daemon, unsupported());
    };
    match seats.seat_admin(op).await {
        Ok(Value::Object(mut obj)) => {
            drop(obj.insert(
                "contract_version".into(),
                json!(sw_contract::CONTRACT_VERSION),
            ));
            (StatusCode::OK, axum::Json(Value::Object(obj))).into_response()
        }
        Ok(other) => (StatusCode::OK, axum::Json(json!({ "value": other }))).into_response(),
        Err(err) => refusal(&routes.daemon, err),
    }
}

async fn get_list(State(r): State<Arc<SeatRoutes>>, headers: HeaderMap) -> Response {
    match refuse_if_delegated(&headers) {
        Some(resp) => resp,
        None => run(&r, SeatAdminOp::List).await,
    }
}

async fn post_grant(State(r): State<Arc<SeatRoutes>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match parse::<SeatGrantRequest>(&body, "grant request") {
        Ok(req) => run(&r, SeatAdminOp::Grant(req)).await,
        Err(resp) => *resp,
    }
}

async fn post_revoke(
    State(r): State<Arc<SeatRoutes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match parse::<SeatRevokeRequest>(&body, "revoke request") {
        Ok(req) => run(&r, SeatAdminOp::Revoke(req)).await,
        Err(resp) => *resp,
    }
}

async fn post_pair(State(r): State<Arc<SeatRoutes>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match parse::<SeatPairRequest>(&body, "pair request") {
        Ok(req) => run(&r, SeatAdminOp::Pair(req)).await,
        Err(resp) => *resp,
    }
}

/// The key ID a remote controller's signed engage proves, or the refusal.
fn verify_remote_lockdown(
    caller: &Caller,
    req: &SeatLockdownRequest,
    now: i64,
) -> Result<String, Box<Response>> {
    let device_key = caller.remote_client().map(|rc| rc.device_key.as_str());
    if !req.locked {
        return Err(Box::new(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "only the local socket may clear a seat lockdown",
        )));
    }
    let (Some(spki), Some(ts), Some(sig)) = (
        req.controller_spki_b64.as_deref(),
        req.timestamp_unix_s,
        req.signature_b64.as_deref(),
    ) else {
        return Err(Box::new(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "a remote lockdown needs controller_spki_b64, timestamp_unix_s and signature_b64",
        )));
    };
    let deny = |msg: String| Box::new(forbidden(Reason::new("SW_SEAT_REQUEST_SIGNATURE"), msg));
    let key = ControllerKey::from_spki_b64(spki).map_err(|e| deny(e.to_string()))?;
    if device_key != Some(key.key_id.as_str()) {
        return Err(deny(format!(
            "the lockdown key {} is not this client device's key",
            key.key_id
        )));
    }
    if !seat_crypto::fresh(now, ts, MAX_SIGNED_TIMESTAMP_AGE_S) {
        return Err(deny("the lockdown timestamp is stale".into()));
    }
    let message = seat_crypto::seat_lockdown_message(&key.key_id, ts);
    key.verify(message.as_bytes(), sig)
        .map_err(|e| deny(e.to_string()))?;
    Ok(key.key_id)
}

async fn post_lockdown(
    State(r): State<Arc<SeatRoutes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req = match serde_json::from_slice::<SeatLockdownRequest>(&body) {
        Ok(req) => req,
        Err(e) => return bad_request(format!("invalid seat lockdown request: {e}")),
    };
    let controller_key_id = if caller.is_remote_client() {
        match verify_remote_lockdown(&caller, &req, r.daemon.now().as_second()) {
            Ok(key) => Some(key),
            Err(resp) => return *resp,
        }
    } else {
        None
    };
    let op = SeatAdminOp::Lockdown {
        locked: req.locked,
        controller_key_id,
    };
    run(&r, op).await
}

async fn post_redeem(
    State(r): State<Arc<SeatRoutes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match serde_json::from_slice::<SeatRedeemRequest>(&body) {
        Ok(req) => run(&r, SeatAdminOp::Redeem(req)).await,
        Err(e) => bad_request(format!("invalid seat redeem request: {e}")),
    }
}

async fn post_access_request(
    State(r): State<Arc<SeatRoutes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req = match serde_json::from_slice::<SeatAccessRequestSubmit>(&body) {
        Ok(req) => req,
        Err(e) => return bad_request(format!("invalid seat access request: {e}")),
    };
    let caller_device_key = caller.remote_client().map(|rc| rc.device_key.clone());
    run(
        &r,
        SeatAdminOp::AccessRequest {
            req,
            caller_device_key,
        },
    )
    .await
}

async fn post_dismiss_access_request(
    State(r): State<Arc<SeatRoutes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match serde_json::from_slice::<SeatAccessRequestDismiss>(&body) {
        Ok(req) => run(&r, SeatAdminOp::DismissAccessRequest(req)).await,
        Err(e) => bad_request(format!("invalid seat access request dismiss: {e}")),
    }
}

/// `X-Sw-API: 1` and no `Origin`, as the enrolment guard asks of every remote request.
async fn api_marked(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let marked = headers
        .get(API_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1");
    if !marked || headers.contains_key(axum::http::header::ORIGIN) {
        return forbidden(
            reason::SW_REQUEST_HEADER,
            "remote Somewhere API requests need the X-Sw-API header and no Origin",
        );
    }
    next.run(request).await
}

/// The seat routes the device router merges: admin routes behind the remote-client refusal,
/// lockdown and redeem checked per caller.
pub(crate) fn router(daemon: Daemon, device_seats: Option<Arc<dyn DeviceSeats>>) -> Router {
    let routes = Arc::new(SeatRoutes {
        daemon,
        device_seats,
    });
    let local_only = Router::new()
        .route("/v1/devices/seat/list", get(get_list))
        .route("/v1/devices/seat/grant", post(post_grant))
        .route("/v1/devices/seat/revoke", post(post_revoke))
        .route("/v1/devices/seat/pair", post(post_pair))
        .route(
            SEAT_ACCESS_REQUEST_DISMISS_PATH,
            post(post_dismiss_access_request),
        )
        .with_state(routes.clone())
        .route_layer(axum::middleware::from_fn(
            crate::client_devices::refuse_remote_clients,
        ));
    Router::new()
        .route(SEAT_LOCKDOWN_PATH, post(post_lockdown))
        .route(SEAT_REDEEM_PATH, post(post_redeem))
        .route(SEAT_ACCESS_REQUEST_PATH, post(post_access_request))
        .with_state(routes)
        .merge(local_only)
}

/// The pre-enrolment redemption route alone, for a carrier to serve ahead of
/// [`crate::remote_client_app`]'s enrolment guard. It needs `X-Sw-API: 1` and no `Origin`,
/// and caps its body; the token and the controller's signature are its proof.
pub fn seat_redeem_app(transport: &Transport) -> Router {
    let routes = Arc::new(SeatRoutes {
        daemon: transport.daemon.clone(),
        device_seats: transport.device_seats.clone(),
    });
    Router::new()
        .route(SEAT_REDEEM_PATH, post(post_redeem))
        .with_state(routes)
        .fallback(crate::errors::unknown_route)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REDEEM_BODY))
        .layer(axum::middleware::from_fn(api_marked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::RemoteClient;
    use crate::seat_crypto::test_keys::{sign_der_b64, signing_key, spki_b64};

    fn remote(device_key: &str) -> Caller {
        Caller::for_remote_client(
            "me@host".parse().expect("principal"),
            RemoteClient {
                device_id: "cdv_1".into(),
                device_key: device_key.into(),
                allowed_contexts: std::collections::BTreeSet::new(),
            },
        )
    }

    #[test]
    fn remote_lockdown_needs_engage_signed_by_its_own_key() {
        let key = signing_key(5);
        let spki = spki_b64(&key);
        let key_id = ControllerKey::from_spki_b64(&spki).unwrap().key_id;
        let now = 1_796_840_000;
        let sig = sign_der_b64(&key, &seat_crypto::seat_lockdown_message(&key_id, now));
        let req = SeatLockdownRequest {
            locked: true,
            controller_spki_b64: Some(spki.clone()),
            timestamp_unix_s: Some(now),
            signature_b64: Some(sig.clone()),
        };
        assert_eq!(
            verify_remote_lockdown(&remote(&key_id), &req, now + 5).unwrap(),
            key_id
        );
        assert!(verify_remote_lockdown(&remote("p256:other"), &req, now).is_err());
        assert!(verify_remote_lockdown(&remote(&key_id), &req, now + 61).is_err());
        let clear = SeatLockdownRequest {
            locked: false,
            ..req.clone()
        };
        let refused = verify_remote_lockdown(&remote(&key_id), &clear, now).unwrap_err();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let unsigned = SeatLockdownRequest {
            locked: true,
            ..SeatLockdownRequest::default()
        };
        assert!(verify_remote_lockdown(&remote(&key_id), &unsigned, now).is_err());
    }
}
