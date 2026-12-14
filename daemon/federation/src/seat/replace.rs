//! `POST /v1/peers/seat/screen/replace` (D-022): asks the host of an active screen session to
//! replace its transport pair (fresh pins and candidates) without a new offer.
//!
//! The route is additive: a host that predates it answers `404`, a host without a seat
//! backend answers `SW_DEVICE_SEAT_UNSUPPORTED` (older builds) or `SW_UNSUPPORTED`, and a
//! seat backend that cannot replace answers `SW_UNSUPPORTED`. All reach the viewer as
//! `SW_UNSUPPORTED`, so it can fall back to a full restart. A `404` that names another
//! reason, such as `SW_PEER_UNKNOWN`, keeps it. A host advertises support with the
//! `screen_replace_v1` capability.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Extension;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sw_kernel::{Code, EffectError, Reason, Refusal};
use sw_transport::errors;

use super::{
    PeerSeatAnswer, SEAT_STOP_TIMEOUT, refusal_response, resolve_seat_caller, verify_peer_identity,
};
use crate::client::{Answer, PeerClient, PeerError};
use crate::tunnel::peer_error_to_effect;
use crate::{Federation, PeerEvidence};

/// The peer route a viewer daemon calls on the host daemon.
pub(super) const PATH: &str = "/v1/peers/seat/screen/replace";
/// The reason a host that cannot replace a screen transport answers with.
pub const SW_UNSUPPORTED: &str = "SW_UNSUPPORTED";
/// A replacement is one local IPC on the host, bounded like a stop.
const SEAT_REPLACE_TIMEOUT: Duration = SEAT_STOP_TIMEOUT;

/// `SW_UNSUPPORTED`: the default answer of a [`super::PeerSeatBackend`] without replacement.
#[must_use]
pub(crate) fn unsupported() -> EffectError {
    EffectError::new(
        Code::Failed,
        Reason::new(SW_UNSUPPORTED),
        "this host does not support screen transport replacement (screen_replace_v1)",
    )
}

pub(super) async fn handle_peer_seat_screen_replace(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(request): axum::Json<Value>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    if !request.is_object() {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_INTENT_ARGUMENTS"),
            "a screen replace request must be a JSON object",
        );
        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
    }
    // No seat backend: the same clean `SW_UNSUPPORTED` a backend without replacement gives.
    let Some(backend) = fed.seat_backend() else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new(SW_UNSUPPORTED),
            "this peer daemon has no Plugged-In device seat backend attached",
        );
        return errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal);
    };
    match backend.replace_screen_session(caller, request).await {
        Ok(answer) => (StatusCode::OK, axum::Json(json!({ "answer": answer }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

/// What a host that predates the route answers it with.
const ROUTE_UNKNOWN: &str = "SW_REQUEST_ROUTE_UNKNOWN";
/// What an older host without a seat backend answers every seat route with.
const SEAT_UNSUPPORTED: &str = "SW_DEVICE_SEAT_UNSUPPORTED";

fn unsupported_from(owner: &str) -> EffectError {
    EffectError::new(
        Code::Failed,
        Reason::new(SW_UNSUPPORTED),
        format!(
            "peer {owner} does not serve screen transport replacement; restart the session instead"
        ),
    )
}

/// A host's refusal, with a route the host does not serve, or a missing seat backend,
/// reported as `SW_UNSUPPORTED`. A `404` that names another reason, such as
/// `SW_PEER_UNKNOWN`, keeps that reason, code and message: the generic peer mapping would
/// rewrite every `404` as `SW_PEER_PREVIEW_UNSUPPORTED`.
fn replace_error(owner: &str, err: PeerError) -> EffectError {
    match err {
        PeerError::Refused {
            status: 404 | 405,
            ref reason,
            ..
        } if reason.is_empty() || reason == ROUTE_UNKNOWN => unsupported_from(owner),
        PeerError::Refused { ref reason, .. } if reason == SEAT_UNSUPPORTED => {
            unsupported_from(owner)
        }
        PeerError::Refused {
            status: 404,
            code,
            reason,
            message,
            ..
        } => EffectError::new(
            serde_json::from_value(Value::String(code)).unwrap_or(Code::Failed),
            Reason::read(reason),
            message,
        ),
        other => peer_error_to_effect(owner, other),
    }
}

impl PeerClient {
    /// Sends a screen transport replacement to `address` claiming `claim`, returning the
    /// answer and the WhoIs-verified remote Tailscale IP.
    pub async fn seat_screen_replace(
        &self,
        address: &str,
        claim: &str,
        request: &Value,
    ) -> Result<(Answer<Value>, IpAddr), PeerError> {
        self.seat_post_with_remote(address, claim, PATH, request, SEAT_REPLACE_TIMEOUT)
            .await
    }
}

impl Federation {
    /// Asks enrolled host `target_daemon` to replace the transport pair of the screen session
    /// this daemon views. Answers the host's replacement answer and its verified remote IP.
    pub async fn peer_seat_screen_replace(
        &self,
        target_daemon: &str,
        request: Value,
    ) -> Result<PeerSeatAnswer, EffectError> {
        let (peer, address, claim) = self.enrolled_seat_target(target_daemon).await?;
        let node = self.node()?;
        let (answer, remote_ip) = node
            .client
            .seat_screen_replace(&address, &claim, &request)
            .await
            .map_err(|e| replace_error(target_daemon, e))?;
        verify_peer_identity(target_daemon, &peer, &answer.identity.node)?;
        Ok(PeerSeatAnswer {
            answer: answer.body.get("answer").cloned().unwrap_or(answer.body),
            remote_ip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerSeatBackend;
    use sw_kernel::EffectFuture;

    fn refused(status: u16, reason: &str) -> PeerError {
        PeerError::Refused {
            address: "https://host.ts.net:7443".into(),
            status,
            code: "failed".into(),
            reason: reason.into(),
            message: "refused".into(),
        }
    }

    #[test]
    fn a_host_without_the_route_maps_to_unsupported() {
        for (status, reason) in [(404, ""), (404, ROUTE_UNKNOWN), (405, "")] {
            let err = replace_error("dmn_host", refused(status, reason));
            assert_eq!(err.reason.as_str(), SW_UNSUPPORTED);
            assert_eq!(err.code, Code::Failed);
        }
        let err = replace_error("dmn_host", refused(501, SW_UNSUPPORTED));
        assert_eq!(err.reason.as_str(), SW_UNSUPPORTED);
    }

    #[test]
    fn a_host_without_a_seat_backend_maps_to_unsupported() {
        for status in [501, 503, 404] {
            let err = replace_error("dmn_host", refused(status, SEAT_UNSUPPORTED));
            assert_eq!(err.reason.as_str(), SW_UNSUPPORTED, "status {status}");
            assert_eq!(err.code, Code::Failed);
        }
    }

    #[test]
    fn other_refusals_keep_their_reason() {
        let err = replace_error("dmn_host", refused(403, "SW_SEAT_GRANT_REVOKED"));
        assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REVOKED");
        let err = replace_error("dmn_host", refused(404, "SW_PEER_UNKNOWN"));
        assert_eq!(err.reason.as_str(), "SW_PEER_UNKNOWN");
        assert_eq!(err.message, "refused");
        assert_eq!(err.code, Code::Failed);
        let err = replace_error("dmn_host", refused(404, "SW_DEVICE_SESSION_NOT_FOUND"));
        assert_eq!(err.reason.as_str(), "SW_DEVICE_SESSION_NOT_FOUND");
        let timeout = PeerError::Timeout {
            address: "https://host.ts.net:7443".into(),
            limit: SEAT_REPLACE_TIMEOUT,
        };
        let err = replace_error("dmn_host", timeout);
        assert_eq!(err.code, Code::AuthorityUnavailable);
        assert!(err.retryable);
    }

    #[test]
    fn replace_is_bounded_like_a_stop() {
        assert_eq!(SEAT_REPLACE_TIMEOUT, SEAT_STOP_TIMEOUT);
        assert!(SEAT_REPLACE_TIMEOUT <= Duration::from_secs(6));
        assert!(PATH.starts_with("/v1/peers/"));
    }

    #[derive(Debug)]
    struct Legacy;

    fn never<'a>() -> EffectFuture<'a, Result<Value, EffectError>> {
        Box::pin(async { Ok(Value::Null) })
    }

    impl PeerSeatBackend for Legacy {
        fn seat_status(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
            never()
        }
        fn accept_offer(
            &self,
            _: crate::PeerSeatCaller,
            _: Value,
            _: String,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            never()
        }
        fn stop_session(
            &self,
            _: crate::PeerSeatCaller,
            _: String,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            never()
        }
        fn accept_screen_offer(
            &self,
            _: crate::PeerSeatCaller,
            _: Value,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            never()
        }
        fn stop_screen_session(
            &self,
            _: crate::PeerSeatCaller,
            _: String,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            never()
        }
    }

    #[tokio::test]
    async fn a_backend_without_replacement_answers_unsupported() {
        let peer: crate::Peer = serde_json::from_value(json!({
            "daemon": "dmn_viewer", "epoch": 1, "node": "node-viewer", "roles": [],
            "enrolled_at": "2026-11-20T12:00:00Z"
        }))
        .expect("peer");
        let caller = crate::PeerSeatCaller {
            peer,
            caller_login: None,
            local_login: None,
            caller_ip: None,
        };
        let err = Legacy
            .replace_screen_session(caller, json!({"session_id": "screen-1"}))
            .await
            .expect_err("legacy backends refuse");
        assert_eq!(err.reason.as_str(), SW_UNSUPPORTED);
    }
}
