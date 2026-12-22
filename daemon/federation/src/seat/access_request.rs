//! `POST /v1/peers/seat/access-request`: forwards a hardware controller's seat access
//! request to an enrolled peer daemon over Tailscale. The target host never mints a grant
//! from a peer request; it only records a pending request for local host approval (ADR-006).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{Code, EffectError, Reason};

use super::{
    SEAT_STOP_TIMEOUT, refusal_response, resolve_seat_caller, unsupported_response,
    verify_peer_identity,
};
use crate::peers;
use crate::tunnel::peer_error_to_effect;
use crate::{Federation, PeerEvidence};

/// The peer route a daemon calls on a remote peer to register a pending seat access request.
pub(super) const PATH: &str = "/v1/peers/seat/access-request";

/// Request body for `POST /v1/peers/seat/access-request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSeatAccessRequest {
    pub controller_key_id: String,
    pub controller_spki_b64: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_unix_s: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

pub(super) async fn handle_peer_seat_access_request(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerSeatAccessRequest>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend.receive_access_request(caller, req).await {
        Ok(result) => (StatusCode::OK, axum::Json(json!({ "result": result }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

impl Federation {
    /// Forwards a controller's seat access request to an enrolled remote peer over Tailscale.
    pub async fn peer_seat_access_request(
        &self,
        owner: &str,
        req: &PeerSeatAccessRequest,
    ) -> Result<Value, EffectError> {
        let (peer, address, claim) = self.enrolled_seat_target(owner).await?;
        let node = self.node()?;
        let payload = serde_json::to_value(req).map_err(|e| {
            peers::failed(
                Code::Failed,
                Reason::new("SW_DEVICE_SEAT_PROTOCOL"),
                format!("failed to serialize peer seat access request: {e}"),
            )
        })?;
        let answer = node
            .client
            .seat_post(&address, &claim, PATH, &payload, SEAT_STOP_TIMEOUT)
            .await
            .map_err(|e| peer_error_to_effect(owner, e))?;
        verify_peer_identity(owner, &peer, &answer.identity.node)?;
        Ok(answer.body.get("result").cloned().unwrap_or(answer.body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_seat_access_request_serde_round_trip() {
        let access_req = PeerSeatAccessRequest {
            controller_key_id: "p256:00".into(),
            controller_spki_b64: "AAAA".into(),
            label: "iPad".into(),
            timestamp_unix_s: Some(1_796_840_000),
            signature_b64: Some("BBBB".into()),
        };
        let encoded = serde_json::to_string(&access_req).expect("serialize access request");
        let decoded: PeerSeatAccessRequest =
            serde_json::from_str(&encoded).expect("deserialize access request");
        assert_eq!(decoded, access_req);
        let unsigned: PeerSeatAccessRequest = serde_json::from_str(
            r#"{"controller_key_id":"p256:00","controller_spki_b64":"AAAA","label":"iPad"}"#,
        )
        .expect("unsigned desktop suggestion still deserializes");
        assert!(unsigned.timestamp_unix_s.is_none());
        assert!(unsigned.signature_b64.is_none());
        assert!(
            serde_json::from_str::<PeerSeatAccessRequest>(
                r#"{"controller_key_id":"p256:00","controller_spki_b64":"AAAA","label":"iPad","extra":1}"#
            )
            .is_err()
        );
    }
}
