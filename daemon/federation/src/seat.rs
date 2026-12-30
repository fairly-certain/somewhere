//! Federated Tailnet device-seat signaling for Plugged-In KVM & screen sharing.
//!
//! Serves authenticated peer routes on the host's Tailscale HTTPS listener (`:7443`):
//! - `GET /v1/peers/seat/status`: returns this host's local `plugged-in-agent` seat status.
//! - `POST /v1/peers/seat/offer`: authenticates the enrolled Tailnet peer (and extracts its
//!   Tailscale `WhoIs` login for same-user vs explicit-grant receiver policy), activates the
//!   local `plugged-in-agent`, binds an ephemeral mutually-pinned QUIC listener, and returns
//!   its signed `SeatAnswer`.
//! - `POST /v1/peers/seat/stop`: stops an active seat session cleanly (releasing held keys).
//! - `POST /v1/peers/seat/screen/offer`: authenticates the enrolled Tailnet peer, prepares a
//!   mutually-pinned ephemeral QUIC screen-source listener on `plugged-in-agent`, and returns
//!   its `ScreenShareAnswer`.
//! - `POST /v1/peers/seat/screen/stop`: stops an active screen-sharing session cleanly.
//! - `POST /v1/peers/seat/screen/replace`: replaces the transport pair of an active hosted
//!   screen session the caller owns (D-022, `seat/replace.rs`).

mod access_request;
mod replace;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{Code, EffectError, EffectFuture, Reason, Refusal};
use sw_transport::errors;

use crate::client::{PeerClient, PeerError};
use crate::peer_evidence::authenticate;
use crate::peers::{self, Peer, reason};
use crate::tunnel::peer_error_to_effect;
use crate::{Federation, PeerEvidence};

pub use access_request::PeerSeatAccessRequest;
pub use replace::SW_UNSUPPORTED;

const SEAT_STATUS_TIMEOUT: Duration = Duration::from_secs(3);
const SEAT_OFFER_TIMEOUT: Duration = Duration::from_secs(12);
pub const SEAT_STOP_TIMEOUT: Duration = Duration::from_secs(6);

/// Request body for `POST /v1/peers/seat/offer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSeatOfferRequest {
    pub offer: Value,
    #[serde(default = "default_policy")]
    pub modifier_policy: String,
    /// The caller asks the receiver to drive the session the other way round.
    #[serde(default)]
    pub switch_direction: bool,
}

fn default_policy() -> String {
    "physical".to_owned()
}

/// Result of a Tailscale-authenticated peer seat offer exchange, carrying both the remote
/// answer JSON and the WhoIs-verified Tailscale IP of the peer that answered.
#[derive(Debug, Clone)]
pub struct PeerSeatAnswer {
    pub answer: Value,
    pub remote_ip: IpAddr,
}

/// Request body for `POST /v1/peers/seat/stop`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSeatStopRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Request body for `POST /v1/peers/seat/screen/offer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerScreenOfferRequest {
    pub offer: Value,
}

/// Request body for `POST /v1/peers/seat/screen/stop`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerScreenStopRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Authenticated caller context delivered to [`PeerSeatBackend::accept_offer`].
#[derive(Debug, Clone)]
pub struct PeerSeatCaller {
    pub peer: Peer,
    /// Tailscale human login of the calling peer (`None` for tagged/headless nodes).
    pub caller_login: Option<String>,
    /// Tailscale human login of this local node (`None` for tagged/headless nodes).
    pub local_login: Option<String>,
    /// The address the caller's carrier proved its connection came from, when it has one.
    pub caller_ip: Option<IpAddr>,
}

/// Composition-root hook implemented in `swd` bridging `sw-federation` to local `plugged-in-agent`.
pub trait PeerSeatBackend: Send + Sync + std::fmt::Debug {
    fn seat_status(&self) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn accept_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    /// [`Self::accept_offer`] with the caller's `switch_direction` ask; a backend that
    /// cannot switch direction ignores it.
    fn accept_offer_with_switch(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
        modifier_policy: String,
        switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        let _ = switch_direction;
        self.accept_offer(caller, offer, modifier_policy)
    }

    fn stop_session(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn accept_screen_offer(
        &self,
        caller: PeerSeatCaller,
        offer: Value,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn stop_screen_session(
        &self,
        caller: PeerSeatCaller,
        session_id: String,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    /// Replaces the transport pair of the active hosted screen session `caller` owns; a
    /// backend that cannot answers `SW_UNSUPPORTED`.
    fn replace_screen_session(
        &self,
        caller: PeerSeatCaller,
        request: Value,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        drop((caller, request));
        Box::pin(async { Err(replace::unsupported()) })
    }

    /// Records a pending local seat access request forwarded by an enrolled peer daemon;
    /// a backend that cannot answers `SW_DEVICE_SEAT_UNSUPPORTED`.
    fn receive_access_request(
        &self,
        caller: PeerSeatCaller,
        req: PeerSeatAccessRequest,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        drop((caller, req));
        Box::pin(async {
            Err(EffectError::new(
                Code::Failed,
                Reason::new("SW_DEVICE_SEAT_UNSUPPORTED"),
                "this peer daemon does not support federated seat access requests",
            ))
        })
    }
}

fn refusal_response(err: EffectError) -> Response {
    let refusal = Refusal::new(err.code, err.reason, err.message);
    errors::raw(errors::status_of(&refusal), &refusal)
}

fn unsupported_response() -> Response {
    let refusal = Refusal::new(
        Code::Failed,
        Reason::new("SW_DEVICE_SEAT_UNSUPPORTED"),
        "this peer daemon has no Plugged-In device seat backend attached",
    );
    errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal)
}

async fn handle_peer_seat_status(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = authenticate(&fed, evidence, remote, &headers, None).await {
        return refusal_response(err);
    }
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend.seat_status().await {
        Ok(seat) => (StatusCode::OK, axum::Json(json!({ "seat": seat }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

/// The enrolled caller of a seat route, from the evidence its carrier proved: its login and
/// address come from that evidence, never from a second `whois`. Target-local seat grants
/// (G1/G2) do not consult `local_login`, so avoid a serial LocalAPI `status` round-trip here.
async fn resolve_seat_caller(
    fed: &Arc<Federation>,
    remote: SocketAddr,
    evidence: Option<Extension<PeerEvidence>>,
    headers: &HeaderMap,
) -> Result<PeerSeatCaller, EffectError> {
    let (peer, evidence) = authenticate(fed, evidence, remote, headers, None).await?;
    Ok(PeerSeatCaller {
        peer,
        caller_login: evidence.caller_login(),
        local_login: None,
        caller_ip: evidence.remote_addr().map(|a| a.ip()),
    })
}

async fn handle_peer_seat_offer(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerSeatOfferRequest>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend
        .accept_offer_with_switch(caller, req.offer, req.modifier_policy, req.switch_direction)
        .await
    {
        Ok(answer) => (StatusCode::OK, axum::Json(json!({ "answer": answer }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

async fn handle_peer_seat_stop(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerSeatStopRequest>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    let Some(session_id) = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_INTENT_ARGUMENTS"),
            "remote peer seat stop requires an explicit non-empty session_id",
        );
        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
    };
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend.stop_session(caller, session_id).await {
        Ok(result) => (StatusCode::OK, axum::Json(json!({ "result": result }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

async fn handle_peer_seat_screen_offer(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerScreenOfferRequest>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend.accept_screen_offer(caller, req.offer).await {
        Ok(answer) => (StatusCode::OK, axum::Json(json!({ "answer": answer }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

async fn handle_peer_seat_screen_stop(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerScreenStopRequest>,
) -> Response {
    let caller = match resolve_seat_caller(&fed, remote, evidence, &headers).await {
        Ok(c) => c,
        Err(err) => return refusal_response(err),
    };
    let Some(session_id) = require_non_empty_session_id(req.session_id.as_deref()) else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_INTENT_ARGUMENTS"),
            "remote peer screen stop requires an explicit non-empty session_id",
        );
        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
    };
    let Some(backend) = fed.seat_backend() else {
        return unsupported_response();
    };
    match backend.stop_screen_session(caller, session_id).await {
        Ok(result) => (StatusCode::OK, axum::Json(json!({ "result": result }))).into_response(),
        Err(err) => refusal_response(err),
    }
}

fn require_non_empty_session_id(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn peer_seat_router(federation: Arc<Federation>) -> Router {
    Router::new()
        .route("/v1/peers/seat/status", get(handle_peer_seat_status))
        .route("/v1/peers/seat/offer", post(handle_peer_seat_offer))
        .route("/v1/peers/seat/stop", post(handle_peer_seat_stop))
        .route(
            access_request::PATH,
            post(access_request::handle_peer_seat_access_request),
        )
        .route(
            "/v1/peers/seat/screen/offer",
            post(handle_peer_seat_screen_offer),
        )
        .route(
            "/v1/peers/seat/screen/stop",
            post(handle_peer_seat_screen_stop),
        )
        .route(
            replace::PATH,
            post(replace::handle_peer_seat_screen_replace),
        )
        .with_state(federation)
}

impl PeerClient {
    async fn seat_get(
        &self,
        address: &str,
        claim: &str,
        path: &str,
        limit: Duration,
    ) -> Result<crate::client::Answer<Value>, PeerError> {
        let answer = self
            .send(
                reqwest::Method::GET,
                address,
                path,
                Some(claim),
                &[],
                None,
                limit,
            )
            .await?;
        let body: Value = answer.decode()?;
        Ok(crate::client::Answer {
            body,
            identity: answer.identity,
        })
    }

    async fn seat_post_with_remote(
        &self,
        address: &str,
        claim: &str,
        path: &str,
        payload: &Value,
        limit: Duration,
    ) -> Result<(crate::client::Answer<Value>, IpAddr), PeerError> {
        let body = serde_json::to_vec(payload).map_err(|e| PeerError::Decode {
            address: address.to_owned(),
            message: e.to_string(),
        })?;
        let answer = self
            .send(
                reqwest::Method::POST,
                address,
                path,
                Some(claim),
                &[],
                Some(body),
                limit,
            )
            .await?;
        let remote_ip = answer.remote.ip();
        let decoded: Value = answer.decode()?;
        Ok((
            crate::client::Answer {
                body: decoded,
                identity: answer.identity,
            },
            remote_ip,
        ))
    }

    async fn seat_post(
        &self,
        address: &str,
        claim: &str,
        path: &str,
        payload: &Value,
        limit: Duration,
    ) -> Result<crate::client::Answer<Value>, PeerError> {
        let (ans, _) = self
            .seat_post_with_remote(address, claim, path, payload, limit)
            .await?;
        Ok(ans)
    }

    /// Sends a screen-sharing offer to `address` claiming `claim` over Tailscale HTTPS,
    /// returning both the answer and the WhoIs-verified remote Tailscale IP.
    pub async fn seat_screen_offer(
        &self,
        address: &str,
        claim: &str,
        offer: Value,
    ) -> Result<(crate::client::Answer<Value>, IpAddr), PeerError> {
        let payload = json!({ "offer": offer });
        self.seat_post_with_remote(
            address,
            claim,
            "/v1/peers/seat/screen/offer",
            &payload,
            SEAT_OFFER_TIMEOUT,
        )
        .await
    }

    /// Sends a screen-sharing stop signal to `address` claiming `claim` over Tailscale HTTPS.
    pub async fn seat_screen_stop(
        &self,
        address: &str,
        claim: &str,
        session_id: Option<&str>,
    ) -> Result<crate::client::Answer<Value>, PeerError> {
        let payload = json!({ "session_id": session_id });
        self.seat_post(
            address,
            claim,
            "/v1/peers/seat/screen/stop",
            &payload,
            SEAT_STOP_TIMEOUT,
        )
        .await
    }
}

impl Federation {
    // Only absence from a successfully read peer view proves the daemon is unknown.
    // Preview and tunnel callers retain their historical unreachable reason.
    async fn enrolled_seat_target(
        &self,
        owner: &str,
    ) -> Result<(Peer, String, String), EffectError> {
        self.enrolled_peer_target_with_reason(owner, reason::SW_PEER_UNKNOWN)
            .await
    }

    /// Lists all enrolled, non-quarantined remote peers known to this daemon.
    pub async fn enrolled_remote_peers(&self) -> Result<Vec<Peer>, EffectError> {
        let daemon = self.daemon()?;
        let self_id = daemon.info().id.to_string();
        let peers = crate::capabilities::peers_now(self).await?;
        let mut out = Vec::new();
        for peer in &peers {
            if peer.daemon == self_id || peer.quarantined.is_some() {
                continue;
            }
            if matches!(
                peers::standing(&peers, &peer.daemon).0,
                peers::Standing::Enrolled
            ) {
                out.push(peer.clone());
            }
        }
        out.sort_by(|a, b| {
            a.display_name
                .cmp(&b.display_name)
                .then(a.daemon.cmp(&b.daemon))
        });
        Ok(out)
    }

    /// Queries an enrolled remote peer's Plugged-In seat status over any registered
    /// [`sw_peer_transport::PeerTransport`] or Tailscale fallback.
    pub async fn peer_seat_status(&self, owner: &str) -> Result<Value, EffectError> {
        let (peer, address, claim) = self.enrolled_seat_target(owner).await?;
        let body = if let Some(tx) = self.peer_transport_for(owner).await {
            crate::transport_registry::verify_transport_identity(&peer, tx.identity())?;
            crate::transport_client::TransportPeerClient::new(tx)
                .with_claim(claim)
                .seat_get("/v1/peers/seat/status", SEAT_STATUS_TIMEOUT)
                .await?
        } else {
            let answer = self
                .node()?
                .client
                .seat_get(
                    &address,
                    &claim,
                    "/v1/peers/seat/status",
                    SEAT_STATUS_TIMEOUT,
                )
                .await
                .map_err(|e| peer_error_to_effect(owner, e))?;
            verify_peer_identity(owner, &peer, &answer.identity.node)?;
            answer.body
        };
        Ok(body.get("seat").cloned().unwrap_or(body))
    }

    /// The host's `tailscaled` status now, with its peers when `peers` is set: the route
    /// truth (`CurAddr`, `Relay`, `PeerRelay`, `Active`) a live probe is read against.
    pub async fn tailscale_status(
        &self,
        peers: bool,
    ) -> Result<crate::localapi::Status, EffectError> {
        self.node()?.api.status(peers).await.map_err(|e| {
            crate::peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_TAILNET_HOST_UNAVAILABLE,
                format!("{e}. Start Tailscale and log it in."),
            )
        })
    }

    /// Resolves all Tailscale IPs currently assigned to `peer` via local `tailscaled` status.
    pub async fn peer_tailscale_ips(&self, peer: &Peer) -> Vec<IpAddr> {
        let Ok(node) = self.node() else {
            return Vec::new();
        };
        let Ok(status) = node.api.status(true).await else {
            return Vec::new();
        };
        let mut ips = Vec::new();
        if let Some(addr) = peer
            .address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            for ip in status.resolve(addr) {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        ips
    }

    /// Sends an ephemeral `SeatOffer` to an enrolled remote peer over Tailscale and returns its
    /// `SeatAnswer` paired with the WhoIs-verified remote Tailscale IP.
    pub async fn peer_seat_offer(
        &self,
        owner: &str,
        offer: Value,
        modifier_policy: &str,
    ) -> Result<PeerSeatAnswer, EffectError> {
        self.peer_seat_offer_with_switch(owner, offer, modifier_policy, false)
            .await
    }

    async fn seat_post_answer(
        &self,
        owner: &str,
        path: &str,
        payload: &Value,
        limit: Duration,
    ) -> Result<(Value, std::net::IpAddr), EffectError> {
        let (peer, address, claim) = self.enrolled_seat_target(owner).await?;
        if let Some(tx) = self.peer_transport_for(owner).await {
            crate::transport_registry::verify_transport_identity(&peer, tx.identity())?;
            let body = crate::transport_client::TransportPeerClient::new(tx)
                .with_claim(claim)
                .seat_post(path, payload, limit)
                .await?;
            return Ok((body, std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)));
        }
        let (answer, remote_ip) = self
            .node()?
            .client
            .seat_post_with_remote(&address, &claim, path, payload, limit)
            .await
            .map_err(|e| peer_error_to_effect(owner, e))?;
        verify_peer_identity(owner, &peer, &answer.identity.node)?;
        Ok((answer.body, remote_ip))
    }

    /// [`Self::peer_seat_offer`], asking the receiver to switch the session's direction when
    /// `switch_direction` is set; an older receiver ignores the ask.
    pub async fn peer_seat_offer_with_switch(
        &self,
        owner: &str,
        offer: Value,
        modifier_policy: &str,
        switch_direction: bool,
    ) -> Result<PeerSeatAnswer, EffectError> {
        let mut payload = json!({
            "offer": offer,
            "modifier_policy": modifier_policy,
        });
        if switch_direction {
            payload["switch_direction"] = Value::Bool(true);
        }
        let (body, remote_ip) = self
            .seat_post_answer(owner, "/v1/peers/seat/offer", &payload, SEAT_OFFER_TIMEOUT)
            .await?;
        Ok(PeerSeatAnswer {
            answer: body.get("answer").cloned().unwrap_or(body),
            remote_ip,
        })
    }

    /// Signals an enrolled remote peer to stop an active Plugged-In seat session cleanly.
    pub async fn peer_seat_stop(
        &self,
        owner: &str,
        session_id: Option<&str>,
    ) -> Result<Value, EffectError> {
        let payload = json!({ "session_id": session_id });
        let (body, _) = self
            .seat_post_answer(owner, "/v1/peers/seat/stop", &payload, SEAT_STOP_TIMEOUT)
            .await?;
        Ok(body.get("result").cloned().unwrap_or(body))
    }

    /// Sends an ephemeral `ScreenShareOffer` to an enrolled remote peer and returns its
    /// `ScreenShareAnswer` paired with any WhoIs-verified remote IP.
    pub async fn peer_seat_screen_offer(
        &self,
        owner: &str,
        offer: Value,
    ) -> Result<PeerSeatAnswer, EffectError> {
        let payload = json!({ "offer": offer });
        let (body, remote_ip) = self
            .seat_post_answer(
                owner,
                "/v1/peers/seat/screen/offer",
                &payload,
                SEAT_OFFER_TIMEOUT,
            )
            .await?;
        Ok(PeerSeatAnswer {
            answer: body.get("answer").cloned().unwrap_or(body),
            remote_ip,
        })
    }

    /// Signals an enrolled remote peer to stop an active Plugged-In screen-sharing session cleanly.
    pub async fn peer_seat_screen_stop(
        &self,
        owner: &str,
        session_id: Option<&str>,
    ) -> Result<Value, EffectError> {
        let payload = json!({ "session_id": session_id });
        let (body, _) = self
            .seat_post_answer(
                owner,
                "/v1/peers/seat/screen/stop",
                &payload,
                SEAT_STOP_TIMEOUT,
            )
            .await?;
        Ok(body.get("result").cloned().unwrap_or(body))
    }
}

fn verify_peer_identity(owner: &str, peer: &Peer, answered_node: &str) -> Result<(), EffectError> {
    if !peers::nodes_match(answered_node, &peer.node) {
        return Err(peers::failed(
            Code::AuthorityUnavailable,
            reason::SW_PEER_IDENTITY,
            format!(
                "{owner} was answered by {}, not enrolled {}",
                peers::canonical_node_id(answered_node),
                peers::canonical_node_id(&peer.node)
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_request_serde_round_trip() {
        let offer_req = PeerScreenOfferRequest {
            offer: json!({ "session_id": "screen-01", "source_mode": "display" }),
        };
        let encoded = serde_json::to_string(&offer_req).expect("serialize offer");
        let decoded: PeerScreenOfferRequest =
            serde_json::from_str(&encoded).expect("deserialize offer");
        assert_eq!(decoded.offer["session_id"], "screen-01");

        let stop_empty: PeerScreenStopRequest = serde_json::from_str("{}").expect("empty stop req");
        assert!(stop_empty.session_id.is_none());

        let stop_with_id: PeerScreenStopRequest =
            serde_json::from_str(r#"{"session_id":"screen-01"}"#).expect("stop req");
        assert_eq!(stop_with_id.session_id.as_deref(), Some("screen-01"));
    }

    #[test]
    fn require_non_empty_session_id_rejects_blank() {
        assert!(require_non_empty_session_id(None).is_none());
        assert!(require_non_empty_session_id(Some("")).is_none());
        assert!(require_non_empty_session_id(Some("   ")).is_none());
        assert_eq!(
            require_non_empty_session_id(Some("  screen-abc  ")).as_deref(),
            Some("screen-abc")
        );
    }

    #[test]
    fn verify_peer_identity_rejects_mismatch() {
        let peer: Peer = serde_json::from_value(json!({
            "daemon": "dmn_remote",
            "epoch": 1,
            "node": "node-expected",
            "roles": [],
            "enrolled_at": "2026-11-20T12:00:00Z"
        }))
        .expect("peer");
        assert!(verify_peer_identity("dmn_remote", &peer, "node-expected").is_ok());
        let err = verify_peer_identity("dmn_remote", &peer, "node-spoofed")
            .expect_err("mismatch must fail");
        assert_eq!(err.code, Code::AuthorityUnavailable);
        assert_eq!(err.reason, reason::SW_PEER_IDENTITY);
    }
}
