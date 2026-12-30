//! Transport-neutral peer client over [`sw_peer_transport::PeerTransport`].
//!
//! Any authenticated carrier (Tailscale HTTPS via [`TailscaleTransport`], sovereign Iroh QUIC,
//! or an in-process test transport wrapping [`crate::carrier::CarrierRoutes::peers`]) drives
//! the exact same [`TransportPeerClient`] methods without duplicating URL formatting, error
//! decoding, identity checks, or upgrade framing.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use bytes::Bytes;
use sw_contract as wire;
use sw_kernel::{Code, EffectError, Reason};
use sw_peer_transport::{PeerRequest, PeerResponse, PeerStream, PeerTransport, RawIo};

use crate::client::{CLAIM_HEADER, PeerError, query_value};
use crate::lifecycle::PeerLifecycleAnnouncement;
use crate::peers;
use crate::tunnel::TUNNEL_PROTOCOL;
use crate::tunnel_client::INGRESS_HOP_HEADER;

pub use crate::transport_tailscale::{TailscaleTransport, TransportTransfer};

/// Decoded answer from [`TransportPeerClient::hello`].
#[derive(Debug, Clone)]
pub struct HelloAnswer {
    pub claim: wire::PeerClaim,
    pub node_role: crate::peer_claim::NodeRole,
    pub account_scopes: Vec<String>,
    pub v2: crate::peer_claim::PeerClaimV2,
    pub draining: bool,
    pub lifecycle_seq: Option<u64>,
}

/// Transport-neutral peer client speaking every peer route over any [`PeerTransport`].
#[derive(Debug, Clone)]
pub struct TransportPeerClient<T: PeerTransport> {
    transport: T,
    claim_daemon: Option<String>,
}

/// Type-erased [`TransportPeerClient`] backed by an `Arc<dyn PeerTransport>`.
pub type DynamicPeerClient = TransportPeerClient<Arc<dyn PeerTransport>>;

impl<T: PeerTransport> TransportPeerClient<T> {
    /// Wraps `transport` in a typed peer client.
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            claim_daemon: None,
        }
    }

    /// Sets the `Sw-Daemon` claim header attached to outgoing requests.
    #[must_use]
    pub fn with_claim(mut self, daemon_id: impl Into<String>) -> Self {
        self.claim_daemon = Some(daemon_id.into());
        self
    }

    /// Returns the underlying [`PeerTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    fn headers(&self, json: bool) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(claim) = self.claim_daemon.as_deref()
            && let Ok(val) = HeaderValue::from_str(claim)
        {
            headers.insert(CLAIM_HEADER, val);
        }
        if json {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        headers
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal helper carries method, path, headers, body, accepted statuses, timeout, and context"
    )]
    async fn exchange_ok(
        &self,
        method: Method,
        path_and_query: String,
        headers: HeaderMap,
        body: Bytes,
        accepted: &[u16],
        limit: Duration,
        context: &str,
    ) -> Result<PeerResponse, EffectError> {
        let req = PeerRequest {
            method,
            path_and_query,
            headers,
            body,
        };
        let resp = tokio::time::timeout(limit, self.transport.exchange(req))
            .await
            .map_err(|_| {
                effect_err(
                    Code::Timeout,
                    peers::reason::SW_PEER_UNREACHABLE,
                    format!("{context} timed out after {limit:?}"),
                    true,
                )
            })??;
        if !accepted.contains(&resp.status.as_u16()) {
            return Err(decode_http_error(resp.status, &resp.body, context));
        }
        Ok(resp)
    }

    /// Calls `GET /v1/peers/hello`.
    pub async fn hello(&self, limit: Duration) -> Result<HelloAnswer, EffectError> {
        let resp = self
            .exchange_ok(
                Method::GET,
                "/v1/peers/hello".into(),
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer hello",
            )
            .await?;
        let claim: wire::PeerClaim = decode_json(&resp.body, "peer hello")?;
        let meta: crate::wire::PeerHelloMeta =
            serde_json::from_slice(&resp.body).unwrap_or_default();
        let v2 = crate::peer_claim::from_wire_claim(&claim);
        let node_role = claim
            .node_role
            .map(crate::peer_claim::node_role_from_wire)
            .unwrap_or(meta.node_role);
        Ok(HelloAnswer {
            claim,
            node_role,
            account_scopes: meta.account_scopes,
            v2,
            draining: meta.draining,
            lifecycle_seq: meta.lifecycle_seq,
        })
    }

    /// Calls `GET /v1/peers/replicate`.
    pub async fn page(
        &self,
        after: u64,
        bytes: usize,
        limit: Duration,
    ) -> Result<wire::ReplicationPage, EffectError> {
        let resp = self
            .exchange_ok(
                Method::GET,
                format!("/v1/peers/replicate?after={after}&bytes={bytes}"),
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer replicate",
            )
            .await?;
        decode_json(&resp.body, "peer replicate")
    }

    /// Calls `GET /v1/peers/snapshot`.
    pub async fn snapshot(
        &self,
        seq: Option<u64>,
        offset: u64,
        bytes: usize,
        limit: Duration,
    ) -> Result<wire::ReplicationSnapshot, EffectError> {
        let mut path = format!("/v1/peers/snapshot?offset={offset}&bytes={bytes}");
        if let Some(seq) = seq {
            path.push_str(&format!("&seq={seq}"));
        }
        let resp = self
            .exchange_ok(
                Method::GET,
                path,
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer snapshot",
            )
            .await?;
        decode_json(&resp.body, "peer snapshot")
    }

    /// Calls `GET /v1/peers/output/{machine}`.
    pub async fn output(
        &self,
        machine: &str,
        query: &str,
        limit: Duration,
    ) -> Result<Vec<serde_json::Value>, EffectError> {
        let path = format!("/v1/peers/output/{}?{query}", query_value(machine));
        let resp = self
            .exchange_ok(
                Method::GET,
                path,
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer output",
            )
            .await?;
        let mut frames = Vec::new();
        for line in resp.body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            frames.push(decode_json(line, "peer output frame")?);
        }
        Ok(frames)
    }

    /// Calls `POST /v1/peers/changed`.
    pub async fn changed(&self, limit: Duration) -> Result<(), EffectError> {
        self.exchange_ok(
            Method::POST,
            "/v1/peers/changed".into(),
            self.headers(false),
            Bytes::new(),
            &[200, 202, 204],
            limit,
            "peer changed",
        )
        .await
        .map(|_| ())
    }

    /// Calls `GET /v1/peers/blobs/{digest}` and buffers the response bytes.
    pub async fn blob(&self, digest: &str, limit: Duration) -> Result<Bytes, EffectError> {
        let path = format!("/v1/peers/blobs/{}", query_value(digest));
        let resp = self
            .exchange_ok(
                Method::GET,
                path,
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer blob",
            )
            .await?;
        Ok(resp.body)
    }

    /// Calls `GET /v1/peers/blobs/{digest}` and returns the unread stream.
    pub async fn blob_stream(
        &self,
        digest: &str,
        limit: Duration,
    ) -> Result<PeerStream, EffectError> {
        let path = format!("/v1/peers/blobs/{}", query_value(digest));
        let req = PeerRequest {
            method: Method::GET,
            path_and_query: path,
            headers: self.headers(false),
            body: Bytes::new(),
        };
        let stream = tokio::time::timeout(limit, self.transport.exchange_stream(req))
            .await
            .map_err(|_| {
                effect_err(
                    Code::Timeout,
                    peers::reason::SW_PEER_UNREACHABLE,
                    format!("peer blob stream timed out after {limit:?}"),
                    true,
                )
            })??;
        if stream.status != StatusCode::OK {
            return Err(effect_err(
                Code::Failed,
                peers::reason::SW_PEER_UNREACHABLE,
                format!(
                    "peer blob stream failed with HTTP {}",
                    stream.status.as_u16()
                ),
                false,
            ));
        }
        Ok(stream)
    }

    /// Calls `GET /v1/peers/heartbeat`.
    pub async fn heartbeat(
        &self,
        limit: Duration,
    ) -> Result<crate::wire::PeerHeartbeat, EffectError> {
        let resp = self
            .exchange_ok(
                Method::GET,
                "/v1/peers/heartbeat".into(),
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer heartbeat",
            )
            .await?;
        decode_json(&resp.body, "peer heartbeat")
    }

    /// Calls `POST /v1/peers/intents`.
    pub async fn submit_intent(
        &self,
        body: &wire::Intent,
        proxy: Option<&str>,
        parent: Option<&str>,
        limit: Duration,
    ) -> Result<(serde_json::Value, bool), EffectError> {
        let mut path = "/v1/peers/intents".to_owned();
        if let Some(parent) = parent {
            path.push_str(&format!("?parent={}", query_value(parent)));
        }
        let mut headers = self.headers(true);
        if let Some(proxy) = proxy
            && let Ok(val) = HeaderValue::from_str(proxy)
        {
            headers.insert("Sw-Proxy", val);
        }
        let encoded = encode_json(body, "peer submit_intent")?;
        let resp = self
            .exchange_ok(
                Method::POST,
                path,
                headers,
                encoded,
                &[200, 202],
                limit,
                "peer submit_intent",
            )
            .await?;
        let existing = resp.status == StatusCode::OK;
        let op = decode_json(&resp.body, "peer submit_intent")?;
        Ok((op, existing))
    }

    /// Calls `GET /v1/peers/intents/{key}`.
    pub async fn get_intent(
        &self,
        key: &str,
        parent: Option<&str>,
        principal: Option<&str>,
        limit: Duration,
    ) -> Result<serde_json::Value, EffectError> {
        let mut query = Vec::new();
        if let Some(parent) = parent {
            query.push(format!("parent={}", query_value(parent)));
        }
        if let Some(principal) = principal {
            query.push(format!("principal={}", query_value(principal)));
        }
        let mut path = format!("/v1/peers/intents/{}", query_value(key));
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query.join("&"));
        }
        let resp = self
            .exchange_ok(
                Method::GET,
                path,
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer get_intent",
            )
            .await?;
        decode_json(&resp.body, "peer get_intent")
    }

    /// Opens a raw bidirectional stream via `GET /v1/peers/tunnel`.
    pub async fn open_tunnel(
        &self,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
        limit: Duration,
    ) -> Result<RawIo, EffectError> {
        let mut path = format!(
            "/v1/peers/tunnel?machine={}&port={port}",
            query_value(machine)
        );
        if let Some(inst) = instance.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("&instance={}", query_value(inst)));
        }
        if let Some(gen_id) = generation.filter(|s| !s.trim().is_empty()) {
            path.push_str(&format!("&generation={}", query_value(gen_id)));
        }
        let mut headers = self.headers(false);
        headers.insert(INGRESS_HOP_HEADER, HeaderValue::from_static("1"));
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static(TUNNEL_PROTOCOL));
        let req = PeerRequest {
            method: Method::GET,
            path_and_query: path,
            headers,
            body: Bytes::new(),
        };
        tokio::time::timeout(limit, self.transport.open_raw(req))
            .await
            .map_err(|_| {
                effect_err(
                    Code::Timeout,
                    peers::reason::SW_PEER_UNREACHABLE,
                    format!("peer tunnel timed out after {limit:?}"),
                    true,
                )
            })?
    }

    /// Sends an ordered authenticated pre-sleep/wake announcement to `POST /v1/peers/lifecycle`.
    pub async fn announce_presleep(
        &self,
        announcement: &PeerLifecycleAnnouncement,
        limit: Duration,
    ) -> Result<(), EffectError> {
        let encoded = encode_json(announcement, "peer lifecycle announcement")?;
        self.exchange_ok(
            Method::POST,
            "/v1/peers/lifecycle".into(),
            self.headers(true),
            encoded,
            &[200, 204],
            limit,
            "peer lifecycle",
        )
        .await
        .map(|_| ())
    }

    /// Sends a JSON `GET` request to a seat endpoint (e.g. `/v1/peers/seat/status`).
    pub async fn seat_get(
        &self,
        path: &str,
        limit: Duration,
    ) -> Result<serde_json::Value, EffectError> {
        let resp = self
            .exchange_ok(
                Method::GET,
                path.to_owned(),
                self.headers(false),
                Bytes::new(),
                &[200],
                limit,
                "peer seat get",
            )
            .await?;
        decode_json(&resp.body, "peer seat get")
    }

    /// Sends a JSON `POST` request to a seat endpoint (e.g. `/v1/peers/seat/offer`).
    pub async fn seat_post(
        &self,
        path: &str,
        payload: &serde_json::Value,
        limit: Duration,
    ) -> Result<serde_json::Value, EffectError> {
        let encoded = encode_json(payload, "peer seat post")?;
        let resp = self
            .exchange_ok(
                Method::POST,
                path.to_owned(),
                self.headers(true),
                encoded,
                &[200],
                limit,
                "peer seat post",
            )
            .await?;
        decode_json(&resp.body, "peer seat post")
    }
}

pub(crate) fn effect_err(
    code: Code,
    reason: Reason,
    message: impl Into<String>,
    retryable: bool,
) -> EffectError {
    EffectError {
        code,
        reason,
        message: message.into(),
        chain: Vec::new(),
        retryable,
    }
}

fn encode_json<T: serde::Serialize>(value: &T, context: &str) -> Result<Bytes, EffectError> {
    serde_json::to_vec(value).map(Bytes::from).map_err(|e| {
        effect_err(
            Code::Failed,
            peers::reason::SW_PEER_UNREACHABLE,
            format!("encode {context}: {e}"),
            false,
        )
    })
}

fn decode_json<T: serde::de::DeserializeOwned>(
    body: &[u8],
    context: &str,
) -> Result<T, EffectError> {
    serde_json::from_slice(body).map_err(|e| {
        effect_err(
            Code::Failed,
            peers::reason::SW_PEER_UNREACHABLE,
            format!("decode {context}: {e}"),
            false,
        )
    })
}

pub(crate) fn decode_http_error(status: StatusCode, body: &[u8], context: &str) -> EffectError {
    if let Ok(err) = serde_json::from_slice::<wire::ErrorResponse>(body) {
        let code = serde_json::from_value(serde_json::Value::String(err.error.code.to_string()))
            .unwrap_or(Code::Failed);
        let reason = err
            .error
            .reason
            .map(Reason::read)
            .unwrap_or(peers::reason::SW_PEER_UNREACHABLE);
        return effect_err(code, reason, err.error.message, false);
    }
    effect_err(
        Code::AuthorityUnavailable,
        peers::reason::SW_PEER_UNREACHABLE,
        format!(
            "{context} failed with HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(body)
        ),
        status.is_server_error(),
    )
}

pub(crate) fn peer_error_from_effect(address: &str, err: EffectError) -> PeerError {
    if err.code == Code::Timeout {
        return PeerError::Timeout {
            address: address.to_owned(),
            limit: Duration::from_secs(10),
        };
    }
    PeerError::Refused {
        address: address.to_owned(),
        status: if err.reason == peers::reason::SW_PEER_IDENTITY {
            403
        } else {
            502
        },
        code: err.code.to_string(),
        reason: err.reason.as_str().to_owned(),
        message: err.message,
    }
}
