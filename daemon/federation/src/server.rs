//! The peer routes on the tailnet listener: the generated [`PeerApi`] over the federation.
//! A request's identity is the node at the far end of its connection, which the host's
//! `tailscaled` names through `whois`; a header only claims a daemon ID, which is checked
//! against that identity and never trusted.
//!
//! The hello answers any node. Replication, snapshots and the output relay answer only an
//! enrolled peer the person approved as a catalogue here, and a duplicate claim of an ID is
//! quarantined and refused on every route alike.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::{OutputCursor, OutputRequest};
use sw_kernel::{Code, EffectError, Refusal};
use sw_transport::errors;
use sw_transport::peer_routes::{
    PeerApi, PeerBlobResponse, PeerChangedResponse, PeerGetIntentQuery, PeerGetIntentResponse,
    PeerHelloResponse, PeerOutputQuery, PeerOutputResponse, PeerReplicateQuery,
    PeerReplicateResponse, PeerSnapshotQuery, PeerSnapshotResponse, PeerSubmitIntentQuery,
    PeerSubmitIntentResponse,
};

use crate::Federation;
use crate::authority::DEFAULT_BYTES;
use crate::capabilities::{peers_now, submit_quarantine};
use crate::peers::{self, Peer, Role, Session, reason};
use crate::replica::reason as replica;

use crate::peer_context::current_peer_context;

/// The peer routes over one daemon's federation.
#[derive(Debug, Clone)]
pub struct PeerRoutes {
    federation: Arc<Federation>,
}

impl PeerRoutes {
    pub fn new(federation: Arc<Federation>) -> Self {
        Self { federation }
    }
}

/// A generated response that carries a refusal: 409 for a conflict, 410 when the route
/// declares it, else the refusal's own status.
trait Refused: Sized {
    fn conflict(body: Box<wire::ErrorResponse>) -> Self;
    fn gone(body: Box<wire::ErrorResponse>) -> Self {
        Self::error(StatusCode::GONE, body)
    }
    fn error(status: StatusCode, body: Box<wire::ErrorResponse>) -> Self;
    fn raw(response: Box<Response>) -> Self;
}

macro_rules! refused_by {
    ($response:ident) => {
        impl Refused for $response {
            fn conflict(body: Box<wire::ErrorResponse>) -> Self {
                $response::Status409(body)
            }
            fn error(status: StatusCode, body: Box<wire::ErrorResponse>) -> Self {
                $response::Error(status, body)
            }
            fn raw(response: Box<Response>) -> Self {
                $response::Raw(response)
            }
        }
    };
    ($response:ident, gone) => {
        impl Refused for $response {
            fn conflict(body: Box<wire::ErrorResponse>) -> Self {
                $response::Status409(body)
            }
            fn gone(body: Box<wire::ErrorResponse>) -> Self {
                $response::Status410(body)
            }
            fn error(status: StatusCode, body: Box<wire::ErrorResponse>) -> Self {
                $response::Error(status, body)
            }
            fn raw(response: Box<Response>) -> Self {
                $response::Raw(response)
            }
        }
    };
}

refused_by!(PeerHelloResponse);
refused_by!(PeerOutputResponse);
refused_by!(PeerSubmitIntentResponse);
refused_by!(PeerChangedResponse);

impl Refused for PeerBlobResponse {
    fn conflict(body: Box<wire::ErrorResponse>) -> Self {
        PeerBlobResponse::Status409(body)
    }
    fn error(status: StatusCode, body: Box<wire::ErrorResponse>) -> Self {
        match status {
            StatusCode::BAD_REQUEST => PeerBlobResponse::Status400(body),
            StatusCode::NOT_FOUND => PeerBlobResponse::Status404(body),
            _ => PeerBlobResponse::Error(status, body),
        }
    }
    fn raw(response: Box<Response>) -> Self {
        PeerBlobResponse::Raw(response)
    }
}

impl Refused for PeerGetIntentResponse {
    fn conflict(body: Box<wire::ErrorResponse>) -> Self {
        PeerGetIntentResponse::Status409(body)
    }
    fn error(status: StatusCode, body: Box<wire::ErrorResponse>) -> Self {
        if status == StatusCode::NOT_FOUND {
            PeerGetIntentResponse::Status404(body)
        } else {
            PeerGetIntentResponse::Error(status, body)
        }
    }
    fn raw(response: Box<Response>) -> Self {
        PeerGetIntentResponse::Raw(response)
    }
}

/// A refusal the kernel or core answered, as an effect error the peer routes write.
fn from_refusal(r: &Refusal) -> EffectError {
    EffectError {
        code: r.code,
        reason: r.reason.clone(),
        message: r.message.clone(),
        chain: Vec::new(),
        retryable: r.retryable,
    }
}
refused_by!(PeerReplicateResponse, gone);
refused_by!(PeerSnapshotResponse, gone);

/// `error` as a refusal, with its reason's next action from the federation's hints; the
/// transport adds the kernel's, core's and its own when it writes the answer.
fn refusal(error: &EffectError) -> Refusal {
    let mut refusal = Refusal::new(error.code, error.reason.clone(), error.message.clone());
    refusal.retryable = error.retryable;
    match crate::HINTS
        .iter()
        .find(|h| h.reason == error.reason.as_str())
    {
        Some(h) => refusal.with_hint(h.next),
        None => refusal,
    }
}

/// `error` as `R`, with `extra` members on its detail.
fn refused<R: Refused>(error: &EffectError, extra: Map<String, Value>) -> R {
    let refusal = refusal(error);
    let status = if refusal.reason == replica::SW_REPLICA_RESNAPSHOT {
        StatusCode::GONE
    } else {
        errors::status_of(&refusal)
    };
    match errors::error_response(&refusal, extra) {
        Ok(body) if status == StatusCode::CONFLICT => R::conflict(Box::new(body)),
        Ok(body) if status == StatusCode::GONE => R::gone(Box::new(body)),
        Ok(body) => R::error(status, Box::new(body)),
        Err(e) => R::raw(Box::new(errors::raw(
            StatusCode::INTERNAL_SERVER_ERROR,
            &Refusal::new(
                Code::Failed,
                sw_kernel::Reason::new("SW_DAEMON_ERROR"),
                e.to_string(),
            ),
        ))),
    }
}

/// `value` as the wire type `T`, or the failure that the answer does not fit the contract.
fn fits<T: serde::de::DeserializeOwned>(value: impl serde::Serialize) -> Result<T, EffectError> {
    serde_json::to_value(value)
        .and_then(serde_json::from_value)
        .map_err(|e| {
            peers::failed(
                Code::Failed,
                sw_kernel::Reason::new("SW_DAEMON_ERROR"),
                format!("the answer does not fit the contract: {e}"),
            )
        })
}

/// A query's integer, which the contract bounds at zero.
fn count(value: Option<i64>, default: u64) -> u64 {
    value.and_then(|v| u64::try_from(v).ok()).unwrap_or(default)
}

impl PeerRoutes {
    /// The enrolled peer the connection from `remote` is, claiming `claimed`, refused
    /// unless it is approved as a catalogue here. A duplicate claim is quarantined and
    /// refused with its identity block.
    async fn catalogue(
        &self,
        remote: SocketAddr,
        claimed: Option<&wire::DaemonId>,
    ) -> Result<Peer, (EffectError, Map<String, Value>)> {
        self.enrolled(remote, claimed, Some(Role::Catalogue)).await
    }

    /// The enrolled peer the connection from `remote` is, claiming `claimed`, with `role`
    /// when one is named. A duplicate claim is quarantined and refused with its identity
    /// block.
    pub(crate) async fn enrolled(
        &self,
        remote: SocketAddr,
        claimed: Option<&wire::DaemonId>,
        role: Option<Role>,
    ) -> Result<Peer, (EffectError, Map<String, Value>)> {
        let federation = &self.federation;
        let plain = |e: EffectError| (e, Map::new());
        let claimed = claimed.ok_or_else(|| {
            plain(peers::failed(
                Code::DecisionDenied,
                reason::SW_PEER_UNKNOWN,
                "a peer route names the daemon the caller is in Sw-Daemon",
            ))
        })?;
        let node = federation.node().map_err(plain)?;
        let identity = node
            .api
            .whois(remote)
            .await
            .map_err(|e| {
                plain(peers::failed(
                    Code::DecisionDenied,
                    reason::SW_PEER_IDENTITY,
                    format!("the connection from {remote} has no Tailscale identity: {e}"),
                ))
            })?
            .identity();
        let peers = peers_now(federation).await.map_err(plain)?;
        match peers::session(&peers, &identity, Some(claimed), federation.now()) {
            Session::Duplicate {
                quarantine,
                refusal,
            } => {
                submit_quarantine(federation, &quarantine, &identity).await;
                let mut extra = Map::new();
                extra.insert("identity".into(), json!(quarantine));
                Err((refusal, extra))
            }
            Session::Revoked(refusal) => Err(plain(refusal)),
            Session::Anonymous | Session::Unenrolled => Err(plain(peers::failed(
                Code::DecisionDenied,
                reason::SW_PEER_UNKNOWN,
                format!(
                    "{} is not enrolled here; enrol it with sw daemon enroll --peer",
                    **claimed
                ),
            ))),
            Session::Peer(peer) if role.is_some_and(|r| !peer.roles.contains(&r)) => {
                Err(plain(peers::failed(
                    Code::DecisionDenied,
                    reason::SW_PEER_ROLE,
                    format!(
                        "{} is enrolled here without the {} role, so this daemon does not answer it there; enrol it again with --role {}",
                        peer.daemon,
                        role.map(Role::as_str).unwrap_or_default(),
                        role.map(Role::as_str).unwrap_or_default(),
                    ),
                )))
            }
            Session::Peer(peer) => Ok(*peer),
        }
    }
}

/// A query's Operation ID.
fn operation_of(
    id: Option<&wire::OperationId>,
) -> Result<Option<sw_kernel::OperationId>, EffectError> {
    id.map(|id| {
        id.to_string()
            .parse()
            .map_err(|e: sw_kernel::ParseIdError| bad_query(format!("parent: {e}")))
    })
    .transpose()
}

impl PeerApi for PeerRoutes {
    async fn peer_blob(
        &self,
        remote: SocketAddr,
        digest: String,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerBlobResponse {
        if let Err((e, extra)) = self.enrolled(remote, sw_daemon.as_ref(), None).await {
            return refused(&e, extra);
        }
        match crate::blobs::serve_blob(&self.federation, &digest) {
            Ok(bytes) => PeerBlobResponse::Status200(axum::body::Body::from(bytes)),
            Err((status, err)) => {
                let r = refusal(&err);
                match errors::error_response(&r, Map::new()) {
                    Ok(body) => match status {
                        StatusCode::BAD_REQUEST => PeerBlobResponse::Status400(Box::new(body)),
                        StatusCode::NOT_FOUND => PeerBlobResponse::Status404(Box::new(body)),
                        _ => PeerBlobResponse::Status409(Box::new(body)),
                    },
                    Err(e) => PeerBlobResponse::Raw(Box::new(errors::raw(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &Refusal::new(
                            Code::Failed,
                            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
                            e.to_string(),
                        ),
                    ))),
                }
            }
        }
    }

    async fn peer_submit_intent(
        &self,
        remote: SocketAddr,
        query: PeerSubmitIntentQuery,
        sw_proxy: Option<String>,
        sw_daemon: Option<wire::DaemonId>,
        body: wire::Intent,
    ) -> PeerSubmitIntentResponse {
        let peer = match self.enrolled(remote, sw_daemon.as_ref(), None).await {
            Ok(peer) => peer,
            Err((e, extra)) => return refused(&e, extra),
        };
        let parent = match operation_of(query.parent.as_ref()) {
            Ok(parent) => parent,
            Err(e) => return refused(&e, Map::new()),
        };
        match self
            .federation
            .admit_carried(
                &peer,
                sw_proxy.as_deref(),
                parent,
                current_peer_context(),
                &body,
            )
            .await
        {
            Ok((operation, existing)) => match fits::<wire::Operation>(operation) {
                Ok(op) if existing => PeerSubmitIntentResponse::Status200(Box::new(op)),
                Ok(op) => PeerSubmitIntentResponse::Status202(Box::new(op)),
                Err(e) => refused(&e, Map::new()),
            },
            Err(r) => refused(&from_refusal(&r), Map::new()),
        }
    }

    async fn peer_get_intent(
        &self,
        remote: SocketAddr,
        key: String,
        query: PeerGetIntentQuery,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerGetIntentResponse {
        let peer = match self.enrolled(remote, sw_daemon.as_ref(), None).await {
            Ok(peer) => peer,
            Err((e, extra)) => return refused(&e, extra),
        };
        let parent = match operation_of(query.parent.as_ref()) {
            Ok(parent) => parent,
            Err(e) => return refused(&e, Map::new()),
        };
        match self
            .federation
            .carried_by_key(
                &peer,
                &key,
                parent,
                query.principal.as_deref(),
                current_peer_context(),
            )
            .await
        {
            Ok(Some(operation)) => match fits::<wire::Operation>(operation) {
                Ok(op) => PeerGetIntentResponse::Status200(Box::new(op)),
                Err(e) => refused(&e, Map::new()),
            },
            Ok(None) => refused(
                &peers::failed(
                    Code::Failed,
                    sw_kernel::reason::SW_INTENT_UNKNOWN,
                    format!("no Intent {key} was carried here by {}", peer.daemon),
                ),
                Map::new(),
            ),
            Err(r) => refused(&from_refusal(&r), Map::new()),
        }
    }

    async fn peer_changed(
        &self,
        remote: SocketAddr,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerChangedResponse {
        match self
            .enrolled(remote, sw_daemon.as_ref(), Some(Role::Authority))
            .await
        {
            Ok(peer) => {
                self.federation.links.trigger(&peer.daemon);
                PeerChangedResponse::Status204
            }
            Err((e, extra)) => refused(&e, extra),
        }
    }

    async fn peer_hello(
        &self,
        remote: SocketAddr,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerHelloResponse {
        let federation = &self.federation;
        if let Some(claimed) = sw_daemon {
            let identity = match federation.node() {
                Ok(node) => match node.api.whois(remote).await {
                    Ok(who) => who.identity(),
                    Err(e) => {
                        return refused(
                            &peers::failed(
                                Code::DecisionDenied,
                                reason::SW_PEER_IDENTITY,
                                format!(
                                    "the connection from {remote} has no Tailscale identity: {e}"
                                ),
                            ),
                            Map::new(),
                        );
                    }
                },
                Err(e) => return refused(&e, Map::new()),
            };
            let peers = match peers_now(federation).await {
                Ok(peers) => peers,
                Err(e) => return refused(&e, Map::new()),
            };
            match peers::session(&peers, &identity, Some(&claimed), federation.now()) {
                Session::Duplicate {
                    quarantine,
                    refusal,
                } => {
                    submit_quarantine(federation, &quarantine, &identity).await;
                    let mut extra = Map::new();
                    extra.insert("identity".into(), json!(quarantine));
                    return refused(&refusal, extra);
                }
                Session::Revoked(refusal) => return refused(&refusal, Map::new()),
                Session::Peer(peer) => {
                    federation.links.heard_from(&peer.daemon, federation.now());
                }
                Session::Anonymous | Session::Unenrolled => {}
            }
        }
        let claim = match federation.claim().await {
            Ok(claim) => claim,
            Err(e) => return refused(&e, Map::new()),
        };
        let (answer, has_additive) = match crate::peer_claim::build_hello_response(
            &claim,
            crate::PROTOCOL,
            crate::PROTOCOL_REVISION,
            wire::CONTRACT_VERSION,
        ) {
            Ok(res) => res,
            Err(e) => return refused(&e, Map::new()),
        };
        let extended = strip_nulls(answer);
        if !has_additive {
            return match fits::<wire::PeerClaim>(extended) {
                Ok(claim) => PeerHelloResponse::Status200(Box::new(claim)),
                Err(e) => refused(&e, Map::new()),
            };
        }
        PeerHelloResponse::Raw(Box::new(axum::response::IntoResponse::into_response((
            StatusCode::OK,
            axum::Json(extended),
        ))))
    }

    async fn peer_replicate(
        &self,
        remote: SocketAddr,
        query: PeerReplicateQuery,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerReplicateResponse {
        let peer = match self.catalogue(remote, sw_daemon.as_ref()).await {
            Ok(peer) => peer,
            Err((e, extra)) => return refused(&e, extra),
        };
        let federation = &self.federation;
        federation.links.heard_from(&peer.daemon, federation.now());
        let daemon = match federation.daemon() {
            Ok(daemon) => daemon,
            Err(e) => return refused(&e, Map::new()),
        };
        let bytes = count(query.bytes, DEFAULT_BYTES as u64) as usize;
        let permit = federation.served.permit_for(daemon, &peer.daemon);
        let page = federation
            .served
            .page_for_peer(daemon, &peer, &permit, count(query.after, 0), bytes)
            .await
            .and_then(fits::<wire::ReplicationPage>);
        match page {
            Ok(page) => PeerReplicateResponse::Status200(Box::new(page)),
            Err(e) => refused(&e, Map::new()),
        }
    }

    async fn peer_snapshot(
        &self,
        remote: SocketAddr,
        query: PeerSnapshotQuery,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerSnapshotResponse {
        let peer = match self.catalogue(remote, sw_daemon.as_ref()).await {
            Ok(peer) => peer,
            Err((e, extra)) => return refused(&e, extra),
        };
        let federation = &self.federation;
        federation.links.heard_from(&peer.daemon, federation.now());
        let daemon = match federation.daemon() {
            Ok(daemon) => daemon,
            Err(e) => return refused(&e, Map::new()),
        };
        let bytes = count(query.bytes, DEFAULT_BYTES as u64) as usize;
        let seq = query.seq.and_then(|s| u64::try_from(s).ok());
        let permit = federation.served.permit_for(daemon, &peer.daemon);
        let page = federation
            .served
            .snapshot(
                daemon,
                &permit,
                &peer.daemon,
                seq,
                count(query.offset, 0),
                bytes,
            )
            .await
            .and_then(fits::<wire::ReplicationSnapshot>);
        match page {
            Ok(page) => PeerSnapshotResponse::Status200(Box::new(page)),
            Err(e) => refused(&e, Map::new()),
        }
    }

    async fn peer_output(
        &self,
        remote: SocketAddr,
        machine: String,
        query: PeerOutputQuery,
        sw_daemon: Option<wire::DaemonId>,
    ) -> PeerOutputResponse {
        if let Err((e, extra)) = self.catalogue(remote, sw_daemon.as_ref()).await {
            return refused(&e, extra);
        }
        match self.batch(&machine, &query).await {
            Ok(body) => PeerOutputResponse::Status200(axum::body::Body::from(body)),
            Err(e) => refused(&e, Map::new()),
        }
    }
}

/// How long one relayed batch may take to read.
const OUTPUT_READ: Duration = Duration::from_secs(10);

fn bad_query(message: String) -> EffectError {
    peers::failed(
        Code::Failed,
        sw_kernel::Reason::new("SW_REQUEST_QUERY"),
        message,
    )
}

impl PeerRoutes {
    /// One batch of `machine`'s output as frames, one JSON object per line: its lines, then
    /// the cursor frame naming this daemon as the owner.
    async fn batch(&self, machine: &str, query: &PeerOutputQuery) -> Result<Vec<u8>, EffectError> {
        let daemon = self.federation.daemon()?;
        let components: Vec<String> = match query.components.as_deref() {
            None | Some("") => vec!["api".into(), "web".into()],
            Some(text) => text.split(',').map(str::to_owned).collect(),
        };
        let cursors: BTreeMap<String, OutputCursor> = match query.cursor.as_deref() {
            None | Some("") => BTreeMap::new(),
            Some(text) => {
                let wire: BTreeMap<String, wire::OutputCursor> = serde_json::from_str(text)
                    .map_err(|e| {
                        bad_query(format!(
                            "cursor is a JSON object of cursors by component: {e}"
                        ))
                    })?;
                wire.into_iter()
                    .map(|(name, c)| {
                        let offset = u64::try_from(c.offset)
                            .map_err(|_| bad_query(format!("the cursor of {name} is negative")))?;
                        Ok((name, OutputCursor { id: c.id, offset }))
                    })
                    .collect::<Result<_, EffectError>>()?
            }
        };
        let source = daemon.own_output(machine).await.map_err(|e| {
            let r = errors::refusal_of(&e);
            peers::failed(r.code, r.reason, r.message)
        })?;
        let request = OutputRequest {
            components,
            cursors,
        };
        let batch = tokio::time::timeout(OUTPUT_READ, source.read(&request))
            .await
            .map_err(|_| {
                peers::failed(
                    Code::Timeout,
                    sw_kernel::Reason::new("SW_OUTPUT_READ_TIMEOUT"),
                    format!(
                        "a read of {machine}'s output took longer than {} s",
                        OUTPUT_READ.as_secs()
                    ),
                )
            })?
            .map_err(|r| peers::failed(r.code, r.reason, r.message))?;
        let mut body = Vec::new();
        let mut line = |frame: Value| {
            body.extend(serde_json::to_vec(&frame).unwrap_or_default());
            body.push(b'\n');
        };
        for l in &batch.lines {
            line(json!({"kind": "line", "component": l.component, "message": l.message}));
        }
        let cursors: Map<String, Value> = batch
            .cursors
            .iter()
            .map(|(name, c)| (name.clone(), json!({"id": c.id, "offset": c.offset})))
            .collect();
        line(json!({"kind": "cursor", "cursors": cursors, "owner": daemon.info().id.to_string()}));
        Ok(body)
    }
}

/// `value` without its null members, which the contract leaves absent.
fn strip_nulls(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(members) => {
            serde_json::Value::Object(members.into_iter().filter(|(_, v)| !v.is_null()).collect())
        }
        other => other,
    }
}
