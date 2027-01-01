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
use crate::peer_evidence::{evidence_for_request, missing_claim};
use crate::peers::{self, Peer, Role};
use crate::replica::reason as replica;

use crate::peer_context::current_peer_context;

/// The peer routes over one daemon's federation.
#[derive(Debug, Clone)]
pub struct PeerRoutes {
    pub(crate) federation: Arc<Federation>,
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

fn contract_error(e: serde_json::Error) -> EffectError {
    peers::failed(
        Code::Failed,
        sw_kernel::Reason::new("SW_DAEMON_ERROR"),
        format!("the answer does not fit the contract: {e}"),
    )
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
    /// when one is named, from the evidence its carrier proved. A duplicate claim is
    /// quarantined and refused with its identity block.
    pub(crate) async fn enrolled(
        &self,
        remote: SocketAddr,
        claimed: Option<&wire::DaemonId>,
        role: Option<Role>,
    ) -> Result<Peer, (EffectError, Map<String, Value>)> {
        if claimed.is_none() {
            return Err((missing_claim(), Map::new()));
        }
        let evidence = evidence_for_request(&self.federation, None, remote)
            .await
            .map_err(|e| (e, Map::new()))?;
        self.enrolled_with_evidence(&evidence, claimed, role).await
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
        match crate::blobs::serve_blob_stream(&self.federation, &digest).await {
            Ok(body) => PeerBlobResponse::Status200(body),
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
            Ok((operation, existing)) => {
                match serde_json::to_value(operation)
                    .and_then(serde_json::from_value::<wire::Operation>)
                    .map_err(contract_error)
                {
                    Ok(op) if existing => PeerSubmitIntentResponse::Status200(Box::new(op)),
                    Ok(op) => PeerSubmitIntentResponse::Status202(Box::new(op)),
                    Err(e) => refused(&e, Map::new()),
                }
            }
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
        let hydrate_max_bytes = match errors::parse_hydrate_max_bytes(query.hydrate_max_bytes) {
            Ok(limit) => limit,
            Err(e) => return refused(&from_refusal(&e), Map::new()),
        };
        match self
            .federation
            .carried_by_key(
                &peer,
                &key,
                parent,
                query.principal.as_deref(),
                current_peer_context(),
                hydrate_max_bytes,
            )
            .await
        {
            Ok(Some(operation)) => {
                match serde_json::to_value(operation)
                    .and_then(serde_json::from_value::<wire::Operation>)
                    .map_err(contract_error)
                {
                    Ok(op) => PeerGetIntentResponse::Status200(Box::new(op)),
                    Err(e) => refused(&e, Map::new()),
                }
            }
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
            let checked = match evidence_for_request(federation, None, remote).await {
                Ok(evidence) => self.hello_session(&evidence, &claimed).await,
                Err(e) => Err((e, Map::new())),
            };
            if let Err((e, extra)) = checked {
                return refused(&e, extra);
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
            return match serde_json::from_value::<wire::PeerClaim>(extended).map_err(contract_error)
            {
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
            .await;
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
            .await;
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

#[cfg(test)]
mod tests {
    use sw_transport::errors::parse_hydrate_max_bytes;

    #[test]
    fn hydrate_max_bytes_is_absent_bounded_and_refused_outside_the_contract() {
        assert_eq!(parse_hydrate_max_bytes(None).expect("absent"), None);
        assert_eq!(
            parse_hydrate_max_bytes(Some(65_536)).expect("in range"),
            Some(65_536)
        );
        assert_eq!(parse_hydrate_max_bytes(Some(0)).expect("zero"), Some(0));
        let over = sw_kernel::MAX_HYDRATE_BYTES as i64 + 1;
        let refused = parse_hydrate_max_bytes(Some(over)).expect_err("over the ceiling");
        assert_eq!(refused.reason.as_str(), "SW_REQUEST_QUERY");
        assert!(
            refused.message.contains("hydrate_max_bytes"),
            "{}",
            refused.message
        );
    }
}
