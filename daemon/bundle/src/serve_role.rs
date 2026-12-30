//! Process-side Protocol 2 dispatchers for `ticket_role`, `code_role`, `registry_role`, and
//! `ingress_role`.
//!
//! A Rust Plane-2 pack calls [`serve_roles`] / [`serve_roles_with`] (or the single-role
//! convenience wrappers [`serve_ticket`], [`serve_code`], [`serve_registry`], [`serve_ingress`]
//! and their `*_with` forms) with zero custom framing boilerplate.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{Action, ProviderError, reason};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::task::{AbortHandle, JoinSet};

mod ingress;

use crate::code_role::{CodeDescribe, CodeKind, CodeVerb, DynCodeHost};
use crate::frame::{self, Conn, Ended, Incoming, Notice, RpcError};
use crate::ingress_role::{DynIngressProvider, IngressDescribe, IngressKind};
use crate::registry_role::{
    DynArtifactRegistry, PublishRequest, RegistryDescribe, RegistryKind, RegistryVerb,
};
pub use crate::role_http::RoleDeps;
use crate::role_wire::*;
use crate::serve::{scope_call_and_trace, set_broker};
use crate::serve_clock::DaemonClock;
use crate::ticket_role::{DynTicketSource, TicketDescribe, TicketKind, TicketVerb};
use crate::wire::{self, PROTOCOL, Part, WireClock, WireTrace};

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Multi-role router registering any combination of `ticket_role`, `code_role`, `registry_role`,
/// and `ingress_role` handlers on a single Protocol 2 stdio connection.
#[derive(Debug)]
pub struct RoleRouter {
    bundle: String,
    digest: String,
    ticket: Option<(TicketDescribe, Arc<dyn DynTicketSource>)>,
    code: Option<(CodeDescribe, Arc<dyn DynCodeHost>)>,
    registry: Option<(RegistryDescribe, Arc<dyn DynArtifactRegistry>)>,
    ingress: Option<(IngressDescribe, Arc<dyn DynIngressProvider>)>,
}

impl RoleRouter {
    pub fn new(bundle: impl Into<String>, digest: impl Into<String>) -> Self {
        Self {
            bundle: bundle.into(),
            digest: digest.into(),
            ticket: None,
            code: None,
            registry: None,
            ingress: None,
        }
    }

    pub fn with_ticket<T: TicketKind + std::fmt::Debug>(mut self, kind: T) -> Self {
        self.ticket = Some((kind.describe(), Arc::new(kind)));
        self
    }

    pub fn with_code<C: CodeKind + std::fmt::Debug>(mut self, kind: C) -> Self {
        self.code = Some((kind.describe(), Arc::new(kind)));
        self
    }

    pub fn with_registry<R: RegistryKind + std::fmt::Debug>(mut self, kind: R) -> Self {
        self.registry = Some((kind.describe(), Arc::new(kind)));
        self
    }

    pub fn with_ingress<I: IngressKind + std::fmt::Debug>(mut self, kind: I) -> Self {
        self.ingress = Some((kind.describe(), Arc::new(kind)));
        self
    }
}

macro_rules! role_entry {
    ($serve:ident, $serve_with:ident, $trait:ident, $with_method:ident, $prefix:literal) => {
        /// Serves a single role implementation over `reader` and `writer`.
        pub async fn $serve<T, R, W>(kind: T, reader: R, writer: W) -> Result<(), String>
        where
            T: $trait + std::fmt::Debug,
            R: AsyncRead + Unpin + Send + 'static,
            W: AsyncWrite + Unpin + Send + 'static,
        {
            serve_roles(
                RoleRouter::new(T::NAME, format!(concat!($prefix, ":{}"), T::NAME))
                    .$with_method(kind),
                reader,
                writer,
            )
            .await
        }

        /// Serves a single role implementation constructed with [`RoleDeps`].
        pub async fn $serve_with<T, F, R, W>(
            bundle: impl Into<String>,
            digest: impl Into<String>,
            build: F,
            reader: R,
            writer: W,
        ) -> Result<(), String>
        where
            T: $trait + std::fmt::Debug,
            F: FnOnce(RoleDeps) -> T,
            R: AsyncRead + Unpin + Send + 'static,
            W: AsyncWrite + Unpin + Send + 'static,
        {
            let (bundle, digest) = (bundle.into(), digest.into());
            serve_roles_with(
                move |deps| RoleRouter::new(bundle, digest).$with_method(build(deps)),
                reader,
                writer,
            )
            .await
        }
    };
}

role_entry!(
    serve_ticket,
    serve_ticket_with,
    TicketKind,
    with_ticket,
    "ticket"
);
role_entry!(serve_code, serve_code_with, CodeKind, with_code, "code");
role_entry!(
    serve_registry,
    serve_registry_with,
    RegistryKind,
    with_registry,
    "registry"
);
role_entry!(
    serve_ingress,
    serve_ingress_with,
    IngressKind,
    with_ingress,
    "ingress"
);

/// Serves any registered roles in `router` over `reader` and `writer`.
pub async fn serve_roles<R, W>(router: RoleRouter, reader: R, writer: W) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_roles_with(move |_| router, reader, writer).await
}

/// Builds a [`RoleRouter`] with live [`RoleDeps`] and serves it over `reader` and `writer`.
pub async fn serve_roles_with<F, R, W>(build: F, reader: R, writer: W) -> Result<(), String>
where
    F: FnOnce(RoleDeps) -> RoleRouter,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (conn, mut inbox) = Conn::open(BufReader::new(reader), writer);
    struct Closing(Conn);
    impl Drop for Closing {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let _closing = Closing(conn.clone());
    let clock = Arc::new(DaemonClock::default());
    let broker = Arc::new(Mutex::new(None));
    let router = build(RoleDeps::new(conn.clone(), clock.clone(), broker.clone()));
    let state = Arc::new(RoleServeState {
        router,
        conn: conn.clone(),
        clock,
        broker,
        calls: Mutex::default(),
        streams: Mutex::default(),
    });
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        tokio::select! {
            biased;
            notice = inbox.notices.recv() => match notice {
                Some(notice) => state.notice(notice),
                None => return Ok(()),
            },
            request = inbox.requests.recv() => {
                let Some(request) = request else { return Ok(()) };
                while let Ok(notice) = inbox.notices.try_recv() { state.notice(notice); }
                state.clone().request(request, &mut tasks);
            }
            ended = conn.closed() => return match ended {
                Ended::Violation(why) => Err(why),
                _ => Ok(()),
            },
        }
    }
}

struct RoleServeState {
    router: RoleRouter,
    conn: Conn,
    clock: Arc<DaemonClock>,
    broker: Arc<Mutex<Option<PathBuf>>>,
    calls: Mutex<HashMap<i64, AbortHandle>>,
    streams: Mutex<HashMap<String, Vec<Part>>>,
}

fn decode_req<T: DeserializeOwned>(method_name: &str, params: Value) -> Result<T, ProviderError> {
    serde_json::from_value(params).map_err(|e| {
        wire::protocol_error(format!("the request {method_name} does not decode: {e}"))
    })
}

fn encode_res<T: Serialize>(value: T) -> Result<Value, ProviderError> {
    serde_json::to_value(value)
        .map_err(|e| wire::protocol_error(format!("the answer does not encode: {e}")))
}

fn check_verb<'a, V, D, H>(
    bundle: &str,
    role: &'static str,
    slot: &'a Option<(D, Arc<H>)>,
    verbs: impl FnOnce(&D) -> &[V],
    verb: V,
    action: &'static str,
) -> Result<&'a H, ProviderError>
where
    V: PartialEq + std::fmt::Debug,
    H: ?Sized,
{
    let refuse = |detail: String| {
        ProviderError::refused(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            Action::named(action),
            detail,
        )
    };
    let Some((desc, handler)) = slot else {
        return Err(refuse(format!("bundle {bundle} serves no {role}")));
    };
    if !verbs(desc).contains(&verb) {
        return Err(refuse(format!(
            "bundle {bundle} {role} does not serve `{verb:?}`"
        )));
    }
    Ok(handler.as_ref())
}

impl RoleServeState {
    fn notice(&self, notice: Notice) {
        match notice.method.as_str() {
            wire::method::CANCEL => {
                if let Some(call) = notice.params["call"].as_i64()
                    && let Some(task) = lock(&self.calls).remove(&call)
                {
                    task.abort();
                }
                if let Some(stream) = notice.params["stream"].as_str() {
                    lock(&self.streams).remove(stream);
                }
            }
            method::REGISTRY_PUBLISH_PART => {
                if let Ok(part) = serde_json::from_value::<Part>(notice.params)
                    && let Some(stream) = part.stream.clone()
                {
                    let mut streams = lock(&self.streams);
                    let len = part.bytes.0.len();
                    let cur: usize = streams
                        .values()
                        .flat_map(|v| v.iter())
                        .map(|p| p.bytes.0.len())
                        .sum();
                    if cur.saturating_add(len) <= (128 << 20) {
                        streams.entry(stream).or_default().push(part);
                    }
                }
            }
            _ => {}
        }
    }

    fn request(self: Arc<Self>, request: Incoming, tasks: &mut JoinSet<()>) {
        if let Ok(clock) = serde_json::from_value::<WireClock>(request.params["clock"].clone()) {
            self.clock.observe(clock);
        }
        let id = request.id;
        let quick = match request.method.as_str() {
            frame::HELLO => Some(self.hello(&request.params)),
            frame::PROBE => Some(Ok(json!({"ready": true}))),
            _ => None,
        };
        if let Some(answer) = quick {
            let _ = self.conn.answer(id, answer);
            return;
        }
        let trace: Option<WireTrace> = request
            .params
            .get("trace")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let state = self.clone();
        let mut unanswered = self.conn.track_unanswered();
        let abort = tasks.spawn(scope_call_and_trace(id, trace, async move {
            let answer = state.dispatch(request).await.map_err(|e| wire::failure(&e));
            lock(&state.calls).remove(&id);
            if state.conn.answer_waiting(id, answer).await.is_ok() {
                unanswered.mark_answered();
            }
        }));
        lock(&self.calls).insert(id, abort);
    }

    fn hello(&self, params: &Value) -> Result<Value, RpcError> {
        let min = params
            .pointer("/protocol/min")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let max = params
            .pointer("/protocol/max")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if let Some(socket) = params.get("broker").and_then(Value::as_str) {
            let path = PathBuf::from(socket);
            *lock(&self.broker) = Some(path.clone());
            set_broker(path);
        }
        if !(min..=max).contains(&PROTOCOL) || !frame::SUPPORTED.contains(&PROTOCOL) {
            return Err(RpcError {
                code: frame::FAILED,
                message: format!("this role bundle speaks host protocol {PROTOCOL} only"),
                data: None,
            });
        }
        let mut out =
            json!({"protocol": PROTOCOL, "bundle": self.router.digest, "capabilities": []});
        if let Some((d, _)) = &self.router.ticket {
            out["ticket_role"] = json!({"kind": d.kind, "verbs": d.verbs});
        }
        if let Some((d, _)) = &self.router.code {
            out["code_role"] = json!({"kind": d.kind, "verbs": d.verbs});
        }
        if let Some((d, _)) = &self.router.registry {
            out["registry_role"] = json!({"kind": d.kind, "verbs": d.verbs});
        }
        if let Some((d, _)) = &self.router.ingress {
            out["ingress_role"] = json!({"kind": d.kind, "verbs": d.verbs, "scopes": d.scopes});
        }
        Ok(out)
    }

    async fn dispatch(&self, request: Incoming) -> Result<Value, ProviderError> {
        let b = &self.router.bundle;
        let params = request.params;
        match request.method.as_str() {
            method::TICKET_RESOLVE => {
                let req: TicketResolveRequest = decode_req(method::TICKET_RESOLVE, params)?;
                let h = check_verb(
                    b,
                    "ticket_role",
                    &self.router.ticket,
                    |d| &d.verbs,
                    TicketVerb::Resolve,
                    method::TICKET_RESOLVE,
                )?;
                encode_res(TicketResolveResponse {
                    ticket: h.resolve(&req.key_or_url).await?,
                })
            }
            method::TICKET_READ => {
                let req: TicketReadRequest = decode_req(method::TICKET_READ, params)?;
                let h = check_verb(
                    b,
                    "ticket_role",
                    &self.router.ticket,
                    |d| &d.verbs,
                    TicketVerb::Read,
                    method::TICKET_READ,
                )?;
                encode_res(TicketReadResponse {
                    ticket: h.read(&req.ticket_id).await?,
                })
            }
            method::TICKET_SEARCH => {
                let req: TicketSearchRequest = decode_req(method::TICKET_SEARCH, params)?;
                let h = check_verb(
                    b,
                    "ticket_role",
                    &self.router.ticket,
                    |d| &d.verbs,
                    TicketVerb::Search,
                    method::TICKET_SEARCH,
                )?;
                encode_res(TicketSearchResponse {
                    tickets: h.search(&req.query).await?,
                })
            }
            method::TICKET_LINK => {
                let req: TicketLinkRequest = decode_req(method::TICKET_LINK, params)?;
                let h = check_verb(
                    b,
                    "ticket_role",
                    &self.router.ticket,
                    |d| &d.verbs,
                    TicketVerb::Link,
                    method::TICKET_LINK,
                )?;
                encode_res(TicketLinkResponse {
                    link: h.link(&req.attempt_key, &req.ticket_id, &req.link).await?,
                })
            }
            method::TICKET_LOOKUP => {
                let req: TicketLookupRequest = decode_req(method::TICKET_LOOKUP, params)?;
                let h = check_verb(
                    b,
                    "ticket_role",
                    &self.router.ticket,
                    |d| &d.verbs,
                    TicketVerb::Lookup,
                    method::TICKET_LOOKUP,
                )?;
                encode_res(TicketLookupResponse {
                    result: h.lookup(&req.ticket_id, &req.url).await?,
                })
            }
            method::CODE_RESOLVE => {
                let req: CodeResolveRequest = decode_req(method::CODE_RESOLVE, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Resolve,
                    method::CODE_RESOLVE,
                )?;
                encode_res(CodeResolveResponse {
                    repository: h.resolve(&req.repository).await?,
                })
            }
            method::CODE_BRANCH => {
                let req: CodeBranchRequest = decode_req(method::CODE_BRANCH, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Branch,
                    method::CODE_BRANCH,
                )?;
                encode_res(CodeBranchResponse {
                    receipt: h.branch(&req.attempt_key, &req.request).await?,
                })
            }
            method::CODE_PROPOSE => {
                let req: CodeProposeRequest = decode_req(method::CODE_PROPOSE, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Propose,
                    method::CODE_PROPOSE,
                )?;
                encode_res(CodeProposeResponse {
                    change: h.propose(&req.attempt_key, &req.request).await?,
                })
            }
            method::CODE_CHANGES => {
                let req: CodeChangesRequest = decode_req(method::CODE_CHANGES, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Changes,
                    method::CODE_CHANGES,
                )?;
                encode_res(CodeChangesResponse {
                    changes: h.changes(&req.repository).await?,
                })
            }
            method::CODE_PIPELINES => {
                let req: CodePipelinesRequest = decode_req(method::CODE_PIPELINES, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Pipelines,
                    method::CODE_PIPELINES,
                )?;
                encode_res(CodePipelinesResponse {
                    pipelines: h.pipelines(&req.repository, &req.reference).await?,
                })
            }
            method::CODE_LOOKUP => {
                let req: CodeLookupRequest = decode_req(method::CODE_LOOKUP, params)?;
                let h = check_verb(
                    b,
                    "code_role",
                    &self.router.code,
                    |d| &d.verbs,
                    CodeVerb::Lookup,
                    method::CODE_LOOKUP,
                )?;
                encode_res(CodeLookupResponse {
                    result: h.lookup(&req.attempt_key).await?,
                })
            }
            method::REGISTRY_RESOLVE => {
                let req: RegistryResolveRequest = decode_req(method::REGISTRY_RESOLVE, params)?;
                let h = check_verb(
                    b,
                    "registry_role",
                    &self.router.registry,
                    |d| &d.verbs,
                    RegistryVerb::Resolve,
                    method::REGISTRY_RESOLVE,
                )?;
                encode_res(RegistryResolveResponse {
                    artifact: h.resolve(&req.name, &req.version).await?,
                })
            }
            method::REGISTRY_OBSERVE => {
                let req: RegistryObserveRequest = decode_req(method::REGISTRY_OBSERVE, params)?;
                let h = check_verb(
                    b,
                    "registry_role",
                    &self.router.registry,
                    |d| &d.verbs,
                    RegistryVerb::Observe,
                    method::REGISTRY_OBSERVE,
                )?;
                encode_res(RegistryObserveResponse {
                    versions: h.observe(&req.name).await?,
                })
            }
            method::REGISTRY_PUBLISH => {
                let req: RegistryPublishRequest = decode_req(method::REGISTRY_PUBLISH, params)?;
                let h = check_verb(
                    b,
                    "registry_role",
                    &self.router.registry,
                    |d| &d.verbs,
                    RegistryVerb::Publish,
                    method::REGISTRY_PUBLISH,
                )?;
                let publish = PublishRequest {
                    name: req.name,
                    version: req.version,
                    digest: req.digest,
                    source_ref: req.source_ref,
                    bytes: self.reassemble_payload(req.payload)?,
                };
                encode_res(RegistryPublishResponse {
                    artifact: h.publish(&req.attempt_key, &publish).await?,
                })
            }
            method::REGISTRY_LOOKUP => {
                let req: RegistryLookupRequest = decode_req(method::REGISTRY_LOOKUP, params)?;
                let h = check_verb(
                    b,
                    "registry_role",
                    &self.router.registry,
                    |d| &d.verbs,
                    RegistryVerb::Lookup,
                    method::REGISTRY_LOOKUP,
                )?;
                encode_res(RegistryLookupResponse {
                    result: h.lookup(&req.digest).await?,
                })
            }
            method_name @ (method::INGRESS_INSPECT
            | method::INGRESS_EXPOSE
            | method::INGRESS_VERIFY
            | method::INGRESS_REVOKE
            | method::INGRESS_LOOKUP) => ingress::dispatch(self, method_name, params)
                .await
                .unwrap_or_else(|| {
                    Err(wire::protocol_error(format!(
                        "{method_name} is not a method the {b} role bundle serves"
                    )))
                }),
            other => Err(wire::protocol_error(format!(
                "{other} is not a method the {b} role bundle serves"
            ))),
        }
    }

    fn reassemble_payload(&self, payload: WireArtifactBytes) -> Result<Vec<u8>, ProviderError> {
        let (stream, size, sha256) = match payload {
            WireArtifactBytes::Inline(bytes) => return Ok(bytes.0),
            WireArtifactBytes::Streamed {
                stream,
                bytes,
                sha256,
            } => (stream, bytes, sha256),
        };
        let mut parts = lock(&self.streams).remove(&stream).unwrap_or_default();
        parts.sort_by_key(|p| p.seq);
        let mut whole = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for (n, part) in parts.into_iter().enumerate() {
            if part.seq != n as u64 {
                return Err(wire::protocol_error(format!(
                    "the artifact stream {stream} is missing part {n}; nothing ran"
                )));
            }
            whole.extend(part.bytes.0);
        }
        let digest: String = sha2::Sha256::digest(&whole)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if whole.len() as u64 != size || digest != sha256 {
            return Err(wire::protocol_error(format!(
                "the artifact stream {stream} came as {} bytes with SHA-256 {digest}, not {size} with {sha256}; nothing ran",
                whole.len()
            )));
        }
        Ok(whole)
    }
}
