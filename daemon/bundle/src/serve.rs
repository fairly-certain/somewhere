//! The process's side of the provider protocol (provider-kinds-k2.md, "The adapter"): a
//! kind's executable is three lines, `fn main` calling [`main`] with its factory and role.
//! The same executable writes its `manifest.json` and `schemas.json` with
//! `<executable> manifest <dir>`, so the manifest comes from the code.
//!
//! [`serve`] reads frames from standard input, builds each configured instance through the
//! kind's real [`Factory`] with the wire [`Deps`], and calls the trait each method names. The
//! wire dependencies are a clock that reads the daemon's, as each request carries it, and an
//! HTTP client for Unix sockets that asks the daemon for every exchange with `deps.http`: the
//! process opens no socket itself. Each call runs in its own task, which a `cancel` that names
//! it drops.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{
    AllocationRequest, CaptureRequest, Deps, ExecChunk, Factory, HttpRequest, HttpResponse,
    Instance, InstanceConfig, InstanceId, InventoryQuery, ProcessError, ProviderError,
    ProviderRefusal, RunReply, RunRequest, TransitionRequest, UnixHttp, reason,
};
use sw_kernel_types::EffectFuture;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::task::AbortHandle;

pub use crate::serve_clock::DaemonClock;
pub use crate::serve_role::{
    RoleDeps, RoleRouter, serve_code, serve_code_with, serve_registry, serve_registry_with,
    serve_roles, serve_roles_with, serve_ticket, serve_ticket_with,
};

use crate::frame::{self, CallError, Conn, Incoming, Notice, RpcError};
use crate::role::{self, Role};
use crate::wire::{
    self, Asked, Bytes, PART, PROTOCOL, Part, WireClock, WireDisposition, WireHttp, WireHttpAnswer,
    WireLookup, WireOp, WirePart, WireRan, WireStdin, WireTrace, method, verb_name,
};

/// The broker's socket the host named in hello: the process's route to its HTTPS destinations
/// (K3). None until hello, and for a host that brokers nothing.
static BROKER: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// The broker's socket the host named in hello, when it named one.
pub fn broker() -> Option<std::path::PathBuf> {
    BROKER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

pub(crate) fn set_broker(path: std::path::PathBuf) {
    *BROKER.lock().unwrap_or_else(PoisonError::into_inner) = Some(path);
}

tokio::task_local! {
    /// The daemon's call the current task serves, which every exchange names.
    static CALL: i64;
    /// The daemon's Operation & deterministic trace envelope for the current provider call.
    static TRACE: Option<WireTrace>;
}

/// The Operation and deterministic trace context propagated by the daemon for the current RPC
/// call, if any.
pub fn current_trace() -> Option<WireTrace> {
    TRACE.try_with(Clone::clone).ok().flatten()
}

pub(crate) fn current_call_id() -> Option<i64> {
    CALL.try_with(|c| *c).ok()
}

pub(crate) async fn scope_call_and_trace<F: std::future::Future>(
    id: i64,
    trace: Option<WireTrace>,
    future: F,
) -> F::Output {
    TRACE.scope(trace, CALL.scope(id, future)).await
}

/// The HTTP client for Unix sockets a process's instance holds: each exchange is the
/// daemon's to make.
#[derive(Debug)]
struct Client {
    conn: Conn,
    instance: InstanceId,
}

fn forged(message: impl Into<String>) -> ProcessError {
    ProcessError::Io {
        program: "swd".into(),
        message: message.into(),
    }
}

impl UnixHttp for Client {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let call = CALL.try_with(|c| *c);
        Box::pin(async move {
            let call = call.map_err(|_| forged("an exchange outside any call of the daemon"))?;
            let limit = request.limit;
            let in_memory = request.transfer == sw_compute::Transfer::InMemory;
            let params = json!({
                "instance": self.instance,
                "call": call,
                "request": WireHttp::of(&request),
            });
            let answer = self
                .conn
                .call_waiting(method::HTTP, params)
                .await
                .map_err(|e| forged(format!("deps.http: {e}")))?;
            let answer: WireHttpAnswer = serde_json::from_value(answer)
                .map_err(|e| forged(format!("deps.http's answer does not decode: {e}")))?;
            match answer {
                WireHttpAnswer::Unanswered(error) => Err(error.into()),
                WireHttpAnswer::Answered {
                    status,
                    headers,
                    body,
                    rest,
                } => {
                    let mut body = body.0;
                    if let Some(rest) = rest {
                        for part in 1.. {
                            let next = self
                                .conn
                                .call_waiting(
                                    method::HTTP_PART,
                                    json!({"rest": rest, "part": part}),
                                )
                                .await
                                .map_err(|e| forged(format!("deps.http.part: {e}")))?;
                            let next: WirePart = serde_json::from_value(next).map_err(|e| {
                                forged(format!("deps.http.part's answer does not decode: {e}"))
                            })?;
                            body.extend(next.body.0);
                            if in_memory && body.len() > limit {
                                return Err(forged(format!(
                                    "the answer is longer than its limit of {limit} bytes"
                                )));
                            }
                            if next.last {
                                break;
                            }
                        }
                    }
                    Ok(HttpResponse {
                        status,
                        headers,
                        body,
                    })
                }
            }
        })
    }
}

/// Everything one process serves.
struct State {
    factory: Factory,
    digest: String,
    conn: Conn,
    clock: Arc<DaemonClock>,
    instances: Mutex<BTreeMap<InstanceId, Instance>>,
    calls: Mutex<HashMap<i64, AbortHandle>>,
    /// The parts of each streamed standard input, by token, as they came.
    stdin: Mutex<HashMap<String, Vec<Part>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn param<T: DeserializeOwned>(params: &Value, name: &str) -> Result<T, ProviderError> {
    serde_json::from_value(params.get(name).cloned().unwrap_or(Value::Null))
        .map_err(|e| wire::protocol_error(format!("the request's {name}: {e}")))
}

/// Runs a kind's executable: `manifest <dir>` writes its manifest and schemas there, and
/// with no argument it serves the protocol on standard input and output until the daemon
/// closes them.
pub fn main<E: std::fmt::Display>(factory: Result<Factory, E>, role: Role) -> ExitCode {
    let factory = match factory {
        Ok(factory) => factory,
        Err(error) => {
            eprintln!("the kind's factory: {error}");
            return ExitCode::from(2);
        }
    };
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("manifest") {
        let Some(dir) = args.get(2) else {
            eprintln!("usage: {} manifest <dir>", args[0]);
            return ExitCode::from(2);
        };
        return match write_manifest(&factory, &role, Path::new(dir)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("a runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(
        factory,
        &role,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Writes `manifest.json` and `schemas.json` of the kind's bundle into `dir`.
pub fn write_manifest(factory: &Factory, role: &Role, dir: &Path) -> Result<(), String> {
    let (manifest, schemas) = role::manifest(factory, role);
    let pretty = |v: &Value| serde_json::to_string_pretty(v).map(|t| t + "\n");
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let manifest = pretty(&manifest).map_err(|e| e.to_string())?;
    let schemas = pretty(&json!(schemas)).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): a provider process writes its manifest for the bundle"
    )]
    std::fs::write(dir.join("manifest.json"), manifest).map_err(|e| e.to_string())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): a provider process writes its schemas for the bundle"
    )]
    std::fs::write(dir.join("schemas.json"), schemas).map_err(|e| e.to_string())
}

/// Serves the provider protocol over `reader` and `writer` until the daemon closes them.
pub async fn serve<R, W>(factory: Factory, role: &Role, reader: R, writer: W) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (manifest, _) = role::manifest(&factory, role);
    let digest = role::digest(&manifest).map_err(|e| e.to_string())?;
    let (conn, mut inbox) = Conn::open(BufReader::new(reader), writer);
    // A serve that ends, or is dropped, closes its side, as a process that exits does.
    let _closing = Closing(conn.clone());
    let state = Arc::new(State {
        factory,
        digest,
        conn: conn.clone(),
        clock: Arc::default(),
        instances: Mutex::default(),
        calls: Mutex::default(),
        stdin: Mutex::default(),
    });
    loop {
        tokio::select! {
            biased;
            notice = inbox.notices.recv() => match notice {
                Some(notice) => state.notice(notice),
                None => return Ok(()),
            },
            request = inbox.requests.recv() => {
                let Some(request) = request else { return Ok(()) };
                // Every notice the daemon sent before this request is read first: a streamed
                // input's parts come before its run.
                while let Ok(notice) = inbox.notices.try_recv() {
                    state.notice(notice);
                }
                state.clone().request(request);
            }
            ended = conn.closed() => {
                return match ended {
                    frame::Ended::Violation(why) => Err(why),
                    _ => Ok(()),
                };
            }
        }
    }
}

/// Closes the connection when the serve ends.
struct Closing(Conn);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl State {
    fn notice(&self, notice: Notice) {
        match notice.method.as_str() {
            method::CANCEL => {
                if let Some(call) = notice.params["call"].as_i64()
                    && let Some(task) = lock(&self.calls).remove(&call)
                {
                    task.abort();
                }
                if let Some(stream) = notice.params["stream"].as_str() {
                    lock(&self.stdin).remove(stream);
                }
            }
            method::STDIN => {
                if let Ok(part) = serde_json::from_value::<Part>(notice.params)
                    && let Some(stream) = part.stream.clone()
                {
                    crate::remote_exchange::stage_stream_part(&mut lock(&self.stdin), stream, part);
                }
            }
            _ => {}
        }
    }

    fn request(self: Arc<Self>, request: Incoming) {
        if let Ok(clock) = serde_json::from_value::<WireClock>(request.params["clock"].clone()) {
            self.clock.observe(clock);
        }
        let id = request.id;
        let answer = match request.method.as_str() {
            frame::HELLO => Some(self.hello(&request.params)),
            frame::PROBE => Some(Ok(json!({"ready": true}))),
            method::CONFIGURE => Some(
                self.configure(&request.params)
                    .map_err(|e| wire::failure(&e)),
            ),
            _ => None,
        };
        if let Some(answer) = answer {
            let _ = self.conn.answer(id, answer);
            return;
        }
        let state = self.clone();
        let mut unanswered = self.conn.track_unanswered();
        let trace: Option<WireTrace> = request
            .params
            .get("trace")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): a request's task in the provider process"
        )]
        let task = tokio::spawn(TRACE.scope(
            trace,
            CALL.scope(id, async move {
                let answer = state.call(id, request).await.map_err(|e| wire::failure(&e));
                lock(&state.calls).remove(&id);
                if state.conn.answer_waiting(id, answer).await.is_ok() {
                    unanswered.mark_answered();
                }
            }),
        ));
        lock(&self.calls).insert(id, task.abort_handle());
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
            *BROKER.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(std::path::PathBuf::from(socket));
        }
        if !(min..=max).contains(&PROTOCOL) {
            return Err(RpcError {
                code: frame::FAILED,
                message: format!("this provider speaks host protocol {PROTOCOL} only"),
                data: None,
            });
        }
        Ok(json!({
            "protocol": PROTOCOL,
            "bundle": self.digest,
            "capabilities": [],
            "provider": {
                "kind": self.factory.kind.as_str(),
                "verbs": self.factory.verbs.iter().map(|v| verb_name(*v)).collect::<Vec<_>>(),
            },
        }))
    }

    fn configure(&self, params: &Value) -> Result<Value, ProviderError> {
        let id: InstanceId = param(params, "instance")?;
        let configuration = params.get("configuration").cloned().unwrap_or(Value::Null);
        self.factory
            .schema
            .check(&configuration)
            .map_err(|problem| {
                ProviderError::from(ProviderRefusal::new(
                    reason::SW_PROVIDER_CONFIGURATION,
                    format!("the {id} instance's configuration: {problem}"),
                ))
            })?;
        let deps = Deps {
            clock: self.clock.clone(),
            process: None,
            http: Some(Arc::new(Client {
                conn: self.conn.clone(),
                instance: id.clone(),
            })),
            secrets: None,
        };
        let config = InstanceConfig {
            id: id.clone(),
            kind: self.factory.kind.clone(),
            configuration,
        };
        let instance = (self.factory.build)(&self.factory, &config, &deps)?;
        let transfer_caps = instance.file_transfer.as_ref().map(|ft| ft.capabilities());
        lock(&self.instances).insert(id, instance);
        Ok(match transfer_caps {
            Some(caps) => json!({"file_transfer": caps}),
            None => json!({}),
        })
    }

    fn instance(&self, params: &Value) -> Result<Instance, ProviderError> {
        let id: InstanceId = param(params, "instance")?;
        lock(&self.instances).get(&id).cloned().ok_or_else(|| {
            ProviderError::from(ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the {id} instance is not configured in this process"),
            ))
        })
    }

    async fn call(&self, id: i64, request: Incoming) -> Result<Value, ProviderError> {
        let p = &request.params;
        let instance = self.instance(p)?;
        let missing = |what: &str| {
            ProviderError::from(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!("the {} instance serves no {what}", instance.id),
            ))
        };
        let answer = |v: Result<Value, serde_json::Error>| {
            v.map_err(|e| wire::protocol_error(format!("the answer does not encode: {e}")))
        };
        match request.method.as_str() {
            method::INVENTORY => {
                let query: InventoryQuery = param(p, "query")?;
                let inventory = instance.inventory.ok_or_else(|| missing("inventory"))?;
                answer(serde_json::to_value(inventory.observe(query).await?))
            }
            method::ALLOCATE => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let request: AllocationRequest = param(p, "request")?;
                let allocator = instance.allocator.ok_or_else(|| missing("allocator"))?;
                let plan = allocator.plan(request)?;
                answer(serde_json::to_value(allocator.apply(&op, plan).await?))
            }
            method::TRANSITION => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let request: TransitionRequest = param(p, "request")?;
                let lifecycle = instance.lifecycle.ok_or_else(|| missing("lifecycle"))?;
                answer(serde_json::to_value(
                    lifecycle.transition(&op, request).await?,
                ))
            }
            method::ADOPT => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let resource: String = param(p, "resource")?;
                let lifecycle = instance.lifecycle.ok_or_else(|| missing("lifecycle"))?;
                lifecycle.adopt(&op, &resource).await?;
                Ok(json!({}))
            }
            method::RUN => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let mut request: RunRequest = param(p, "request")?;
                if let Some(stdin) = p.get("stdin").filter(|s| !s.is_null()) {
                    let stdin: WireStdin = serde_json::from_value(stdin.clone())
                        .map_err(|e| wire::protocol_error(format!("the request's stdin: {e}")))?;
                    request.stdin = Some(self.stdin(stdin)?);
                }
                let executor = instance.executor.ok_or_else(|| missing("executor"))?;
                self.run(id, &op, executor.as_ref(), request).await
            }
            method::CAPTURE => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let request: CaptureRequest = param(p, "request")?;
                let captures = instance.captures.ok_or_else(|| missing("captures"))?;
                captures.plan(&request)?;
                answer(serde_json::to_value(captures.apply(&op, request).await?))
            }
            method::EXPORT => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let capture = p.get("capture").cloned().unwrap_or(Value::Null);
                let into: String = param(p, "into")?;
                let captures = instance.captures.ok_or_else(|| missing("captures"))?;
                answer(serde_json::to_value(
                    captures.export(&op, &capture, Path::new(&into)).await?,
                ))
            }
            method::IMPORT => {
                let op = param::<WireOp>(p, "op")?.context()?;
                let from: String = param(p, "from")?;
                let captures = instance.captures.ok_or_else(|| missing("captures"))?;
                answer(serde_json::to_value(
                    captures.import(&op, Path::new(&from)).await?,
                ))
            }
            method::LOOKUP => {
                let at = param::<WireLookup>(p, "at")?.context()?;
                let asked: Asked = serde_json::from_value(p.clone())
                    .map_err(|e| wire::protocol_error(format!("the lookup's request: {e}")))?;
                let disposition = match &asked {
                    Asked::Allocate(r) | Asked::Delete(r) => {
                        let allocator = instance.allocator.ok_or_else(|| missing("allocator"))?;
                        allocator.reconcile(&at, r).await?
                    }
                    Asked::Start(r) | Asked::Stop(r) => {
                        let lifecycle = instance.lifecycle.ok_or_else(|| missing("lifecycle"))?;
                        lifecycle.reconcile(&at, r).await?
                    }
                    Asked::Run(r) => {
                        let executor = instance.executor.ok_or_else(|| missing("executor"))?;
                        executor.reconcile(&at, r).await?
                    }
                    Asked::Capture(r) | Asked::Restore(r) | Asked::Retire(r) => {
                        let captures = instance.captures.ok_or_else(|| missing("captures"))?;
                        captures.reconcile(&at, r).await?
                    }
                };
                answer(serde_json::to_value(WireDisposition::from(disposition)))
            }
            method::READY => {
                let step: String = param(p, "step")?;
                let ready = instance
                    .ready
                    .ok_or_else(|| missing("readiness checklist"))?;
                answer(serde_json::to_value(ready.check(&step).await?))
            }
            method::ECONOMICS => {
                let economics = instance.economics.ok_or_else(|| missing("economics"))?;
                answer(serde_json::to_value(economics.observe().await?))
            }
            method::PREVIEW => {
                let machine: String = param(p, "machine")?;
                let port: u16 = param(p, "port")?;
                let preview = instance.preview.ok_or_else(|| missing("preview"))?;
                answer(serde_json::to_value(preview.resolve(&machine, port).await?))
            }
            method::TRANSFER_STAT
            | method::TRANSFER_DOWNLOAD_RANGE
            | method::TRANSFER_STAGE_WRITE
            | method::TRANSFER_COMMIT_STAGED
            | method::TRANSFER_ABORT_STAGED => {
                crate::serve_transfer::dispatch(&instance, request.method.as_str(), p).await
            }
            other => Err(wire::protocol_error(format!(
                "{other} is not a method this process serves"
            ))),
        }
    }

    /// A streamed input's whole bytes, checked against its size and digest.
    fn stdin(&self, stdin: WireStdin) -> Result<Vec<u8>, ProviderError> {
        let (stream, size, sha256) = match stdin {
            WireStdin::Inline(bytes) => return Ok(bytes.0),
            WireStdin::Streamed {
                stream,
                bytes,
                sha256,
            } => (stream, bytes, sha256),
        };
        let mut parts = lock(&self.stdin).remove(&stream).unwrap_or_default();
        parts.sort_by_key(|p| p.seq);
        let mut whole = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        for (n, part) in parts.into_iter().enumerate() {
            if part.seq != n as u64 {
                return Err(wire::protocol_error(format!(
                    "the input {stream} is missing its part {n}; nothing ran"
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
                "the input {stream} came as {} bytes with the SHA-256 {digest}, not {size} with {sha256}; nothing ran",
                whole.len()
            )));
        }
        Ok(whole)
    }

    /// Runs a command and streams its output as `run.output` parts, then answers its exit.
    async fn run(
        &self,
        id: i64,
        op: &sw_compute::OperationContext,
        executor: &dyn sw_compute::Executor,
        request: RunRequest,
    ) -> Result<Value, ProviderError> {
        let encoded = |ran: WireRan| {
            serde_json::to_value(ran)
                .map_err(|e| wire::protocol_error(format!("the answer does not encode: {e}")))
        };
        let mut session = match executor.run(op, request).await? {
            RunReply::NotRunning { state } => return encoded(WireRan::NotRunning { state }),
            RunReply::Ran(session) => session,
        };
        if let Some(attach) = session.attach {
            return encoded(WireRan::Attach(attach));
        }
        let mut seq = 0u64;
        let mut truncated = false;
        loop {
            let (out, bytes) = match session.stream.next().await {
                Some(Ok(ExecChunk::Stdout(bytes))) => ("stdout", bytes),
                Some(Ok(ExecChunk::Stderr(bytes))) => ("stderr", bytes),
                Some(Ok(ExecChunk::Truncated)) => {
                    truncated = true;
                    continue;
                }
                Some(Ok(ExecChunk::Exit(exit))) => {
                    return encoded(WireRan::Ran { exit, truncated });
                }
                Some(Err(error)) => return Err(error),
                None => {
                    return Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_READ_FAILED,
                        message: "the command's output ended with no exit status".into(),
                    });
                }
            };
            for chunk in bytes.chunks(PART) {
                let part = Part {
                    call: Some(id),
                    stream: None,
                    seq,
                    out: Some(out.into()),
                    bytes: Bytes(chunk.to_vec()),
                };
                seq += 1;
                self.conn
                    .notify_waiting(method::OUTPUT, json!(part))
                    .await
                    .map_err(|e: CallError| {
                        wire::protocol_error(format!("the output was not sent: {e}"))
                    })?;
            }
        }
    }
}
