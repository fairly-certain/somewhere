//! The provider protocol over a pipe in this process (provider-kinds-k2.md, "Phases as
//! commits", phase 2): a small kind, `memo`, whose provider is an engine behind `deps.http`
//! on the daemon's side, served through `sw_bundle::serve` and reached through the
//! daemon's adapter. Each method's round trip, the dispositions, 64 MiB of output and of
//! input, the queue at the limit, a lookup with no deadline, and a process that dies with a
//! write in flight: the write's outcome is unknown, and its lookup waits for the restarted
//! process and answers from the provider.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::testing::{Looped, loopback, provider};
use sw_bundle::{Forbidden, Role, Sealed, Session, SocketRule};
use sw_compute::{
    Action, Allocation, AllocationReceipt, AllocationRequest, Allocator, Constraints,
    CoverageScope, Deps, ExecChunk, ExecSession, Executor, Factory, HttpRequest, HttpResponse,
    Instance, InstanceConfig, InstanceId, InstanceRegistry, Inventory, InventoryPage,
    InventoryQuery, Isolation, LifecycleAction, LookupContext, MachineState, OperationContext,
    PageCoverage, Persistence, Platform, ProcessError, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, RunReply, RunRequest, Spec, SystemClock, Terminal,
    TerminalSize, UnixHttp, Verb,
};
use sw_kernel_types::{
    CapabilityName, CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture,
    Observation, OperationId, ProviderClass, RestartCount, SchemaDoc,
};

const SOCKET: &str = "/run/memo.sock";

/// The engine behind the memo kind's socket: machines by name, each with the key of the
/// attempt that made it. A `die` name performs the create and then ends the process that
/// asked, before its answer.
struct FakePty {
    argv: Mutex<Vec<String>>,
    resizes: Mutex<Vec<(u16, u16)>>,
    exit_code: std::sync::atomic::AtomicI32,
    out_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    out_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    vars: Mutex<BTreeMap<String, String>>,
    cwd: Mutex<String>,
    awaiting_read_var: Mutex<Option<String>>,
}

impl Default for FakePty {
    fn default() -> Self {
        let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            argv: Mutex::default(),
            resizes: Mutex::default(),
            exit_code: std::sync::atomic::AtomicI32::new(0),
            out_tx,
            out_rx: tokio::sync::Mutex::new(out_rx),
            vars: Mutex::default(),
            cwd: Mutex::new("/workspace/app".into()),
            awaiting_read_var: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for FakePty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakePty")
    }
}

impl sw_compute::HttpStream for FakePty {
    fn read(&self) -> EffectFuture<'_, Result<Vec<u8>, ProcessError>> {
        Box::pin(async move {
            let mut rx = self.out_rx.lock().await;
            Ok(rx.recv().await.unwrap_or_default())
        })
    }

    fn write(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProcessError>> {
        Box::pin(async move {
            let text = String::from_utf8_lossy(&bytes);
            for raw_line in text.split(['\r', '\n']) {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                if let Some(var_name) = self
                    .awaiting_read_var
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    self.vars
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(var_name, line.to_owned());
                    continue;
                }
                if let Some(rest) = line.strip_prefix("export ")
                    && let Some((k, v)) = rest.split_once('=')
                {
                    self.vars
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(k.trim().to_owned(), v.trim().to_owned());
                } else if let Some(var_name) = line.strip_prefix("read ") {
                    *self
                        .awaiting_read_var
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(var_name.trim().to_owned());
                } else if let Some(dir) = line.strip_prefix("cd ") {
                    *self.cwd.lock().unwrap_or_else(PoisonError::into_inner) =
                        dir.trim().to_owned();
                } else if line == "pwd" {
                    let cwd = self
                        .cwd
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    let _ = self.out_tx.send(format!("{cwd}\r\n").into_bytes());
                } else if let Some(expr) = line.strip_prefix("echo ") {
                    let vars = self
                        .vars
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    let mut rendered = expr.to_owned();
                    for (k, v) in vars {
                        rendered = rendered.replace(&format!("${k}"), &v);
                    }
                    let _ = self.out_tx.send(format!("{rendered}\r\n").into_bytes());
                } else if let Some(code_str) = line.strip_prefix("exit") {
                    let code = code_str.trim().parse::<i32>().unwrap_or(0);
                    self.exit_code
                        .store(code, std::sync::atomic::Ordering::SeqCst);
                    let _ = self.out_tx.send(Vec::new());
                }
            }
            Ok(())
        })
    }

    fn close_write(&self) -> EffectFuture<'_, Result<(), ProcessError>> {
        Box::pin(async move {
            let _ = self.out_tx.send(Vec::new());
            Ok(())
        })
    }
}

struct Engine {
    machines: Mutex<BTreeMap<String, String>>,
    /// The process a create of a `die` name kills.
    looped: Mutex<Option<Arc<Looped>>>,
    /// Holds every create until it is released.
    hold: tokio::sync::Semaphore,
    holding: std::sync::atomic::AtomicBool,
    /// Told when a create reaches the hold.
    held: tokio::sync::Notify,
    pty: Arc<FakePty>,
}

impl Default for Engine {
    fn default() -> Self {
        Engine {
            machines: Mutex::default(),
            looped: Mutex::default(),
            hold: tokio::sync::Semaphore::new(0),
            holding: Default::default(),
            held: tokio::sync::Notify::new(),
            pty: Arc::new(FakePty::default()),
        }
    }
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Engine")
    }
}

fn answer(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

impl UnixHttp for Engine {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        Box::pin(async move {
            assert_eq!(request.socket, PathBuf::from(SOCKET));
            let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
            let query: BTreeMap<&str, &str> =
                query.split('&').filter_map(|p| p.split_once('=')).collect();
            match (request.method.as_str(), path) {
                ("GET", "/machines") => {
                    let machines = self
                        .machines
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    Ok(answer(200, json!(machines)))
                }
                ("POST", "/machines") => {
                    if self.holding.load(std::sync::atomic::Ordering::SeqCst) {
                        self.held.notify_one();
                        let _held = self.hold.acquire().await;
                    }
                    let name = query.get("name").copied().unwrap_or_default().to_owned();
                    let key = query.get("key").copied().unwrap_or_default().to_owned();
                    self.machines
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(name.clone(), key);
                    if name.starts_with("die") {
                        let looped = self
                            .looped
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .take();
                        if let Some(looped) = looped {
                            looped.kill();
                        }
                        std::future::pending::<()>().await;
                    }
                    Ok(answer(201, json!({})))
                }
                ("DELETE", "/machines") => {
                    let name = query.get("name").copied().unwrap_or_default();
                    self.machines
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(name);
                    Ok(answer(204, Value::Null))
                }
                ("POST", "/pty/create") => {
                    if let Ok(argv) = serde_json::from_slice::<Vec<String>>(
                        request.body.as_deref().unwrap_or(b"[]"),
                    ) {
                        *self.pty.argv.lock().unwrap_or_else(PoisonError::into_inner) = argv;
                    }
                    Ok(answer(201, json!({"Id": "pty-1"})))
                }
                ("POST", "/pty/resize") => {
                    let h: u16 = query.get("h").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let w: u16 = query.get("w").and_then(|v| v.parse().ok()).unwrap_or(0);
                    self.pty
                        .resizes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((w, h));
                    Ok(answer(200, Value::Null))
                }
                ("GET", "/pty/json") => {
                    let code = self.pty.exit_code.load(std::sync::atomic::Ordering::SeqCst);
                    Ok(answer(200, json!({"Running": false, "ExitCode": code})))
                }
                other => Ok(answer(404, json!({"message": format!("{other:?}")}))),
            }
        })
    }

    fn upgrade(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<sw_compute::HttpUpgrade, ProcessError>> {
        Box::pin(async move {
            assert_eq!(request.socket, PathBuf::from(SOCKET));
            assert_eq!(request.path, "/pty/start");
            Ok(sw_compute::HttpUpgrade {
                status: 101,
                headers: vec![("Connection".into(), "Upgrade".into())],
                stream: self.pty.clone(),
            })
        })
    }
}

/// Coordinates a "burst" run that emits many output chunks and then waits on a gate before
/// exiting, so tests can deterministically observe sibling calls while output is unread.
struct BurstControl {
    sent: tokio::sync::Notify,
    release: tokio::sync::Semaphore,
}

impl Default for BurstControl {
    fn default() -> Self {
        Self {
            sent: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

struct BurstStream {
    remaining: usize,
    control: Arc<BurstControl>,
    signaled: bool,
    exited: bool,
}

impl sw_compute::ExecStream for BurstStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        Box::pin(async move {
            if self.remaining > 0 {
                self.remaining -= 1;
                return Some(Ok(ExecChunk::Stdout(b"chunk\n".to_vec())));
            }
            if !self.signaled {
                self.signaled = true;
                self.control.sent.notify_one();
                let _permit = self.control.release.acquire().await;
            }
            if !self.exited {
                self.exited = true;
                return Some(Ok(ExecChunk::Exit(0)));
            }
            None
        })
    }
}

/// The memo kind: its machines are the engine's, read and written over `deps.http`.
struct Memo {
    id: InstanceId,
    http: Arc<dyn UnixHttp>,
    socket: PathBuf,
    burst: Option<Arc<BurstControl>>,
}

fn failed(e: impl std::fmt::Display) -> ProviderError {
    ProviderError::Failed {
        reason: sw_compute::reason::SW_PROVIDER_FAILED,
        message: e.to_string(),
    }
}

impl Memo {
    async fn exchange(&self, method: &str, path: String) -> Result<Value, ProviderError> {
        let answer = self
            .http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: method.into(),
                path,
                headers: Vec::new(),
                body: None,
                timeout: SignedDuration::from_secs(30),
                limit: 1 << 20,
                transfer: sw_compute::Transfer::InMemory,
            })
            .await
            .map_err(failed)?;
        Ok(serde_json::from_slice(&answer.body).unwrap_or(Value::Null))
    }

    fn resource(name: &str) -> Resource {
        Resource {
            id: ResourceId(name.into()),
            name: name.into(),
            external_id: None,
            generation: ResourceGeneration(1),
            state: MachineState::Stopped,
            platform: Platform::default(),
            memory_mib: None,
            actions: [LifecycleAction::Start].into(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    async fn listed(&self) -> Result<BTreeMap<String, String>, ProviderError> {
        serde_json::from_value(self.exchange("GET", "/machines".into()).await?).map_err(failed)
    }
}

impl Inventory for Memo {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            Ok(InventoryPage {
                resources: self
                    .listed()
                    .await?
                    .keys()
                    .map(|n| Memo::resource(n))
                    .collect(),
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                ..InventoryPage::default()
            })
        })
    }
}

impl Allocator for Memo {
    fn plan(
        &self,
        request: AllocationRequest,
    ) -> Result<sw_compute::AllocationPlan, ProviderError> {
        Ok(sw_compute::AllocationPlan {
            request,
            detail: Value::Null,
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: sw_compute::AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        Box::pin(async move {
            let (method, name) = match &plan.request {
                AllocationRequest::Create { name, .. } => {
                    ("POST", name.clone().unwrap_or_default())
                }
                AllocationRequest::Delete { id, .. } => ("DELETE", id.0.clone()),
            };
            self.exchange(method, format!("/machines?name={name}&key={}", op.key))
                .await?;
            Ok(AllocationReceipt {
                action: plan.request.action(),
                resource: Memo::resource(&name),
                repeated: false,
                native: json!({"name": name}),
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async move {
            let AllocationRequest::Create {
                name: Some(name), ..
            } = request
            else {
                return Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "memo".into(),
                        native: Value::Null,
                    },
                });
            };
            let listed = self.listed().await?;
            let observation = Observation {
                provider: "the process's own word".into(),
                native: json!({"listed": listed.len()}),
            };
            Ok(match listed.get(name) {
                Some(key) if key == at.key.as_str() => Disposition::Completed {
                    outcome: AllocationReceipt {
                        action: Action::CREATE,
                        resource: Memo::resource(name),
                        repeated: true,
                        native: json!({"name": name}),
                    }
                    .receipt(&self.id),
                    observation,
                },
                _ => Disposition::absent(observation, format!("listing of {}", listed.len())),
            })
        })
    }
}

impl Executor for Memo {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move {
            if request.argv.first().map(String::as_str) == Some("burst") {
                let count: usize = request.argv[1].parse().map_err(failed)?;
                let control = self
                    .burst
                    .clone()
                    .ok_or_else(|| failed("no burst control configured"))?;
                return Ok(RunReply::Ran(ExecSession::stream(Box::new(BurstStream {
                    remaining: count,
                    control,
                    signaled: false,
                    exited: false,
                }))));
            }
            if request.terminal.is_some() {
                let body = serde_json::to_vec(&request.argv).map_err(failed)?;
                let _ = self
                    .http
                    .request(HttpRequest {
                        socket: self.socket.clone(),
                        method: "POST".into(),
                        path: "/pty/create".into(),
                        headers: Vec::new(),
                        body: Some(body),
                        timeout: SignedDuration::from_secs(30),
                        limit: 4096,
                        transfer: sw_compute::Transfer::InMemory,
                    })
                    .await
                    .map_err(failed)?;
                if request.stdin.is_none()
                    && request.io == sw_compute::ExecIo::Stream
                    && request.argv.first().is_some_and(|a| a != "output-only")
                {
                    return Ok(RunReply::Ran(ExecSession::attach_tty(
                        sw_compute::TtyAttach {
                            socket: PathBuf::from(SOCKET),
                            start_path: "/pty/start".into(),
                            resize_path: "/pty/resize".into(),
                            inspect_path: "/pty/json".into(),
                        },
                    )));
                }
            }
            let stdout = match request.argv.first().map(String::as_str) {
                Some("cat") => request.stdin.unwrap_or_default(),
                Some("big") => {
                    let size: usize = request.argv[1].parse().map_err(failed)?;
                    (0..size).map(|i| (i % 251) as u8).collect()
                }
                _ => Vec::new(),
            };
            Ok(RunReply::Ran(ExecSession::replay([
                ExecChunk::Stdout(stdout),
                ExecChunk::Stderr(b"done\n".to_vec()),
                ExecChunk::Exit(3),
            ])))
        })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: Observation {
                    provider: "memo".into(),
                    native: Value::Null,
                },
            })
        })
    }
}

fn factory() -> Factory {
    factory_with_burst(None)
}

fn factory_with_burst(burst: Option<Arc<BurstControl>>) -> Factory {
    Factory {
        kind: ProviderKind::new("memo").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object","properties":{"socket":{"type":"string"}}}"#)
            .expect("a schema"),
        verbs: [Verb::Inventory, Verb::Allocate, Verb::Delete, Verb::Run].into(),
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        class: ProviderClass::EvidenceOnly,
        build: Arc::new(move |factory, config, deps| {
            let memo = Arc::new(Memo {
                id: config.id.clone(),
                http: deps.http.clone().ok_or_else(|| failed("no client"))?,
                socket: config.configuration["socket"]
                    .as_str()
                    .map_or_else(|| PathBuf::from(SOCKET), PathBuf::from),
                burst: burst.clone(),
            });
            let mut instance = Instance::new(config.id.clone(), factory);
            instance.inventory = Some(memo.clone());
            instance.allocator = Some(memo.clone());
            instance.executor = Some(memo);
            Ok(instance)
        }),
    }
}

fn role() -> Role {
    Role {
        bundle: "sw-kind-memo".into(),
        version: "1".into(),
        publisher: "forge".into(),
        platforms: vec!["any".into()],
        narrowing: Default::default(),
        sockets: vec![SocketRule {
            pointer: "/socket".into(),
            default: Some(SOCKET.into()),
        }],
        ready: Vec::new(),
        economics: false,
        file_transfer: false,
        tty_attach: true,
        sealed: Sealed {
            pointers: Vec::new(),
            pattern: ".".into(),
        },
        in_flight: 2,
        resources: Default::default(),
        destinations: Vec::new(),
    }
}

/// The daemon's instance of the memo kind over `engine`, built through the adapter.
fn instance(daemon_factory: Factory, engine: Arc<Engine>) -> Instance {
    configured(
        daemon_factory,
        engine,
        "local",
        json!({}),
        Arc::new(SystemClock),
    )
}

/// The instance `id` with `configuration`.
fn configured(
    daemon_factory: Factory,
    engine: Arc<Engine>,
    id: &str,
    configuration: Value,
    clock: Arc<dyn sw_compute::Clock>,
) -> Instance {
    let mut registry = InstanceRegistry::new();
    registry.register(daemon_factory).expect("the factory");
    let deps = Deps {
        clock,
        process: None,
        http: Some(engine),
        secrets: None,
    };
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new(id).expect("an ID"),
                kind: ProviderKind::new("memo").expect("a kind"),
                configuration,
            },
            &deps,
        )
        .expect("configured")
        .clone()
}

/// How long a wait for an event may last before the test fails. It bounds a hang; no test
/// waits it out.
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn op(n: u128) -> OperationContext {
    let attempt = sw_kernel_types::faults::attempt(
        OperationId::from_parts(Timestamp::UNIX_EPOCH, n),
        RestartCount::ZERO,
        1,
    );
    OperationContext::new(
        attempt,
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.create.v1").expect("a name"),
        // A deadline no call in these tests reaches.
        Some("2100-01-01T00:00:00Z".parse().expect("an instant")),
    )
}

fn create(name: &str) -> AllocationRequest {
    AllocationRequest::Create {
        name: Some(name.into()),
        spec: Spec::default(),
        purpose: None,
        metadata: Default::default(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    }
}

async fn output(reply: RunReply) -> sw_compute::RunOutput {
    match reply {
        RunReply::Ran(session) => session.output().await.expect("an exit"),
        RunReply::NotRunning { state } => panic!("not running: {state}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_method_round_trips_and_the_daemon_names_the_provider() {
    let engine = Arc::new(Engine::default());
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    let instance = instance(built, engine.clone());
    let allocator = instance.allocator.clone().expect("an allocator");
    let made = op(1);
    let before = allocator
        .reconcile(&made.lookup(), &create("m1"))
        .await
        .expect("a lookup");
    assert!(matches!(before, Disposition::Absent { .. }), "{before:?}");
    let plan = allocator.plan(create("m1")).expect("a plan");
    let receipt = allocator.apply(&made, plan).await.expect("a receipt");
    assert_eq!(receipt.resource.name, "m1");
    let page = instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default())
        .await
        .expect("a page");
    assert!(page.complete() && page.find("m1").is_some());
    let after = allocator
        .reconcile(&made.lookup(), &create("m1"))
        .await
        .expect("a lookup");
    let Disposition::Completed {
        outcome,
        observation,
    } = after
    else {
        panic!("{after:?}");
    };
    assert_eq!(
        (outcome.provider.as_str(), observation.provider.as_str()),
        ("local", "local")
    );
    assert!(
        observation.native["bundle"]
            .as_str()
            .is_some_and(|g| g.starts_with("sha256:"))
    );
    let ran = output(
        instance
            .executor
            .as_ref()
            .expect("an executor")
            .run(
                &op(2),
                RunRequest::home("m1", ["echo"], SignedDuration::from_secs(5)),
            )
            .await
            .expect("ran"),
    )
    .await;
    assert_eq!((ran.status, ran.stderr.as_slice()), (3, &b"done\n"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixty_four_mebibytes_of_output_and_of_input_cross_the_pipe() {
    let engine = Arc::new(Engine::default());
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    let instance = instance(built, engine);
    let executor = instance.executor.clone().expect("an executor");
    let size = 64 << 20;
    let big = output(
        executor
            .run(
                &op(1),
                RunRequest::home(
                    "m",
                    ["big".to_owned(), size.to_string()],
                    SignedDuration::from_secs(60),
                ),
            )
            .await
            .expect("ran"),
    )
    .await;
    assert_eq!(big.stdout.len(), size);
    assert!(
        big.stdout
            .iter()
            .enumerate()
            .all(|(i, b)| *b == (i % 251) as u8)
    );
    let mut cat = RunRequest::home("m", ["cat"], SignedDuration::from_secs(60));
    let input: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
    cat.stdin = Some(input.clone());
    let echoed = output(executor.run(&op(2), cat).await.expect("ran")).await;
    assert!(echoed.stdout == input, "the input came back changed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_past_the_limit_waits_for_a_place_in_order() {
    let engine = Arc::new(Engine::default());
    engine
        .holding
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_session, built, looped) = loopback(factory(), &role(), 1).await;
    let instance = instance(built, engine.clone());
    let allocator = instance.allocator.clone().expect("an allocator");
    let first = tokio::spawn({
        let allocator = allocator.clone();
        async move {
            let op = op(1);
            let plan = allocator.plan(create("a")).expect("a plan");
            allocator.apply(&op, plan).await
        }
    });
    // The create must reach the engine, the read must queue behind it, and both
    // must finish once the engine releases the place.
    let inventory = instance.inventory.clone().expect("an inventory");
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the create and read progressing in order
    tokio::time::timeout(WAIT, async {
        engine.held.notified().await;
        let read = tokio::spawn(async move { inventory.observe(InventoryQuery::default()).await });
        while looped.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        assert!(
            !read.is_finished(),
            "a read past the limit ran beside the held create"
        );
        engine.hold.add_permits(1);
        first.await.expect("joined").expect("the create");
        let page = read.await.expect("joined").expect("the read after it");
        assert!(page.find("a").is_some(), "the read ran after the create");
    })
    .await
    .expect("the create and queued read did not finish");
}

#[test]
fn a_lookup_carries_no_deadline() {
    let lookup = sw_bundle::wire::WireLookup::from(&op(1).lookup());
    let mut text = serde_json::to_value(&lookup).expect("a lookup");
    assert!(text.get("deadline").is_none());
    text["deadline"] = json!("2026-11-14T00:00:00Z");
    assert!(serde_json::from_value::<sw_bundle::wire::WireLookup>(text).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_process_that_dies_mid_write_leaves_its_outcome_to_a_lookup_after_the_restart() {
    let engine = Arc::new(Engine::default());
    let session = Session::new(provider(&factory(), &role()), Forbidden::default());
    let first = Arc::new(Looped::attach(&session, factory(), &role(), 2).await);
    *engine.looped.lock().unwrap_or_else(PoisonError::into_inner) = Some(first);
    let instance = instance(session.factory(), engine.clone());
    let allocator = instance.allocator.clone().expect("an allocator");
    let made = op(7);
    let plan = allocator.plan(create("die-1")).expect("a plan");
    let error = allocator
        .apply(&made, plan)
        .await
        .expect_err("the process died");
    assert!(
        matches!(&error, ProviderError::OutcomeUnknown { operation, .. } if *operation == made.attempt.operation),
        "{error:?}"
    );
    // The lookup waits for a process to serve again, asks the module host for one, then
    // answers from the provider. The ask comes whether the dead process was detached before
    // the lookup began or after (F195).
    let asked = Arc::new(tokio::sync::Notify::new());
    session.on_idle(Arc::new({
        let asked = asked.clone();
        move || asked.notify_one()
    }));
    let mut lookup = tokio::spawn({
        let allocator = allocator.clone();
        let at = made.lookup();
        async move { allocator.reconcile(&at, &create("die-1")).await }
    });
    tokio::select! {
        () = asked.notified() => {}
        answered = &mut lookup => panic!("nothing asked for a process: the lookup answered {answered:?}"),
    }
    assert!(
        !lookup.is_finished(),
        "the lookup answered with no process serving"
    );
    let _restarted = Looped::attach(&session, factory(), &role(), 2).await;
    let found = lookup.await.expect("joined").expect("a lookup");
    assert!(matches!(found, Disposition::Completed { .. }), "{found:?}");
}

/// The daemon is a provider process's only client for Unix sockets, and never reaches its
/// own: an exchange that names the daemon's socket or a socket under its state directory is
/// refused before any exchange, whatever the instance's configuration says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deps_http_refuses_the_daemons_own_sockets_before_any_exchange() {
    let engine = Arc::new(Engine::default());
    let session = Session::new(
        provider(&factory(), &role()),
        Forbidden {
            socket: Some(PathBuf::from("/run/user/1000/sw-api.sock")),
            state: Some(PathBuf::from("/home/me/.local/state/somewhere")),
        },
    );
    let _looped = Looped::attach(&session, factory(), &role(), 2).await;
    for (n, socket) in [
        "/run/user/1000/sw-api.sock",
        "/home/me/.local/state/somewhere/forged.sock",
    ]
    .into_iter()
    .enumerate()
    {
        let own = configured(
            session.factory(),
            engine.clone(),
            &format!("own-{n}"),
            json!({"socket": socket}),
            Arc::new(SystemClock),
        );
        let refused = own
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default())
            .await
            .expect_err("refused");
        assert!(
            refused.to_string().contains("the daemon's own"),
            "{refused}"
        );
    }
    assert!(
        engine
            .machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "nothing reached the engine"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_non_pty_exec_buffers_stdin_until_eof_and_roundtrips_through_bundle() {
    let engine = Arc::new(Engine::default());
    let session = Session::new(provider(&factory(), &role()), Forbidden::default());
    let _looped = Looped::attach(&session, factory(), &role(), 2).await;
    let inst = instance(session.factory(), engine);
    let executor = inst.executor.clone().expect("an executor");

    // 1. Small inline streamed stdin (4 KiB, matching `forge exec --script` or >2400B argv).
    let small_payload: Vec<u8> = (0..4096).map(|i| b'a' + (i % 26) as u8).collect();
    let req = RunRequest::home("m1", ["cat"], SignedDuration::from_secs(30)).with_stream();
    let RunReply::Ran(mut exec_session) = executor.run(&op(11), req).await.expect("ran") else {
        panic!("expected Ran");
    };
    let control = exec_session
        .control
        .take()
        .expect("streamed bundle exec must expose buffered stdin control");
    control
        .write_stdin(small_payload[..2048].to_vec())
        .await
        .expect("write first half");
    control
        .write_stdin(small_payload[2048..].to_vec())
        .await
        .expect("write second half");
    control.close_stdin().await.expect("close stdin");
    let out = exec_session.output().await.expect("output");
    assert_eq!(out.status, 3);
    assert_eq!(out.stdout, small_payload);
    assert_eq!(out.stderr, b"done\n");

    // 2. Multi-part streamed stdin (> 1 MiB PART threshold, using stream.chunk frames).
    let large_payload: Vec<u8> = (0..1_200_000usize).map(|i| (i % 251) as u8).collect();
    let req = RunRequest::home("m1", ["cat"], SignedDuration::from_secs(30)).with_stream();
    let RunReply::Ran(mut exec_session) = executor.run(&op(12), req).await.expect("ran") else {
        panic!("expected Ran");
    };
    let control = exec_session
        .control
        .take()
        .expect("streamed bundle exec must expose buffered stdin control");
    for chunk in large_payload.chunks(256 * 1024) {
        control
            .write_stdin(chunk.to_vec())
            .await
            .expect("write chunk");
    }
    control.close_stdin().await.expect("close stdin");
    let out = exec_session.output().await.expect("output");
    assert_eq!(out.status, 3);
    assert_eq!(out.stdout.len(), large_payload.len());
    assert_eq!(out.stdout, large_payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_run_output_stream_does_not_stall_sibling_calls_on_same_bundle() {
    let engine = Arc::new(Engine::default());
    let burst = Arc::new(BurstControl::default());
    let (_session, built, _looped) =
        loopback(factory_with_burst(Some(burst.clone())), &role(), 2).await;
    let inst = instance(built, engine);
    let executor = inst.executor.clone().expect("an executor");
    let inventory = inst.inventory.clone().expect("an inventory");

    // Seed one machine so the sibling inventory call exercises both `deps.http` and the
    // response path on the same bundle process.
    let allocator = inst.allocator.clone().expect("an allocator");
    let plan = allocator.plan(create("m1")).expect("a plan");
    allocator.apply(&op(20), plan).await.expect("created");

    // Launch a run that emits far more chunks than both MAX_WAITING and MAX_STREAM_FRAMES,
    // then pauses on `burst.release` before exiting. Keep `exec_session` completely unread.
    let total_chunks = sw_bundle::frame::MAX_STREAM_FRAMES + 200;
    let RunReply::Ran(exec_session) = executor
        .run(
            &op(21),
            RunRequest::home(
                "m1",
                ["burst".to_owned(), total_chunks.to_string()],
                SignedDuration::from_secs(30),
            ),
        )
        .await
        .expect("ran")
    else {
        panic!("expected Ran");
    };

    // Wait deterministically until the bundle process has written every burst chunk into the
    // pipe while `exec_session` remains paused/unread.
    burst.sent.notified().await;

    // A sibling RPC on the same bundle process (requiring both an incoming `deps.http`
    // request and the RPC response over the shared connection) must complete promptly.
    let page = inventory
        .observe(InventoryQuery::default())
        .await
        .expect("sibling inventory completed while run output was unread");
    assert!(page.complete() && page.find("m1").is_some());

    // Release the run to exit and drain the paused session: it must deliver an intact prefix,
    // signal truncation, and report the command's exit status with no protocol error.
    burst.release.add_permits(1);
    let out = exec_session.output().await.expect("drained paused run");
    assert_eq!(out.status, 0);
    assert!(
        out.truncated,
        "overflowed unread stream must report truncation"
    );
    let chunk = b"chunk\n";
    assert!(
        out.stdout.len() >= sw_bundle::frame::MAX_STREAM_FRAMES * chunk.len()
            && out.stdout.len() <= (sw_bundle::frame::MAX_STREAM_FRAMES + 1) * chunk.len(),
        "unexpected buffered prefix length: {}",
        out.stdout.len()
    );
    assert!(
        out.stdout.chunks_exact(chunk.len()).all(|c| c == chunk)
            && out.stdout.len().is_multiple_of(chunk.len()),
        "buffered prefix was corrupted"
    );

    // The bundle connection stays healthy after draining.
    let after = inventory
        .observe(InventoryQuery::default())
        .await
        .expect("inventory after draining");
    assert!(after.complete() && after.find("m1").is_some());
}

#[tokio::test]
async fn interactive_tty_shell_session_persists_env_argv_foreground_input_and_resize() {
    let engine = Arc::new(Engine::default());
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    let inst = instance(built, engine.clone());
    let allocator = inst.allocator.clone().expect("an allocator");
    let plan = allocator.plan(create("m1")).expect("a plan");
    allocator.apply(&op(30), plan).await.expect("created");
    let executor = inst.executor.clone().expect("an executor");

    let mut req =
        RunRequest::home("m1", ["/bin/bash", "-l"], SignedDuration::from_secs(30)).with_stream();
    req.terminal = Some(Terminal {
        size: TerminalSize { cols: 80, rows: 24 },
        term: Some("xterm-256color".into()),
    });
    let mut legacy = role();
    legacy.tty_attach = false;
    let (_legacy_session, no_tty, _legacy_loop) = loopback(factory(), &legacy, 2).await;
    let legacy_engine = Arc::new(Engine::default());
    let legacy_instance = instance(no_tty, legacy_engine.clone());
    let legacy_executor = legacy_instance.executor.expect("executor");
    for io in [sw_compute::ExecIo::Batch, sw_compute::ExecIo::Stream] {
        for stdin in [None, Some(Vec::new()), Some(b"supplied input".to_vec())] {
            let mut unsupported = req.clone();
            unsupported.io = io;
            unsupported.stdin = stdin;
            let result = legacy_executor.run(&op(32), unsupported).await;
            assert!(
                matches!(result, Err(ProviderError::Refused(r)) if r.reason == sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED)
            );
        }
    }
    assert!(
        legacy_engine
            .pty
            .argv
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty(),
        "legacy provider received the guest command"
    );

    let mut mismatched = req.clone();
    mismatched.argv = vec!["output-only".into()];
    let invalid = executor.run(&op(34), mismatched).await;
    assert!(
        matches!(invalid, Err(ProviderError::Failed {reason, ..}) if reason == sw_bundle::wire::PROTOCOL_REASON)
    );

    let RunReply::Ran(mut exec_session) = executor.run(&op(31), req).await.expect("ran") else {
        panic!("expected Ran");
    };
    assert_eq!(
        *engine
            .pty
            .argv
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        vec!["/bin/bash".to_owned(), "-l".to_owned()],
        "explicit --shell argv must reach the guest PTY verbatim"
    );
    let control = exec_session
        .control
        .take()
        .expect("interactive TTY bundle session must expose terminal control");
    control
        .resize(TerminalSize {
            cols: 120,
            rows: 40,
        })
        .await
        .expect("resize PTY");
    control
        .write_stdin(b"export GREETING=hello-pty\r".to_vec())
        .await
        .expect("write line 1");
    control
        .write_stdin(b"echo $GREETING\r".to_vec())
        .await
        .expect("write line 2");
    control
        .write_stdin(b"read USER_INPUT\rforeground-answer\recho got:$USER_INPUT\rcd /workspace/app/sub\rpwd\rexit 7\r".to_vec())
        .await
        .expect("write foreground read + exit");

    let mut out_bytes = Vec::new();
    let mut exit_status = None;
    while let Some(chunk) = exec_session.stream.next().await {
        match chunk.expect("pty chunk") {
            ExecChunk::Stdout(b) => out_bytes.extend_from_slice(&b),
            ExecChunk::Exit(code) => {
                exit_status = Some(code);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(exit_status, Some(7));
    let rendered = String::from_utf8(out_bytes).expect("utf-8 tty output");
    assert!(
        rendered.contains("hello-pty\r\n")
            && rendered.contains("got:foreground-answer\r\n")
            && rendered.contains("/workspace/app/sub\r\n"),
        "expected persistent env, foreground stdin read, and cwd in PTY output, got: {rendered:?}"
    );
    let resizes = engine
        .pty
        .resizes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        resizes.contains(&(120, 40)),
        "expected the live PTY resize, got: {resizes:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_silent_attached_terminal_observes_its_deadline() {
    let engine = Arc::new(Engine::default());
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    let inst = instance(built, engine);
    let executor = inst.executor.expect("executor");
    let mut req =
        RunRequest::home("m1", ["sleep", "60"], SignedDuration::from_secs(1)).with_stream();
    req.terminal = Some(Terminal {
        size: TerminalSize { cols: 80, rows: 24 },
        term: None,
    });
    let RunReply::Ran(mut session) = executor.run(&op(33), req).await.expect("attached") else {
        panic!("unexpected state")
    };
    let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), session.stream.next())
        .await
        .expect("terminal timeout must end the read");
    assert!(
        matches!(chunk, Some(Err(ProviderError::Failed {reason, ..})) if reason == sw_compute::reason::SW_PROVIDER_TIMEOUT)
    );
}

#[tokio::test(start_paused = true)]
async fn p2_compute_session_obeys_attempt_budget_across_pre_send_and_post_send_reply() {
    let engine = Arc::new(Engine::default());
    let (_session, built, _looped) = loopback(factory(), &role(), 2).await;
    // Keep the nested HTTP request pending. Its own clock must not beat the
    // session's paused Tokio timer and turn this into a provider error reply.
    let now: jiff::Timestamp = "2026-12-08T10:00:00Z".parse().expect("ts");
    let inst = configured(
        built,
        engine.clone(),
        "local",
        json!({}),
        Arc::new(sw_compute::ManualClock::new(now)),
    );
    let allocator = inst.allocator.clone().expect("allocator");

    // 1. Pre-send expired AttemptBudget on a compute write MUST refuse as SW_EXTENSION_NOT_RUNNING
    //    (never OutcomeUnknown).
    let expired = sw_kernel_types::AttemptBudget::with_clock(
        now - SignedDuration::from_secs(10),
        SignedDuration::from_secs(5),
        Arc::new(move || now),
    );
    let plan = allocator.plan(create("pre-expired")).expect("plan");
    let pre_err = sw_kernel_types::with_attempt_budget(expired, allocator.apply(&op(40), plan))
        .await
        .expect_err("expired pre-send budget must refuse");
    assert!(
        matches!(pre_err, ProviderError::Refused(ref r) if r.reason == sw_bundle::remote::NOT_RUNNING),
        "pre-send compute write timeout must refuse NOT_RUNNING, got {pre_err:?}"
    );

    assert!(
        engine
            .machines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );

    // 2. Post-send hanging compute write under a 150 ms AttemptBudget MUST return OutcomeUnknown
    //    and capture wait evidence (`stage == "reply"`).
    engine
        .holding
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let write_budget = sw_kernel_types::AttemptBudget::with_clock(
        now,
        SignedDuration::from_millis(150),
        Arc::new(move || now),
    );
    let plan2 = allocator.plan(create("post-hang")).expect("plan");
    let alloc_clone = allocator.clone();
    let write_task = tokio::spawn(sw_kernel_types::with_attempt_budget(
        write_budget.clone(),
        async move { alloc_clone.apply(&op(41), plan2).await },
    ));
    tokio::time::timeout(WAIT, engine.held.notified())
        .await
        .expect("the provider must receive the write");
    for _ in 0..10_000 {
        if write_budget
            .wait_evidence()
            .as_ref()
            .is_some_and(|e| e.stage == "reply")
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    let ev = write_budget
        .wait_evidence()
        .expect("compute reply wait evidence must be recorded");
    assert_eq!(ev.role, "compute");
    assert_eq!(ev.stage, "reply");

    // Bound both sides of the 150 ms budget in virtual time. A missing reply
    // timeout should fail this test without waiting for the engine to return.
    tokio::time::advance(std::time::Duration::from_millis(149)).await;
    tokio::task::yield_now().await;
    assert!(!write_task.is_finished(), "write ended before the deadline");
    let post_err = tokio::time::timeout(std::time::Duration::from_millis(4), write_task)
        .await
        .expect("reply must time out at the attempt deadline")
        .expect("joined")
        .expect_err("hanging compute write must time out");
    assert!(
        matches!(post_err, ProviderError::OutcomeUnknown { operation, .. } if operation == op(41).attempt.operation),
        "post-send compute write timeout must return OutcomeUnknown, got {post_err:?}"
    );
    engine.hold.add_permits(1);
}
