//! The docker kind against this host's real Docker engine, behind `SOMEWHERE_DOCKER_LIVE=1`; the
//! default `cargo test` skips every test here. Each test uses its own instance, whose objects
//! carry the label `dev.fairlycertain.somewhere.instance=forge-docker-test-<part>` and names starting
//! `forge-docker-test-`, and removes every object with its label when it ends, passed or not.
//! Nothing here lists, stops or removes an object without that label.
//!
//! The engine is reached through a copy of `forged`'s Unix-socket client (`daemon/swd/src/
//! http.rs`): the same hyper connection, headers and body limit, blocked on a current-thread
//! runtime so that every answer is ready on the first poll.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod common;

/// The seeded machine's attempt, far from the suite's own, which count up from one at the
/// same instant.
const SEED: u128 = 1 << 64;

use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use common::{Faulting, IMAGE};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationReceipt, AllocationRequest, CaptureId, CaptureRequest, Clock, Deps,
    ExecChunk, Fault, FaultKind, Faults, HttpRequest, HttpResponse, Instance, InstanceConfig,
    InstanceId, InstanceRegistry, InventoryQuery, LifecycleAction, MachineState, ManualClock,
    OperationContext, ProcessError, ProviderError, ProviderKind, Resource, RestoreInto, RunReply,
    RunRequest, Spec, SystemClock, Transfer, TransitionRequest, UnixHttp, reason,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{CapabilityName, Disposition, EffectFuture, OperationId, RestartCount};
use sw_provider_docker::{Engine, Owner};

fn socket() -> std::path::PathBuf {
    sw_provider_docker::default_socket()
}

fn live() -> bool {
    let on = std::env::var("SOMEWHERE_DOCKER_LIVE").as_deref() == Ok("1");
    if !on {
        eprintln!("skipped: set SOMEWHERE_DOCKER_LIVE=1 to run against this host's Docker engine");
    }
    on
}

/// `forged`'s client, as `daemon/swd/src/http.rs` writes it.
async fn exchange(request: &HttpRequest) -> Result<HttpResponse, ProcessError> {
    let failed = |message: String| ProcessError::Io {
        program: request.socket.display().to_string(),
        message: format!("{} {}: {message}", request.method, request.path),
    };
    let stream = tokio::net::UnixStream::connect(&request.socket)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| failed(e.to_string()))?;
    let driver = tokio::spawn(connection);
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str())
        .header(hyper::header::HOST, "localhost");
    for (name, value) in &request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if request.body.is_some() {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let body = Full::new(Bytes::from(request.body.clone().unwrap_or_default()));
    let outgoing = builder.body(body).map_err(|e| failed(e.to_string()))?;
    let result = match sender.send_request(outgoing).await {
        Ok(response) => {
            let status = response.status().as_u16();
            let headers = response
                .headers()
                .iter()
                .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                .collect();
            Limited::new(response.into_body(), request.limit)
                .collect()
                .await
                .map(|body| HttpResponse {
                    status,
                    headers,
                    body: body.to_bytes().to_vec(),
                })
                .map_err(|e| failed(format!("the answer's body: {e}")))
        }
        Err(e) => Err(failed(e.to_string())),
    };
    driver.abort();
    result
}

/// The client, answering every request on its first poll.
#[derive(Debug)]
struct Hyper(tokio::runtime::Runtime);

impl Hyper {
    fn new() -> Arc<Self> {
        Arc::new(Self(
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("a runtime"),
        ))
    }
}

impl UnixHttp for Hyper {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let mut request = request;
        // The transfer through memory, which is enough for a test's small capture: forged's
        // own client streams it, and the live kill gate runs that one.
        let io = |e: std::io::Error| ProcessError::Io {
            program: "live".into(),
            message: e.to_string(),
        };
        if let Transfer::Upload(path) = &request.transfer {
            match std::fs::read(path) {
                Ok(bytes) => request.body = Some(bytes),
                Err(e) => return Box::pin(async move { Err(io(e)) }),
            }
        }
        if let Transfer::Download(_) = &request.transfer {
            request.limit = 1 << 30;
        }
        let limit = Duration::try_from(request.timeout).unwrap_or(Duration::ZERO);
        let mut answer = self.0.block_on(async {
            // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the engine's answer, as the request's own timeout
            match tokio::time::timeout(limit, exchange(&request)).await {
                Ok(answer) => answer,
                Err(_) => Err(ProcessError::Timeout {
                    program: request.socket.display().to_string(),
                    timeout: request.timeout,
                }),
            }
        });
        if let (Transfer::Download(path), Ok(response)) = (&request.transfer, &mut answer)
            && (200..300).contains(&response.status)
        {
            if let Err(e) = std::fs::write(path, &response.body) {
                return Box::pin(async move { Err(io(e)) });
            }
            response.body = Vec::new();
        }
        Box::pin(async move { answer })
    }
}

/// Runs a future on this thread, parking until it is woken.
fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        std::thread::park_timeout(Duration::from_millis(50));
    }
}

/// Removes every container and image carrying the instance's label when dropped, so a failed
/// test leaves nothing behind. It touches nothing else.
struct Sweep {
    instance: String,
    engine: Engine,
}

impl Sweep {
    fn new(instance: &str, http: Arc<dyn UnixHttp>) -> Self {
        assert!(instance.starts_with("forge-docker-test-"));
        let sweep = Self {
            instance: instance.into(),
            engine: Engine::new(http, socket(), Arc::new(SystemClock)),
        };
        let _ = block_on(sweep.engine.known(None));
        sweep.run();
        sweep
    }

    /// What carries the label now: containers by name, images by ID, volumes by name.
    fn left(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let filter =
            json!({"label": [format!("dev.fairlycertain.somewhere.instance={}", self.instance)]})
                .to_string();
        let containers = block_on(self.engine.containers(&filter, None)).expect("a listing");
        let images = block_on(self.engine.images(&filter, None)).expect("a listing");
        let volumes = block_on(self.engine.volumes(&filter, None)).expect("a listing");
        (
            containers.into_iter().flat_map(|c| c.names).collect(),
            images.into_iter().map(|i| i.id).collect(),
            volumes.into_iter().map(|v| v.name).collect(),
        )
    }

    fn run(&self) {
        let filter =
            json!({"label": [format!("dev.fairlycertain.somewhere.instance={}", self.instance)]})
                .to_string();
        for c in block_on(self.engine.containers(&filter, None)).unwrap_or_default() {
            if c.labels.get("dev.fairlycertain.somewhere.instance") == Some(&self.instance)
                && c.names.iter().all(|n| n.starts_with("/forge-docker-test-"))
            {
                let _ = block_on(self.engine.remove(&c.id, true, None));
            }
        }
        for i in block_on(self.engine.images(&filter, None)).unwrap_or_default() {
            if i.labels.get("dev.fairlycertain.somewhere.instance") == Some(&self.instance) {
                let _ = block_on(self.engine.remove_image(&i.id, None));
            }
        }
        // The fence's owner records and revocations (F58).
        for v in block_on(self.engine.volumes(&filter, None)).unwrap_or_default() {
            if v.labels.get("dev.fairlycertain.somewhere.instance") == Some(&self.instance)
                && v.name.starts_with("forge-docker-test-")
            {
                let _ = block_on(self.engine.remove_volume(&v.name, None));
            }
        }
    }
}

impl Drop for Sweep {
    fn drop(&mut self) {
        self.run();
    }
}

fn config(prefix: &str) -> Value {
    json!({
        "image": IMAGE,
        "prefix": prefix,
        "command": ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"],
        "max_memory_mib": 4096,
        "stop_grace_seconds": 5,
    })
}

fn instance_config(id: &str, configuration: Value) -> InstanceConfig {
    InstanceConfig {
        id: InstanceId::new(id).expect("an ID"),
        kind: ProviderKind::new("docker").expect("a kind"),
        configuration,
    }
}

fn instance(
    id: &str,
    http: Arc<dyn UnixHttp>,
    clock: Arc<dyn Clock>,
    configuration: Value,
) -> Instance {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_docker::factory().expect("the factory"))
        .expect("registered");
    registry
        .configure(
            &instance_config(id, configuration),
            &Deps {
                clock,
                process: None,
                http: Some(http),
                secrets: None,
            },
        )
        .expect("configured")
        .clone()
}

fn context(seed: u128) -> OperationContext {
    as_daemon(seed, sw_kernel_types::DaemonIdentity::alone(daemon(1)))
}

/// A daemon identity by its number.
fn daemon(n: u128) -> sw_kernel_types::DaemonId {
    sw_kernel_types::DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, n)
}

/// An attempt of the daemon `identity`.
fn as_daemon(seed: u128, identity: sw_kernel_types::DaemonIdentity) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, seed),
            RestartCount::ZERO,
            1,
        ),
        identity,
        CapabilityName::new("machine.create.v1").expect("a name"),
        None,
    )
}

fn transition(name: &str, action: LifecycleAction) -> TransitionRequest {
    TransitionRequest {
        resource: name.into(),
        action,
        generation: None,
        force: false,
    }
}

fn capture(name: &str) -> CaptureRequest {
    CaptureRequest::Capture {
        resource: name.into(),
        generation: None,
    }
}

/// Pauses the container `container` on the engine, as a person's `docker pause` does: the
/// kind neither starts nor stops it until it is unpaused.
fn pause(http: &Arc<Hyper>, container: &str) {
    let sock = socket();
    let engine = Engine::new(http.clone(), sock.clone(), Arc::new(SystemClock));
    let _ = block_on(engine.known(None)).expect("engine version");
    let api = engine.api_version();
    let answer = block_on(http.request(HttpRequest {
        socket: sock,
        method: "POST".into(),
        path: format!("/v{api}/containers/{container}/pause"),
        headers: Vec::new(),
        body: None,
        timeout: jiff::SignedDuration::from_secs(30),
        limit: 1 << 20,
        transfer: Transfer::InMemory,
    }))
    .expect("an answer");
    assert_eq!(answer.status, 204, "paused {container}");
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

/// Makes `name` through the allocator under the attempt `op`, left stopped.
fn allocate(
    instance: &Instance,
    op: &OperationContext,
    name: &str,
) -> Result<AllocationReceipt, ProviderError> {
    let allocator = instance.allocator.clone().expect("an allocator");
    let plan = allocator.plan(create(name))?;
    block_on(allocator.apply(op, plan))
}

/// Makes `name` and starts it, as the machines family's create does with its machine stage
/// and its start, each under its own attempt from `seed`.
fn made(instance: &Instance, seed: u128, name: &str) -> Resource {
    allocate(instance, &context(seed), name).expect("made");
    block_on(
        instance
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(
                &context(seed + (1 << 32)),
                transition(name, LifecycleAction::Start),
            ),
    )
    .expect("started")
    .resource
}

/// Deletes `name` through the allocator at the Generation the inventory lists, stopping it
/// first when it runs, as the machines family's delete with force does.
fn delete(instance: &Instance, seed: u128, name: &str) -> Result<AllocationReceipt, ProviderError> {
    let listed = |instance: &Instance| {
        block_on(
            instance
                .inventory
                .as_ref()
                .expect("an inventory")
                .observe(InventoryQuery::default()),
        )
        .expect("a page")
        .find(name)
        .cloned()
        .expect("listed")
    };
    if listed(instance).state == MachineState::Running {
        block_on(
            instance
                .lifecycle
                .as_ref()
                .expect("a lifecycle")
                .transition(
                    &context(seed + (1 << 32)),
                    transition(name, LifecycleAction::Stop),
                ),
        )?;
    }
    let r = listed(instance);
    let allocator = instance.allocator.clone().expect("an allocator");
    let plan = allocator.plan(AllocationRequest::Delete {
        id: r.id,
        generation: r.generation,
    })?;
    block_on(allocator.apply(&context(seed), plan))
}

fn drain(mut session: sw_compute::ExecSession) -> Vec<ExecChunk> {
    let mut chunks = Vec::new();
    while let Some(chunk) = block_on(session.stream.next()) {
        chunks.push(chunk.expect("a chunk"));
    }
    chunks
}

/// The session of a command that ran.
fn ran(reply: RunReply) -> sw_compute::ExecSession {
    match reply {
        RunReply::Ran(session) => session,
        RunReply::NotRunning { state } => panic!("the machine is {state}"),
    }
}

fn exec(instance: &Instance, seed: u128, name: &str, argv: &[&str]) -> Vec<ExecChunk> {
    drain(ran(block_on(
        instance.executor.as_ref().expect("an executor").run(
            &context(seed),
            RunRequest::home(name, argv.iter().copied(), SignedDuration::from_secs(60)),
        ),
    )
    .expect("ran")))
}

/// The provider conformance suite against the real engine, with the fault layer at the socket,
/// a seeded machine and a paused one, which takes neither a start nor a stop, so no part is
/// skipped.
#[test]
fn the_conformance_suite_passes_every_part_live() {
    if !live() {
        return;
    }
    const ID: &str = "forge-docker-test-conformance";
    const PREFIX: &str = "forge-docker-test-conformance-";
    let hyper = Hyper::new();
    let sweep = Sweep::new(ID, hyper.clone());
    let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
    let layer = Faulting::new(hyper.clone(), PREFIX);
    let seeder = instance(ID, layer.clone(), clock.clone(), config(PREFIX));
    let allocator = seeder.allocator.clone().expect("an allocator");
    let plan = allocator
        .plan(AllocationRequest::Create {
            name: Some("seed".into()),
            spec: Spec::default(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        })
        .expect("a plan");
    block_on(allocator.apply(&context(SEED), plan)).expect("seeded");
    made(&seeder, SEED + 1, "paused");
    pause(&hyper, &format!("{PREFIX}paused"));
    let mut factory = sw_provider_docker::factory().expect("the factory");
    let build = factory.build.clone();
    let faults: Arc<dyn Faults> = layer.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        instance.faults = Some(faults.clone());
        Ok(instance)
    });
    let mut harness = Harness::new(InstanceId::new(ID).expect("an ID"), clock.clone());
    harness.configuration = config(PREFIX);
    harness.seeded = Some("seed".into());
    harness.deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(layer.clone()),
        secrets: None,
    };
    // Two real host directories, which the engine binds into the line's containers.
    let channels = [channel_directory(), channel_directory()];
    harness.channels = Some([
        channels[0].path().display().to_string(),
        channels[1].path().display().to_string(),
    ]);
    let report = conformance::run(factory, harness).expect("the suite runs");
    eprintln!("the conformance report, live against the Docker engine:");
    for line in &report.lines {
        for (part, outcome) in &line.parts {
            eprintln!("  {}: {part}: {outcome:?}", line.line);
        }
    }
    eprint!("{report}");
    let skipped: Vec<String> = report
        .lines
        .iter()
        .flat_map(|l| l.parts.iter().map(move |(p, o)| (l.line, p, o)))
        // The killed-mid-call line kills a process, which only forge provider conform
        // hosts, and the kind names no credential: those parts are excused here (K3).
        .filter(|(l, _, o)| {
            !matches!(
                (*l, *o),
                (Line::KilledMidCall, Outcome::Skipped(_))
                    | (Line::CredentialsExpired, Outcome::NotDeclared(_))
                    | (Line::PreviewAccess, Outcome::NotDeclared(_))
                    | (Line::ServerTtlCeiling, Outcome::NotDeclared(_))
                    | (Line::AccountScopePrivacy, Outcome::NotDeclared(_))
            )
        })
        .filter(|(_, _, o)| **o != Outcome::Passed)
        .map(|(l, p, o)| format!("{l}: {p}: {o:?}"))
        .collect();
    assert!(skipped.is_empty(), "parts not passed: {skipped:#?}");
    let (mut containers, _, _) = sweep.left();
    containers.sort();
    assert_eq!(
        containers,
        [format!("/{PREFIX}paused"), format!("/{PREFIX}seed")],
        "the suite left only the seeded machines"
    );
    drop(sweep);
}

/// The daemon's side of `deps.http` over the live engine: the fault layer's answer, which is
/// ready at its first poll or held for ever, made on a blocking thread, since the live
/// client blocks on a runtime of its own.
#[derive(Debug)]
struct Offload(Arc<Faulting>, Arc<std::sync::atomic::AtomicUsize>);

impl UnixHttp for Offload {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let layer = self.0.clone();
        let holding = self.1.clone();
        Box::pin(async move {
            let answered = tokio::task::spawn_blocking(move || {
                let mut answer = layer.request(request);
                let waker = Waker::noop();
                match answer.as_mut().poll(&mut Context::from_waker(waker)) {
                    Poll::Ready(answer) => Some(answer),
                    Poll::Pending => None,
                }
            })
            .await;
            match answered {
                Ok(Some(answer)) => answer,
                // A fault holds the request: it never answers, and counts as held until dropped.
                Ok(None) => {
                    let _held = sw_bundle::testing::Holding::new(holding);
                    std::future::pending().await
                }
                Err(e) => Err(ProcessError::Io {
                    program: "live".into(),
                    message: e.to_string(),
                }),
            }
        })
    }
}

/// The provider conformance suite against the real engine through `sw-kind-docker` run as
/// a real process: every exchange the process asks for, the daemon's side makes, with the
/// fault layer at it, and no part is skipped.
#[test]
fn the_conformance_suite_passes_every_part_live_through_the_process() {
    if !live() {
        return;
    }
    const ID: &str = "forge-docker-test-process";
    const PREFIX: &str = "forge-docker-test-process-";
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let hyper = Hyper::new();
    let sweep = Sweep::new(ID, hyper.clone());
    let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
    let layer = Faulting::new(hyper.clone(), PREFIX);
    let seeder = instance(ID, layer.clone(), clock.clone(), config(PREFIX));
    let allocator = seeder.allocator.clone().expect("an allocator");
    let plan = allocator
        .plan(AllocationRequest::Create {
            name: Some("seed".into()),
            spec: Spec::default(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        })
        .expect("a plan");
    block_on(allocator.apply(&context(SEED), plan)).expect("seeded");
    made(&seeder, SEED + 1, "paused");
    pause(&hyper, &format!("{PREFIX}paused"));
    let factory = sw_provider_docker::factory().expect("the factory");
    let session = sw_bundle::Session::new(
        sw_bundle::testing::provider(
            &factory,
            &sw_sdk::manifest::role::<sw_provider_docker::Docker>(&sw_provider_docker::package()),
        ),
        sw_bundle::Forbidden::default(),
    );
    let mut process = runtime
        .block_on(sw_bundle::testing::Spawned::start(
            std::path::Path::new(env!("CARGO_BIN_EXE_sw-kind-docker")),
            &session,
            &factory,
            16,
        ))
        .expect("the bundle's process starts");
    let holding = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let offload: Arc<dyn UnixHttp> = Arc::new(Offload(layer.clone(), holding.clone()));
    let held = holding.clone();
    let mut remote = sw_bundle::testing::settled_factory(
        session.factory(),
        runtime.handle().clone(),
        Arc::new(move || held.load(std::sync::atomic::Ordering::SeqCst) > 0),
    );
    let build = remote.build.clone();
    let faults: Arc<dyn Faults> = layer.clone();
    let preview_handle = runtime.handle().clone();
    remote.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        instance.faults = Some(faults.clone());
        let handle = preview_handle.clone();
        instance.preview = instance.preview.map(|inner| {
            struct SettledPreview(tokio::runtime::Handle, Arc<dyn sw_compute::Preview>);
            impl sw_compute::Preview for SettledPreview {
                fn resolve<'a>(
                    &'a self,
                    machine: &'a str,
                    port: u16,
                ) -> sw_kernel_types::EffectFuture<
                    'a,
                    Result<sw_compute::PreviewAccess, sw_compute::ProviderError>,
                > {
                    let handle = self.0.clone();
                    let inner = self.1.clone();
                    let machine = machine.to_owned();
                    Box::pin(async move { handle.block_on(inner.resolve(&machine, port)) })
                }
            }
            Arc::new(SettledPreview(handle, inner)) as Arc<dyn sw_compute::Preview>
        });
        Ok(instance)
    });
    let mut harness = Harness::new(InstanceId::new(ID).expect("an ID"), clock.clone());
    harness.configuration = config(PREFIX);
    harness.seeded = Some("seed".into());
    harness.deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(offload),
        secrets: None,
    };
    let channels = [channel_directory(), channel_directory()];
    harness.channels = Some([
        channels[0].path().display().to_string(),
        channels[1].path().display().to_string(),
    ]);
    let report = conformance::run(remote, harness).expect("the suite runs");
    eprint!("{report}");
    let parts: usize = report.lines.iter().map(|l| l.parts.len()).sum();
    let skipped: Vec<String> = report
        .lines
        .iter()
        .flat_map(|l| l.parts.iter().map(move |(p, o)| (l.line, p, o)))
        // The killed-mid-call line kills a process, which only forge provider conform
        // hosts, and the kind names no credential: those parts are excused here (K3).
        .filter(|(l, _, o)| {
            !matches!(
                (*l, *o),
                (Line::KilledMidCall, Outcome::Skipped(_))
                    | (Line::CredentialsExpired, Outcome::NotDeclared(_))
                    | (Line::PreviewAccess, Outcome::NotDeclared(_))
                    | (Line::ServerTtlCeiling, Outcome::NotDeclared(_))
                    | (Line::AccountScopePrivacy, Outcome::NotDeclared(_))
            )
        })
        .filter(|(_, _, o)| **o != Outcome::Passed)
        .map(|(l, p, o)| format!("{l}: {p}: {o:?}"))
        .collect();
    assert!(skipped.is_empty(), "parts not passed: {skipped:#?}");
    eprintln!(
        "{} lines, {parts} parts, every one passed live through the process",
        report.lines.len()
    );
    runtime.block_on(process.kill());
    let (mut containers, _, _) = sweep.left();
    containers.sort();
    assert_eq!(
        containers,
        [format!("/{PREFIX}paused"), format!("/{PREFIX}seed")],
        "the suite left only the seeded machines"
    );
    drop(sweep);
}

/// Create, capture, export, delete and restore against the real engine: a capture of a
/// stopped machine leaves the engine as a tarball, the machine and the capture image are both
/// removed, the tarball is loaded back, and a new machine restored from it reads what the
/// first one wrote. A create, a start and a capture whose answers are lost are each found by
/// an instance that remembers nothing.
#[test]
fn a_capture_is_taken_exported_and_restored_live_and_lost_answers_are_found() {
    if !live() {
        return;
    }
    const ID: &str = "forge-docker-test-restore";
    const PREFIX: &str = "forge-docker-test-restore-";
    let hyper = Hyper::new();
    let sweep = Sweep::new(ID, hyper.clone());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let layer = Faulting::new(hyper.clone(), PREFIX);
    let first = instance(ID, layer.clone(), clock.clone(), config(PREFIX));

    // A create whose answer is lost is an unknown outcome. An instance that remembers nothing
    // finds the container by the attempt's label, stopped as a create leaves it, and the same
    // attempt asked again answers it and makes nothing more.
    let op = context(1);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::CREATE).on("source"));
    let lost = allocate(&first, &op, "source");
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let second = instance(ID, layer.clone(), clock.clone(), config(PREFIX));
    let allocator = second.allocator.clone().expect("an allocator");
    let found = block_on(allocator.reconcile(&op.lookup(), &create("source"))).expect("a lookup");
    assert!(
        matches!(&found, Disposition::Completed { outcome, .. }
            if sw_compute::resource_of(outcome).is_some_and(|r| r.state == MachineState::Stopped)),
        "{found:?}"
    );
    let absent =
        block_on(allocator.reconcile(&context(2).lookup(), &create("source"))).expect("a lookup");
    assert!(matches!(absent, Disposition::Absent { .. }), "{absent:?}");
    let again = allocate(&second, &op, "source").expect("answered");
    assert!(again.repeated);
    // A start whose answer is lost is an unknown outcome too, which the lookup resolves.
    allocate(&first, &context(20), "unanswered").expect("made");
    let started = context(21);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::START).on("unanswered"));
    let lost = block_on(
        first
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(&started, transition("unanswered", LifecycleAction::Start)),
    );
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let looked = block_on(second.lifecycle.as_ref().expect("a lifecycle").reconcile(
        &started.lookup(),
        &transition("unanswered", LifecycleAction::Start),
    ))
    .expect("a lookup");
    assert!(
        matches!(looked, Disposition::Completed { .. }),
        "{looked:?}"
    );
    delete(&second, 22, "unanswered").expect("deleted");
    assert_eq!(
        layer.effects(&Action::CREATE),
        Some(2),
        "one container under each of the two attempts"
    );
    block_on(
        second
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(&context(23), transition("source", LifecycleAction::Start)),
    )
    .expect("started");

    assert_eq!(
        exec(
            &second,
            3,
            "source",
            &["sh", "-c", "echo forge-restored > /forge-marker"]
        ),
        [ExecChunk::Exit(0)]
    );
    let lifecycle = second.lifecycle.clone().expect("a lifecycle");
    let refused = block_on(
        second
            .captures
            .as_ref()
            .expect("the capture verbs")
            .apply(&context(4), capture("source")),
    )
    .expect_err("a running machine is not captured");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    block_on(lifecycle.transition(&context(5), transition("source", LifecycleAction::Stop)))
        .expect("stopped");

    let capture_op = context(6);
    layer.inject(Fault::once(FaultKind::LoseAnswer, Action::CHECKPOINT).on("source"));
    let lost = block_on(
        second
            .captures
            .as_ref()
            .expect("the capture verbs")
            .apply(&capture_op, capture("source")),
    );
    assert!(
        matches!(lost, Err(ProviderError::OutcomeUnknown { .. })),
        "{lost:?}"
    );
    let third = instance(ID, layer.clone(), clock.clone(), config(PREFIX));
    let captures = third.captures.clone().expect("the capture verbs");
    let found =
        block_on(captures.reconcile(&capture_op.lookup(), &capture("source"))).expect("a lookup");
    let Disposition::Completed { outcome, .. } = found else {
        panic!("the lost capture reads {found:?}");
    };
    let sealed = outcome.native["capture"].clone();
    eprintln!("the capture the seal would hold: {sealed}");
    let image = sealed["image"].as_str().expect("an image").to_owned();
    let again = block_on(captures.apply(&capture_op, capture("source"))).expect("repeated");
    assert!(again.repeated);
    assert_eq!(again.capture.0, image);
    assert_eq!(
        layer.effects(&Action::CHECKPOINT),
        Some(1),
        "one commit under one attempt"
    );

    let dir = tempfile::tempdir().expect("a directory");
    let tarball = dir.path().join("capture.tar");
    block_on(captures.export(&context(11), &sealed, &tarball)).expect("exported");
    eprintln!(
        "the capture left the engine as {} bytes",
        std::fs::metadata(&tarball).expect("the file").len()
    );
    delete(&third, 7, "source").expect("deleted");
    let engine = Engine::new(hyper.clone(), socket(), clock.clone());
    block_on(engine.known(None)).expect("engine version");
    block_on(engine.remove_image(&image, None)).expect("the capture image removed");
    assert!(
        block_on(engine.image(&image, None))
            .expect("read")
            .is_none()
    );
    assert!(
        block_on(
            third
                .inventory
                .as_ref()
                .expect("an inventory")
                .observe(InventoryQuery::default())
        )
        .expect("read")
        .find("source")
        .is_none()
    );

    let loaded = block_on(captures.import(&context(12), &tarball)).expect("imported");
    assert_eq!(loaded.from, image, "the capture comes back under its ID");
    let restore = CaptureRequest::Restore {
        capture: CaptureId(image.clone()),
        into: RestoreInto::new_machine("restored".into(), Spec::default()),
    };
    let restored = block_on(captures.apply(&context(8), restore)).expect("restored");
    assert_eq!(restored.resource.state, MachineState::Stopped);
    block_on(
        third
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(&context(13), transition("restored", LifecycleAction::Start)),
    )
    .expect("started");
    assert_eq!(
        exec(&third, 9, "restored", &["cat", "/forge-marker"]),
        [
            ExecChunk::Stdout(b"forge-restored\n".to_vec()),
            ExecChunk::Exit(0)
        ]
    );
    let page = block_on(
        third
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert_eq!(
        page.resources
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>(),
        ["restored"]
    );
    delete(&third, 10, "restored").expect("deleted");
    block_on(engine.remove_image(&image, None)).expect("the capture image removed");
    assert_eq!(
        sweep.left(),
        (Vec::new(), Vec::new(), Vec::new()),
        "the test removed what it made"
    );
    drop(sweep);
}

/// A command's output and status through the engine's exec, in the directory it names under
/// the home. The kind keeps no memory of runs (F147): the same attempt asked again runs the
/// command again, its lookup answers unknown, and a stopped machine answers that it is not
/// running.
#[test]
fn a_command_answers_its_exit_and_runs_only_in_a_running_machine_live() {
    if !live() {
        return;
    }
    const ID: &str = "forge-docker-test-exec";
    const PREFIX: &str = "forge-docker-test-exec-";
    let hyper = Hyper::new();
    let sweep = Sweep::new(ID, hyper.clone());
    let layer = Faulting::new(hyper.clone(), PREFIX);
    let instance = instance(ID, layer.clone(), Arc::new(SystemClock), config(PREFIX));
    made(&instance, 1, "m");
    let executor = instance.executor.clone().expect("an executor");
    let op = context(2);
    let request = || {
        RunRequest::home(
            "m",
            ["sh", "-c", "echo out; echo err >&2; pwd; exit 3"],
            SignedDuration::from_secs(60),
        )
    };
    // The engine interleaves the two streams as the command writes them, and differently
    // from one run to the next, so each stream is read on its own; the status always comes
    // last.
    let streams = |chunks: &[ExecChunk]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        for chunk in chunks {
            match chunk {
                ExecChunk::Stdout(bytes) => out.extend_from_slice(bytes),
                ExecChunk::Stderr(bytes) => err.extend_from_slice(bytes),
                ExecChunk::Truncated | ExecChunk::Exit(_) => {}
            }
        }
        (out, err, chunks.last().cloned())
    };
    let first = streams(&drain(ran(
        block_on(executor.run(&op, request())).expect("ran")
    )));
    assert_eq!(
        first,
        (
            b"out\n/root\n".to_vec(),
            b"err\n".to_vec(),
            Some(ExecChunk::Exit(3))
        ),
        "the image runs as root, so the home is /root"
    );
    let read = block_on(executor.reconcile(&op.lookup(), &request())).expect("a lookup");
    assert!(matches!(read, Disposition::Unknown { .. }), "{read:?}");
    let execs = |layer: &Faulting| {
        layer
            .writes()
            .iter()
            .filter(|w| w.path.ends_with("/exec"))
            .count()
    };
    assert_eq!(execs(&layer), 1, "a lookup runs nothing");
    let again = streams(&drain(ran(
        block_on(executor.run(&op, request())).expect("ran")
    )));
    assert_eq!(again, first);
    assert_eq!(execs(&layer), 2, "asked again, the command runs again");
    let missing = exec(&instance, 3, "m", &["no-such-command"]);
    assert_eq!(missing.last(), Some(&ExecChunk::Exit(127)), "{missing:?}");
    block_on(
        instance
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(&context(4), transition("m", LifecycleAction::Stop)),
    )
    .expect("stopped");
    let stopped = block_on(executor.run(&context(5), request())).expect("answered");
    assert!(
        matches!(
            stopped,
            RunReply::NotRunning {
                state: MachineState::Stopped
            }
        ),
        "{stopped:?}"
    );
    assert_eq!(execs(&layer), 3, "nothing ran in a stopped machine");
    drop(sweep);
}

/// The hard safety rule against the real engine. An instance whose prefix is that of the
/// other people's containers on this host lists none of them, read only. A container this
/// test made for another instance, under this instance's prefix, is never listed and every
/// write naming it is refused before any call that could change it.
#[test]
fn a_container_the_instance_does_not_own_is_invisible_and_never_touched_live() {
    if !live() {
        return;
    }
    let hyper = Hyper::new();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut lookalike = config("withcontext-");
    lookalike["image"] = json!(IMAGE);
    let layer = Faulting::new(hyper.clone(), "withcontext-");
    let reader = instance(
        "forge-docker-test-lookalike",
        layer.clone(),
        clock.clone(),
        lookalike,
    );
    let page = block_on(
        reader
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert!(page.complete() && page.resources.is_empty(), "{page:?}");
    assert!(layer.writes().is_empty(), "the read wrote nothing");

    const OTHER: &str = "forge-docker-test-other";
    const MINE: &str = "forge-docker-test-mine";
    const PREFIX: &str = "forge-docker-test-shared-";
    let other_sweep = Sweep::new(OTHER, hyper.clone());
    let mine_sweep = Sweep::new(MINE, hyper.clone());
    let other = instance(OTHER, hyper.clone(), clock.clone(), config(PREFIX));
    made(&other, 1, "neighbour");
    let layer = Faulting::new(hyper.clone(), PREFIX);
    let mine = instance(MINE, layer.clone(), clock.clone(), config(PREFIX));
    let page = block_on(
        mine.inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert!(page.complete() && page.resources.is_empty(), "{page:?}");
    for action in LifecycleAction::ALL {
        let refused = block_on(
            mine.lifecycle
                .as_ref()
                .expect("a lifecycle")
                .transition(&context(2), transition("neighbour", action)),
        )
        .expect_err("refused");
        assert_eq!(
            refused.reason(),
            reason::SW_PROVIDER_TARGET_ABSENT,
            "{action}"
        );
    }
    let refused = block_on(
        mine.captures
            .as_ref()
            .expect("the capture verbs")
            .apply(&context(2), capture("neighbour")),
    )
    .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
    let allocator = mine.allocator.clone().expect("an allocator");
    let plan = allocator
        .plan(AllocationRequest::Delete {
            id: sw_provider_docker::resource_id("neighbour"),
            generation: sw_compute::ResourceGeneration(0),
        })
        .expect("a plan");
    let refused = block_on(allocator.apply(&context(3), plan)).expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
    let refused = block_on(mine.executor.as_ref().expect("an executor").run(
        &context(4),
        RunRequest::home("neighbour", ["true"], SignedDuration::from_secs(60)),
    ))
    .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
    let held = allocate(&mine, &context(5), "neighbour").expect_err("the name is held");
    assert_eq!(held.reason(), reason::SW_PROVIDER_RESOURCE_EXISTS);
    assert!(
        layer.writes().is_empty(),
        "no write was sent: {:?}",
        layer.writes()
    );
    let still = block_on(
        other
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert_eq!(
        still.find("neighbour").map(|r| r.state.clone()),
        Some(MachineState::Running)
    );
    let owner = Owner::new(MINE, Some(PREFIX)).expect("an owner");
    assert_eq!(
        owner.container("neighbour"),
        "forge-docker-test-shared-neighbour"
    );
    drop(mine_sweep);
    drop(other_sweep);
}

/// The fence by owner on the real engine (F58, unit L2): a second daemon is refused the
/// maker's machine with nothing changed, adopts it through an owner record volume, and the
/// maker is refused from then on. A restored daemon's first write revokes the original in a
/// volume, and the original is refused. Every volume is the instance's and is removed.
#[test]
fn the_fence_by_owner_holds_on_the_live_engine() {
    if !live() {
        return;
    }
    const ID: &str = "forge-docker-test-fence";
    const PREFIX: &str = "forge-docker-test-fence-";
    let hyper = Hyper::new();
    let sweep = Sweep::new(ID, hyper.clone());
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let instance = instance(ID, hyper.clone(), clock, config(PREFIX));
    let lifecycle = instance.lifecycle.clone().expect("a lifecycle");
    made(&instance, 1, "held");
    let second = sw_kernel_types::DaemonIdentity::alone(daemon(2));
    let refused = block_on(lifecycle.transition(
        &as_daemon(2, second.clone()),
        transition("held", LifecycleAction::Stop),
    ))
    .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);
    block_on(lifecycle.adopt(&as_daemon(3, second.clone()), "held")).expect("adopted");
    let (_, _, volumes) = sweep.left();
    assert_eq!(volumes.len(), 1, "one owner record: {volumes:?}");
    block_on(lifecycle.transition(
        &as_daemon(4, second),
        transition("held", LifecycleAction::Stop),
    ))
    .expect("the adopter stops it");
    let refused =
        block_on(lifecycle.transition(&context(5), transition("held", LifecycleAction::Start)))
            .expect_err("the maker is refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_CONFLICT);

    made(&instance, 6, "mine");
    let restored = sw_kernel_types::DaemonIdentity {
        id: daemon(7),
        earlier: vec![daemon(1)],
    };
    block_on(lifecycle.transition(
        &as_daemon(7, restored),
        transition("mine", LifecycleAction::Stop),
    ))
    .expect("the restored daemon writes");
    let refused =
        block_on(lifecycle.transition(&context(8), transition("mine", LifecycleAction::Start)))
            .expect_err("the original is revoked");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_OWNER_REVOKED);
    let (_, _, volumes) = sweep.left();
    assert!(
        volumes
            .iter()
            .any(|v| v == &format!("{PREFIX}revoked.{}", daemon(1))),
        "{volumes:?}"
    );
    drop(sweep);
    let after = Sweep::new(ID, hyper);
    assert_eq!(
        after.left(),
        (Vec::new(), Vec::new(), Vec::new()),
        "nothing left"
    );
}

/// Pure read-only check against the host's live Docker engine: discovers the default socket,
/// negotiates the API version (including Docker 29.10+ API 1.57+ -> /v1.56), checks readiness,
/// and observes an empty inventory for an unused prefix with zero writes.
#[test]
fn the_live_engine_negotiates_api_version_and_reads_inventory_read_only() {
    if !live() {
        return;
    }
    let hyper = Hyper::new();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let sock = socket();
    let engine = Engine::new(hyper.clone(), sock.clone(), clock.clone());
    let version = block_on(engine.known(None)).expect("live engine version negotiated");
    eprintln!(
        "live Docker {} at {}: ApiVersion={}, MinAPIVersion={}, negotiated={}",
        version.version,
        sock.display(),
        version.api_version,
        version.min_api_version,
        engine.api_version()
    );
    let layer = Faulting::new(hyper, "forge-docker-readonly-probe-");
    let inst = instance(
        "forge-docker-readonly-probe",
        layer.clone(),
        clock,
        config("forge-docker-readonly-probe-"),
    );
    let reading = block_on(
        inst.ready
            .as_ref()
            .expect("a checklist")
            .check("docker-engine"),
    )
    .expect("readiness");
    assert!(reading.holds, "docker-engine readiness: {reading:?}");
    let page = block_on(
        inst.inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("inventory");
    assert!(page.complete() && page.resources.is_empty(), "{page:?}");
    assert!(layer.writes().is_empty(), "read-only check wrote nothing");
}

/// A host directory the engine can bind as a machine's broker channel, removed when dropped.
fn channel_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("fc")
        .tempdir()
        .expect("a channel directory")
}
