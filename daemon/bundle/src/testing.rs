//! What a kind's tests run its bundle through (`testing` feature): its executable started as
//! a real process with no box, or served in this process over a pipe, each attached to a
//! [`Session`], and [`settled`], which lets the conformance suite poll a process's answers.
//!
//! The suite polls every call with a no-op waker and moves its manual clock while a call
//! waits. A call to a process answers in real time, so [`settled`] wraps each of an
//! instance's futures: a poll waits, on a real waker, until the call answers, or until the
//! test's `held` says a fault holds an exchange, and only then answers that it waits.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sw_compute::{
    AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId, CaptureReceipt,
    CaptureRequest, Captures, ExecChunk, ExecSession, ExecStream, Executor, ExportedCapture,
    Factory, HttpRequest, HttpResponse, ImportedCapture, Instance, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LookupContext, OperationContext, ProcessError, ProviderError,
    ReadinessReading, Ready, RunReply, RunRequest, TransitionReceipt, TransitionRequest, UnixHttp,
};
use sw_kernel_types::{Disposition, EffectFuture};
use tokio::io::BufReader;
use tokio::runtime::Handle;

use crate::frame::{self, Conn, Inbox};
use crate::limit::Limit;
use crate::remote::{Forbidden, Session};
use crate::role::{self, Provider, Role};
use crate::wire::PROTOCOL;

/// The provider role a kind's factory and role write, read back as the daemon reads it.
pub fn provider(factory: &Factory, role: &Role) -> Provider {
    let (manifest, _) = role::manifest(factory, role);
    match Provider::read(&role.bundle, &manifest["provider"], factory.schema.clone()) {
        Ok(provider) => provider,
        Err(error) => panic!("the kind's own role does not read back: {error}"),
    }
}

/// Routes what the process sends to the session, as the module host does.
pub fn route(session: Session, conn: Conn, inbox: Inbox, epoch: u64) {
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): the test support's request router task"
    )]
    tokio::spawn(route_requests(session, conn, inbox, epoch));
}

async fn route_requests(session: Session, conn: Conn, mut inbox: Inbox, epoch: u64) {
    while let Some(request) = inbox.requests.recv().await {
        let id = request.id;
        let method = request.method.clone();
        if !session.serve(epoch, &request) {
            let _ = conn.answer(
                id,
                Err(frame::RpcError {
                    code: frame::METHOD_NOT_FOUND,
                    message: format!("{method} is not served"),
                    data: None,
                }),
            );
        }
    }
    session.detach(epoch);
}

impl Session {
    /// Waits until a process serves, for a test that must not poll [`Session::serving`] on
    /// real time.
    pub async fn served(&self) {
        let _ = self.shared.link.subscribe().wait_for(Option::is_some).await;
    }
}

/// Says hello as the module host does and checks the answer names the role's kind.
async fn hello(conn: &Conn, factory: &Factory) -> Result<String, String> {
    let answer = conn
        .call(
            frame::HELLO,
            json!({"protocol": {"min": frame::MIN_VERSION, "max": frame::VERSION}}),
        )
        .await
        .map_err(|e| format!("hello: {e}"))?;
    if answer["protocol"].as_i64() != Some(PROTOCOL)
        || answer.pointer("/provider/kind").and_then(Value::as_str) != Some(factory.kind.as_str())
    {
        return Err(format!("hello answered {answer}"));
    }
    Ok(answer["bundle"].as_str().unwrap_or_default().to_owned())
}

/// A kind's bundle served in this process over two pipes, as a process would be.
#[derive(Debug)]
pub struct Looped {
    _tasks: tokio::task::JoinSet<()>,
    server: tokio::task::AbortHandle,
    session: Session,
    limit: Arc<Limit>,
    pub epoch: u64,
}

impl Looped {
    /// Serves §factory§ in this process and attaches it to §session§ after hello.
    pub async fn attach(
        session: &Session,
        factory: Factory,
        role: &Role,
        in_flight: usize,
    ) -> Looped {
        let (to_process, from_daemon) = tokio::io::duplex(1 << 20);
        let (to_daemon, from_process) = tokio::io::duplex(1 << 20);
        let served = factory.clone();
        let role = role.clone();
        let mut tasks = tokio::task::JoinSet::new();
        let server = tasks.spawn(async move {
            let _ = crate::serve::serve(served, &role, from_daemon, to_daemon).await;
        });
        let (conn, inbox) = Conn::open(BufReader::new(from_process), to_process);
        let generation = match hello(&conn, &factory).await {
            Ok(generation) => generation,
            Err(error) => panic!("{error}"),
        };
        let limit = Arc::new(Limit::new(in_flight));
        let epoch = match session
            .attach(conn.clone(), limit.clone(), generation, None)
            .await
        {
            Ok(epoch) => epoch,
            Err(error) => panic!("attach: {error}"),
        };
        tasks.spawn(route_requests(session.clone(), conn, inbox, epoch));
        Looped {
            _tasks: tasks,
            server,
            session: session.clone(),
            limit,
            epoch,
        }
    }

    /// How many calls wait for a place in the limit this process was attached with.
    pub fn waiting(&self) -> usize {
        self.limit.waiting()
    }

    /// Ends the served process, as a crash does: what it was doing is dropped unanswered.
    pub fn kill(&self) {
        self.server.abort();
    }
}

impl Drop for Looped {
    fn drop(&mut self) {
        self.session.detach(self.epoch);
    }
}

/// The session of a kind's bundle served in this process, and the kind's factory as the
/// daemon builds instances through it.
pub async fn loopback(
    factory: Factory,
    role: &Role,
    in_flight: usize,
) -> (Session, Factory, Looped) {
    let session = Session::new(provider(&factory, role), Forbidden::default());
    let looped = Looped::attach(&session, factory, role, in_flight).await;
    let built = session.factory();
    (session, built, looped)
}

/// A kind's executable running as a real process with no box, attached to a session.
#[derive(Debug)]
pub struct Spawned {
    child: tokio::process::Child,
    pub conn: Conn,
    pub epoch: u64,
}

impl Spawned {
    /// Starts `executable` and attaches it to `session` after hello and the probe.
    pub async fn start(
        executable: &Path,
        session: &Session,
        factory: &Factory,
        in_flight: usize,
    ) -> Result<Spawned, String> {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(process): the test support starts a provider process"
        )]
        let mut child = tokio::process::Command::new(executable)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("{}: {e}", executable.display()))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err("its pipes were not opened".into());
        };
        let (conn, inbox) = Conn::open(BufReader::new(stdout), stdin);
        let generation = hello(&conn, factory).await?;
        conn.call(frame::PROBE, json!({}))
            .await
            .map_err(|e| format!("the probe: {e}"))?;
        let epoch = session
            .attach(
                conn.clone(),
                Arc::new(Limit::new(in_flight)),
                generation,
                None,
            )
            .await?;
        route(session.clone(), conn.clone(), inbox, epoch);
        Ok(Spawned { child, conn, epoch })
    }

    /// Kills the process, as a crash does.
    pub async fn kill(&mut self) {
        let _ = self.child.kill().await;
    }
}

/// A client for Unix sockets that counts the exchanges its inner client holds: those that
/// did not answer at their first poll, as a fault layer holds one. A test reads it to tell
/// a call a fault holds from one still on its way.
#[derive(Debug)]
pub struct Counting {
    inner: Arc<dyn UnixHttp>,
    holding: Arc<AtomicUsize>,
}

impl Counting {
    pub fn new(inner: Arc<dyn UnixHttp>) -> Arc<Counting> {
        Arc::new(Counting {
            inner,
            holding: Arc::default(),
        })
    }

    /// Whether the inner client holds an exchange now.
    pub fn held(&self) -> bool {
        self.holding.load(Ordering::SeqCst) > 0
    }

    /// The count, for a client that holds exchanges in its own way.
    pub fn holding(&self) -> Arc<AtomicUsize> {
        self.holding.clone()
    }
}

/// One exchange held, counted until it is dropped or answers.
#[derive(Debug)]
pub struct Holding(Arc<AtomicUsize>);

impl Holding {
    pub fn new(count: Arc<AtomicUsize>) -> Holding {
        count.fetch_add(1, Ordering::SeqCst);
        Holding(count)
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl UnixHttp for Counting {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let mut answer = self.inner.request(request);
        if let Poll::Ready(answer) = answer
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return Box::pin(async move { answer });
        }
        let holding = Holding::new(self.holding.clone());
        Box::pin(async move {
            let answer = answer.await;
            drop(holding);
            answer
        })
    }
}

/// Whether a fault holds an exchange now.
pub type Held = Arc<dyn Fn() -> bool + Send + Sync>;

/// A wake on a real waker, which a poll waits for.
#[derive(Default)]
struct Signal {
    woken: Mutex<bool>,
    ready: Condvar,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        *self.woken.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.ready.notify_all();
    }
}

impl Signal {
    fn wait(&self, span: Duration) -> bool {
        let mut woken = self.woken.lock().unwrap_or_else(PoisonError::into_inner);
        if !*woken {
            woken = self
                .ready
                .wait_timeout(woken, span)
                .map(|(guard, _)| guard)
                .unwrap_or_else(|e| e.into_inner().0);
        }
        std::mem::replace(&mut *woken, false)
    }
}

/// How long a call may go unanswered with nothing held before a poll gives up waiting.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long an exchange must stay in flight to count as held by a fault.
const HELD_FOR: Duration = Duration::from_millis(60);

/// `future`, whose poll waits for its answer as [`settled`] says.
fn settle<'a, T: Send + 'a>(
    runtime: Handle,
    held: Held,
    future: EffectFuture<'a, T>,
) -> EffectFuture<'a, T> {
    let mut future = future;
    Box::pin(std::future::poll_fn(move |_| {
        let _entered = runtime.enter();
        let signal = Arc::new(Signal::default());
        let waker = Waker::from(signal.clone());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): settle's overall deadline runs on the host's monotonic clock"
        )]
        let began = Instant::now();
        let mut held_since: Option<Instant> = None;
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
                return Poll::Ready(value);
            }
            if signal.wait(Duration::from_millis(10)) {
                held_since = None;
                continue;
            }
            if held() {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt(time): settle times how long the state is held on the host's monotonic clock"
                )]
                if held_since.get_or_insert_with(Instant::now).elapsed() >= HELD_FOR {
                    return Poll::Pending;
                }
            } else {
                held_since = None;
            }
            if began.elapsed() >= PATIENCE {
                return Poll::Pending;
            }
        }
    }))
}

/// `instance` with every future it answers settled: see the module's page.
pub fn settled(instance: Instance, runtime: Handle, held: Held) -> Instance {
    let wrap = Settled {
        runtime,
        held,
        instance: instance.clone(),
    };
    let wrap = Arc::new(wrap);
    let mut settled = instance.clone();
    settled.inventory = instance
        .inventory
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Inventory>);
    settled.allocator = instance
        .allocator
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Allocator>);
    settled.lifecycle = instance
        .lifecycle
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Lifecycle>);
    settled.executor = instance
        .executor
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Executor>);
    settled.captures = instance
        .captures
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Captures>);
    settled.ready = instance
        .ready
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn Ready>);
    settled.file_transfer = instance
        .file_transfer
        .as_ref()
        .map(|_| wrap.clone() as Arc<dyn sw_compute::FileTransfer>);
    settled.economics = instance.economics.clone();
    settled
}

struct Settled {
    runtime: Handle,
    held: Held,
    instance: Instance,
}

impl Settled {
    fn settle<'a, T: Send + 'a>(&self, future: EffectFuture<'a, T>) -> EffectFuture<'a, T> {
        settle(self.runtime.clone(), self.held.clone(), future)
    }
}

fn missing() -> ! {
    panic!("a settled instance serves only what its instance serves")
}

impl Inventory for Settled {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let Some(inner) = &self.instance.inventory else {
            missing()
        };
        self.settle(inner.observe(query))
    }
}

impl Allocator for Settled {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        let Some(inner) = &self.instance.allocator else {
            missing()
        };
        inner.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let Some(inner) = &self.instance.allocator else {
            missing()
        };
        self.settle(inner.apply(op, plan))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.instance.allocator else {
            missing()
        };
        self.settle(inner.reconcile(at, request))
    }
}

impl Lifecycle for Settled {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let Some(inner) = &self.instance.lifecycle else {
            missing()
        };
        self.settle(inner.transition(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.instance.lifecycle else {
            missing()
        };
        self.settle(inner.reconcile(at, request))
    }

    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let Some(inner) = &self.instance.lifecycle else {
            missing()
        };
        self.settle(inner.adopt(op, resource))
    }
}

/// A command's output stream, each part settled.
struct SettledStream {
    runtime: Handle,
    held: Held,
    inner: Box<dyn ExecStream>,
}

impl ExecStream for SettledStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        settle(self.runtime.clone(), self.held.clone(), self.inner.next())
    }
}

impl Executor for Settled {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let Some(inner) = &self.instance.executor else {
            missing()
        };
        let run = self.settle(inner.run(op, request));
        let (runtime, held) = (self.runtime.clone(), self.held.clone());
        Box::pin(async move {
            Ok(match run.await? {
                RunReply::Ran(session) => RunReply::Ran(ExecSession {
                    stream: Box::new(SettledStream {
                        runtime,
                        held,
                        inner: session.stream,
                    }),
                    control: session.control,
                    attach: session.attach,
                }),
                other => other,
            })
        })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.instance.executor else {
            missing()
        };
        self.settle(inner.reconcile(at, request))
    }
}

impl Captures for Settled {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        inner.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        self.settle(inner.apply(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        self.settle(inner.reconcile(at, request))
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        inner.sealed(capture)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        self.settle(inner.export(op, capture, into))
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let Some(inner) = &self.instance.captures else {
            missing()
        };
        self.settle(inner.import(op, from))
    }
}

impl Ready for Settled {
    fn steps(&self) -> Vec<String> {
        let Some(inner) = &self.instance.ready else {
            missing()
        };
        inner.steps()
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        let Some(inner) = &self.instance.ready else {
            missing()
        };
        self.settle(inner.check(step))
    }
}

impl sw_compute::FileTransfer for Settled {
    fn capabilities(&self) -> sw_compute::TransferCapabilities {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        inner.capabilities()
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: sw_compute::TransferStatRequest,
    ) -> sw_compute::TransferFuture<'a, sw_compute::TransferStatReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.stat_file(op, request))
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: sw_compute::DownloadRangeRequest,
    ) -> sw_compute::TransferFuture<'a, sw_compute::DownloadRangeReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.download_range(op, request))
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: sw_compute::StageWriteRequest,
    ) -> sw_compute::TransferFuture<'a, sw_compute::StageWriteReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.stage_write_range(op, request))
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: sw_compute::CommitStagedRequest,
    ) -> sw_compute::TransferFuture<'a, sw_compute::CommitStagedReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.commit_staged_file(op, request))
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: sw_compute::AbortStagedRequest,
    ) -> sw_compute::TransferFuture<'a, ()> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.abort_staged_file(op, request))
    }
}

/// `factory` whose instances are [`settled`] on `runtime`.
pub fn settled_factory(factory: Factory, runtime: Handle, held: Held) -> Factory {
    let build = factory.build.clone();
    Factory {
        build: Arc::new(move |factory, config, deps| {
            build(factory, config, deps).map(|i| settled(i, runtime.clone(), held.clone()))
        }),
        ..factory
    }
}
