//! The host side of the matrix: fixtures started as the module host starts a bundle (its
//! signature gate, then `Standalone::start`'s pinned copy, box, hello and probe), the pack's
//! own frames routed back to the test, and one client per transport that calls the surface
//! the way the daemon does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sw_bundle::code_role::DynCodeHost;
use sw_bundle::frame::{self, Conn};
use sw_bundle::ingress_role::DynIngressProvider;
use sw_bundle::limit::{Calls, Limit};
use sw_bundle::registry_role::DynArtifactRegistry;
use sw_bundle::ticket_role::DynTicketSource;
use sw_bundle::{
    Forbidden, RemoteArtifactRegistry, RemoteCodeHost, RemoteIngressProvider, RemoteTicketSource,
    RoleSession, RoleSessionOptions, Session,
};
use sw_compute::{
    Clock, Deps, Instance, InstanceConfig, InstanceId, InstanceRegistry, Inventory, InventoryQuery,
    SystemClock,
};
use sw_conformance::bundle_matrix::{BundleSurface, Transport};
use sw_extensions::confine::Confine;
use sw_extensions::host::Standalone;
use sw_extensions::installed::{Installed, Trust};
use tokio::sync::{Mutex, mpsc};

use super::fixture::{self, Staged};

/// The host's directories for one test: bundles, private working directories, and the box.
pub(crate) struct Env {
    pub(crate) root: tempfile::TempDir,
    pub(crate) config: PathBuf,
    pub(crate) confine: Confine,
    pub(crate) kill: sw_extensions::KillGroup,
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("root", &self.root.path())
            .finish()
    }
}

fn kill_group(group: u32) {
    if let Some(pid) = i32::try_from(group)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

impl Env {
    pub(crate) fn new() -> Env {
        let root = tempfile::tempdir().expect("tempdir");
        let state = root.path().join("state");
        let config = root.path().join("config");
        for d in [&state, &config, &root.path().join("bundles")] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        let confine = Confine {
            state: state.clone(),
            socket: state.join("sw-api.sock"),
            config: config.clone(),
            runtime: None,
            sockets: Vec::new(),
        };
        Env {
            root,
            config,
            confine,
            kill: Arc::new(kill_group),
        }
    }

    pub(crate) fn bundles(&self) -> PathBuf {
        self.root.path().join("bundles")
    }

    /// A fresh private working directory for one process.
    pub(crate) fn work(&self, name: &str) -> PathBuf {
        let dir = self.root.path().join("work").join(name);
        std::fs::create_dir_all(&dir).expect("work dir");
        dir
    }
}

/// What the pack reported on its own pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Event {
    Env(Vec<String>),
    Received { context: Option<String> },
}

/// A started fixture process.
#[derive(Debug)]
pub(crate) struct Running {
    pub(crate) process: Arc<Standalone>,
    pub(crate) generation: String,
    pub(crate) work: PathBuf,
    events: Mutex<mpsc::UnboundedReceiver<Event>>,
}

impl Running {
    /// The next frame the pack reported, waiting at most `limit` for it.
    pub(crate) async fn event(&self, limit: Duration) -> Result<Event, String> {
        let mut events = self.events.lock().await;
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the pack's next frame on its pipe
        match tokio::time::timeout(limit, events.recv()).await {
            Ok(Some(e)) => Ok(e),
            Ok(None) => Err("the pack's pipe ended".into()),
            Err(_) => Err(format!("the pack reported nothing within {limit:?}")),
        }
    }

    /// Every surface call the pack reported, read until its pipe closed: call after
    /// [`Running::stop`], so nothing it sent can still be on the way.
    pub(crate) async fn calls_until_closed(&self) -> Result<Vec<Option<String>>, String> {
        let mut contexts = Vec::new();
        loop {
            match self.event(Duration::from_secs(10)).await {
                Ok(Event::Received { context }) => contexts.push(context),
                Ok(Event::Env(_)) => {}
                Err(e) if e.contains("pipe ended") => return Ok(contexts),
                Err(e) => return Err(e),
            }
        }
    }

    /// Waits until the pack has received `n` surface calls.
    pub(crate) async fn received(&self, n: usize) -> Result<Vec<Option<String>>, String> {
        let mut contexts = Vec::new();
        while contexts.len() < n {
            if let Event::Received { context } = self.event(Duration::from_secs(10)).await? {
                contexts.push(context);
            }
        }
        Ok(contexts)
    }

    /// The pack's environment, which it reports once after hello.
    pub(crate) async fn env(&self) -> Result<Vec<String>, String> {
        loop {
            if let Event::Env(keys) = self.event(Duration::from_secs(10)).await? {
                return Ok(keys);
            }
        }
    }

    /// Whether the host's cleanup left the process's private directory behind.
    pub(crate) fn cleaned_up(&self) -> bool {
        std::fs::read_dir(&self.work).is_ok_and(|mut d| d.next().is_none())
    }

    pub(crate) async fn stop(&self, env: &Env) {
        self.process.stop(&env.kill).await;
    }

    pub(crate) fn kill(&self) {
        if let Some(group) = self.process.group() {
            kill_group(group);
        }
    }
}

fn route(
    conn: Conn,
    mut requests: mpsc::UnboundedReceiver<frame::Incoming>,
) -> mpsc::UnboundedReceiver<Event> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(req) = requests.recv().await {
            let event = match req.method.as_str() {
                "fixture.env" => Some(Event::Env(
                    req.params["keys"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default(),
                )),
                "fixture.received" => Some(Event::Received {
                    context: req.params["context"].as_str().map(str::to_owned),
                }),
                _ => None,
            };
            let answer = match event {
                Some(e) => {
                    let _ = tx.send(e);
                    Ok(json!({}))
                }
                None => Err(frame::RpcError {
                    code: frame::METHOD_NOT_FOUND,
                    message: format!("{} is not served", req.method),
                    data: None,
                }),
            };
            let _ = conn.answer(req.id, answer);
        }
    });
    rx
}

/// Starts `staged` as the module host does: the signature gate an install record with a
/// signer (or an untrusted bundle) passes at every start, then the pinned copy's digest
/// check, the box, hello and probe. The error is the refusal, naming its reason.
pub(crate) async fn start(env: &Env, staged: &Staged, work: &str) -> Result<Running, String> {
    let installed: &Installed = &staged.installed;
    if installed.signer.is_some() || installed.trust == Trust::Untrusted {
        sw_extensions::signature::check(installed, &env.config).map_err(|why| {
            format!(
                "{}: {} did not start: {why}; nothing ran",
                sw_extensions::signature::REASON,
                installed.manifest.reference()
            )
        })?;
    }
    let work = env.work(work);
    let mut process = Standalone::start(installed, &work, &env.kill, None, &env.confine).await?;
    let requests = process.requests().expect("requests taken once");
    let events = route(process.conn(), requests);
    Ok(Running {
        process: Arc::new(process),
        generation: installed.generation.to_string(),

        work,
        events: Mutex::new(events),
    })
}

fn label_of(url: &str) -> String {
    url.rsplit('/').next().unwrap_or_default().to_owned()
}

/// A typed role adapter over one [`RoleSession`].
#[derive(Debug, Clone)]
pub(crate) enum RoleAdapter {
    Ticket(Arc<dyn DynTicketSource>),
    Code(Arc<dyn DynCodeHost>),
    Registry(Arc<dyn DynArtifactRegistry>),
    Ingress(Arc<dyn DynIngressProvider>),
}

impl RoleAdapter {
    /// The surface's adapter over `session`, from the role its manifest declares.
    pub(crate) fn over(
        surface: BundleSurface,
        installed: &Installed,
        session: RoleSession,
    ) -> RoleAdapter {
        let m = &installed.manifest;
        match surface {
            BundleSurface::Ticket => RoleAdapter::Ticket(Arc::new(RemoteTicketSource::new(
                m.ticket_role().cloned().expect("ticket_role"),
                session,
            ))),
            BundleSurface::Code => RoleAdapter::Code(Arc::new(RemoteCodeHost::new(
                m.code_role().cloned().expect("code_role"),
                session,
            ))),
            BundleSurface::Registry => {
                RoleAdapter::Registry(Arc::new(RemoteArtifactRegistry::new(
                    m.registry_role().cloned().expect("registry_role"),
                    session,
                )))
            }
            BundleSurface::Ingress => RoleAdapter::Ingress(Arc::new(RemoteIngressProvider::new(
                m.ingress_role().cloned().expect("ingress_role"),
                session,
            ))),
            other => panic!("{} is not a role surface", other.name()),
        }
    }

    pub(crate) async fn call(&self) -> Result<String, String> {
        let e = |e: sw_compute::ProviderError| e.to_string();
        match self {
            RoleAdapter::Ticket(t) => t
                .resolve("fx-tickets:FX-1")
                .await
                .map(|r| label_of(r.web_url.as_deref().unwrap_or_default()))
                .map_err(e),
            RoleAdapter::Code(c) => c
                .resolve("fx/repo")
                .await
                .map(|r| label_of(&r.web_url))
                .map_err(e),
            RoleAdapter::Registry(r) => r
                .resolve("fx", "1")
                .await
                .map(|a| label_of(&a.url))
                .map_err(e),
            RoleAdapter::Ingress(i) => i.inspect().await.map_err(e).and_then(|x| {
                x.first()
                    .map(|x| x.share_id.clone())
                    .ok_or_else(|| "no exposure".into())
            }),
        }
    }
}

/// A role session whose waits and replies are bounded by `wait`.
pub(crate) fn role_session(surface: BundleSurface, wait: Duration) -> RoleSession {
    RoleSession::with_options(
        fixture::bundle_id(surface),
        RoleSessionOptions {
            read_wait: wait,
            lookup_wait: wait,
            call_timeout: wait,
            ..RoleSessionOptions::default()
        },
    )
}

/// One way into a surface's process, as the daemon reaches it.
#[derive(Clone)]
pub(crate) enum Client {
    Role(RoleAdapter),
    /// The module host's `invoke`, with the bundle's call limit and the caller's Context.
    Module {
        surface: BundleSurface,
        conn: Conn,
        limit: Arc<Limit>,
        context: Option<String>,
    },
    Provider(Arc<dyn Inventory>),
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Client::Role(a) => write!(f, "Role({a:?})"),
            Client::Module { surface, .. } => write!(f, "Module({})", surface.name()),
            Client::Provider(_) => write!(f, "Provider"),
        }
    }
}

/// The time an invoke may take: the attempt budget's remainder when one is set, as the
/// module host's `resolve_invoke_deadline` reads it.
fn invoke_budget() -> Duration {
    let fallback = Duration::from_secs(30);
    match sw_kernel_types::current_attempt_budget() {
        Some(b) => {
            let now = b.now().unwrap_or_else(|| SystemClock.now());
            b.remaining_duration(now).min(fallback)
        }
        None => fallback,
    }
}

static OPERATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Client {
    pub(crate) async fn call(&self) -> Result<String, String> {
        match self {
            Client::Role(a) => a.call().await,
            Client::Provider(inv) => inv
                .observe(InventoryQuery::default())
                .await
                .map_err(|e| e.to_string())
                .and_then(|p| {
                    p.resources
                        .first()
                        .map(|r| r.name.clone())
                        .ok_or_else(|| "no resource".into())
                }),
            Client::Module {
                surface,
                conn,
                limit,
                context,
            } => {
                let budget = invoke_budget();
                // ast-grep-ignore: no-real-time-in-test-files -- debt(time): the module host's invoke deadline on tokio's clock, as modules_invoke reads it
                let until = tokio::time::Instant::now() + budget;
                let _place = limit
                    .place(Calls::Verb, until)
                    .await
                    .map_err(|b| format!("SW_EXTENSION_BUSY: {b:?}"))?;
                let n = OPERATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let deadline = SystemClock
                    .now()
                    .checked_add(jiff::SignedDuration::try_from(budget).unwrap_or_default())
                    .unwrap_or_else(|_| SystemClock.now());
                let mut params = json!({
                    "operation": format!("op_fixture_{n}"),
                    "capability": fixture::capability(*surface),
                    "arguments": {},
                    "pinned": {},
                    "deadline": deadline.to_string(),
                    "call_token": format!("tok_{n}"),
                });
                if let Some(c) = context {
                    params["context"] = json!(c);
                }
                // ast-grep-ignore: no-real-timeout-in-test-files -- ok(timeout): the module host's own invoke deadline, which the slow-call case measures on the real clock
                match tokio::time::timeout_at(until, conn.call(frame::INVOKE, params)).await {
                    Ok(Ok(v)) => v["label"]
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("answer {v}")),
                    Ok(Err(e)) => Err(format!("SW_EXTENSION_EXITED: {e}")),
                    Err(_) => Err(format!("SW_EXTENSION_TIMEOUT: no answer within {budget:?}")),
                }
            }
        }
    }
}

/// A configured compute instance over `session`, as the daemon configures one.
pub(crate) fn provider_inventory(session: &Session) -> Arc<dyn Inventory> {
    let mut registry = InstanceRegistry::new();
    registry
        .register(session.factory())
        .expect("register factory");
    let config = InstanceConfig {
        id: InstanceId::new("fx-instance").expect("instance id"),
        kind: session.provider().kind.clone(),
        configuration: json!({}),
    };
    let instance: &Instance = registry
        .configure(&config, &Deps::clock(Arc::new(SystemClock)))
        .expect("configure instance");
    instance.inventory.clone().expect("inventory verb")
}

/// Attaches `running` to the transport's session as the module host does, answering the
/// session's epoch (0 for module invoke, which has no session).
pub(crate) async fn attach(attachable: &Attachable, running: &Running) -> Result<u64, String> {
    let conn = running.process.conn();
    let limit = running.process.limit();
    let end: Option<sw_bundle::remote::End> = running
        .process
        .group()
        .map(|g| Arc::new(move || kill_group(g)) as sw_bundle::remote::End);
    match attachable {
        Attachable::Role(s) => Ok(s.attach(conn, limit, running.generation.clone(), end)),
        Attachable::Provider(s) => s.attach(conn, limit, running.generation.clone(), end).await,
        Attachable::Module => Ok(0),
    }
}

/// A transport's session, before or after a process is attached.
#[derive(Debug, Clone)]
pub(crate) enum Attachable {
    Role(RoleSession),
    Provider(Session),
    Module,
}

impl Attachable {
    pub(crate) fn new(surface: BundleSurface, installed: &Installed, wait: Duration) -> Attachable {
        match surface.transport() {
            Transport::RoleSession => Attachable::Role(role_session(surface, wait)),
            Transport::ProviderSession => Attachable::Provider(Session::new(
                installed.manifest.provider().expect("provider role"),
                Forbidden::default(),
            )),
            Transport::ModuleInvoke => Attachable::Module,
        }
    }

    pub(crate) fn availability(&self) -> Option<sw_bundle::AvailabilityHandle> {
        match self {
            Attachable::Role(s) => Some(s.availability()),
            Attachable::Provider(s) => Some(s.availability()),
            Attachable::Module => None,
        }
    }

    pub(crate) fn detach(&self, epoch: u64) {
        match self {
            Attachable::Role(s) => s.detach(epoch),
            Attachable::Provider(s) => s.detach(epoch),
            Attachable::Module => {}
        }
    }

    pub(crate) fn on_idle(&self, wake: sw_bundle::remote::Wake) {
        match self {
            Attachable::Role(s) => s.on_idle(wake),
            Attachable::Provider(s) => s.on_idle(wake),
            Attachable::Module => {}
        }
    }

    /// The surface's client through this session; for module invoke, through `running`'s
    /// connection in `context`.
    pub(crate) fn client(
        &self,
        surface: BundleSurface,
        installed: &Installed,
        running: Option<&Running>,
        context: Option<&str>,
    ) -> Client {
        match self {
            Attachable::Role(s) => Client::Role(RoleAdapter::over(surface, installed, s.clone())),
            Attachable::Provider(s) => Client::Provider(provider_inventory(s)),
            Attachable::Module => {
                let r = running.expect("module invoke needs a running process");
                Client::Module {
                    surface,
                    conn: r.process.conn(),
                    limit: r.process.limit(),
                    context: context.map(str::to_owned),
                }
            }
        }
    }
}

/// Runs `f` under an attempt budget of `budget`, the one clock every surface charges.
pub(crate) async fn within<F: std::future::Future>(budget: Duration, f: F) -> F::Output {
    let timeout = jiff::SignedDuration::try_from(budget).unwrap_or_default();
    sw_kernel_types::with_attempt_budget(
        sw_kernel_types::AttemptBudget::new(SystemClock.now(), timeout),
        f,
    )
    .await
}

/// How long since `began`, on the awake clock.
pub(crate) fn since(began: Duration) -> Duration {
    SystemClock.awake().saturating_sub(began)
}

pub(crate) fn awake() -> Duration {
    SystemClock.awake()
}

pub(crate) fn path_is_empty(p: &Path) -> bool {
    std::fs::read_dir(p).is_ok_and(|mut d| d.next().is_none())
}
