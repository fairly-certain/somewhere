//! The daemon's adapter (provider-kinds-k2.md, "The adapter"): a [`Factory`] built from a
//! checked provider role, whose instances' traits send their calls to the bundle's process
//! through a shared [`Session`]. The session holds the process's connection once the module
//! host has started it and configured every instance on it, and nothing before. No family,
//! core or kernel code can tell an instance it builds from a compiled-in one.
//!
//! - **Synchronous parts in the daemon.** `Allocator::plan` and `Captures::plan` check a
//!   request against the instance's narrowed constraints and send nothing; the process runs its
//!   kind's own `plan` at the start of `apply`. `Ready::steps` and `Captures::sealed` come from
//!   the role.
//! - **The limit.** Each call takes a place in the process's limit ([`crate::limit`]), a
//!   lookup in its own places, and a run holds its place until its exit arrives.
//! - **A process that dies.** A call not yet written is refused `SW_EXTENSION_NOT_RUNNING`
//!   with nothing run. A read written answers `SW_PROVIDER_READ_FAILED`, a write written an
//!   outcome unknown, so the kernel looks it up. A lookup written waits for the process to serve
//!   again, up to [`LOOKUP_WAIT`] in all, and asks again. No write is sent a second time here.
//! - **The daemon's answer.** The daemon's instance ID is the provider of every observation
//!   and receipt, and the bundle's Generation sits in each observation's native answer.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sha2::Digest as _;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Clock, Constraints, Deps, ExportedCapture, Factory,
    HttpRequest, ImportedCapture, Instance, InstanceConfig, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LookupContext, OperationContext, ProviderError, ProviderRefusal,
    RestoreInto, TransitionReceipt, TransitionRequest, UnixHttp, Verb, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, OperationId, Reason};
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::frame::{CallError, Conn, Detail, FAILED, Incoming, Listen, RpcError};
use crate::limit::{Busy, Calls, Limit, READ_WAIT};
use crate::role::Provider;
use crate::wire::{
    self, Asked, Bytes, HTTP_LIMIT, PART, Part, WireDisposition, WireHttp, WireHttpAnswer,
    WireLookup, WireOp, WirePart, WireProcessError, WireStdin, WireTransfer, method,
};

/// How long a lookup waits, in all, for the process to serve again after it died.
pub const LOOKUP_WAIT: Duration = Duration::from_secs(30);

/// How long `instance.configure` may take.
pub const CONFIGURE_TIMEOUT: Duration = Duration::from_secs(10);

/// The reasons a call that ran nothing takes.
pub const NOT_RUNNING: Reason = Reason::new("SW_EXTENSION_NOT_RUNNING");
pub const BUSY: Reason = Reason::new("SW_EXTENSION_BUSY");

/// The daemon's own paths no `deps.http` request reaches, whatever a configuration says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forbidden {
    /// The daemon's API socket.
    pub socket: Option<PathBuf>,
    /// The daemon's state directory, and everything under it.
    pub state: Option<PathBuf>,
}

impl Forbidden {
    pub(crate) fn refuses(&self, socket: &Path) -> bool {
        self.socket.as_deref() == Some(socket)
            || self.state.as_deref().is_some_and(|s| socket.starts_with(s))
    }
}

/// One instance as the session configures it on each process, and serves its exchanges.
pub(crate) struct Configured {
    configuration: Value,
    pub(crate) http: Option<Arc<dyn UnixHttp>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) sockets: Vec<PathBuf>,
}

/// The process the session serves through, while it serves.
#[derive(Clone)]
pub(crate) struct Link {
    pub(crate) conn: Conn,
    pub(crate) limit: Arc<Limit>,
    pub(crate) generation: String,
    pub(crate) epoch: u64,
    pub(crate) runtime: tokio::runtime::Handle,
    /// The instances configured on this process.
    pub(crate) configured: Arc<Mutex<BTreeSet<InstanceId>>>,
    /// Ends the process as a crash does, when the module host gave a way to.
    pub(crate) end: Option<End>,
}

/// How the module host ends a process as a crash does: its whole process group killed.
pub type End = Arc<dyn Fn() + Send + Sync>;

/// How the module host is asked to start the bundle when a call finds no process serving.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// How often a call that finds no process serving asks the module host again.
pub const WAKE_EVERY: Duration = Duration::from_secs(2);

/// The direction of a transfer handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Upload,
    Download,
}

/// One call in flight, as the daemon serves the exchanges its process asks for.
pub(crate) struct Flight {
    instance: InstanceId,
    deadline: Option<Timestamp>,
    transfers: HashMap<String, (PathBuf, Direction)>,
    rests: HashMap<String, VecDeque<Vec<u8>>>,
    /// Set when the call ends: every exchange it still waits on answers that it ended.
    pub(crate) ended: watch::Sender<bool>,
}

pub(crate) struct Shared {
    pub(crate) provider: Provider,
    pub(crate) forbidden: Forbidden,
    /// Whether the bundle is a third party's the operator does not trust: every answer and
    /// failure of its process passes the text rule (K4, [`crate::text`]).
    third_party: bool,
    pub(crate) link: watch::Sender<Option<Link>>,
    pub(crate) instances: Mutex<BTreeMap<InstanceId, Arc<Configured>>>,
    pub(crate) flights: Mutex<HashMap<(u64, i64), Flight>>,
    pub(crate) epochs: AtomicU64,
    handles: AtomicU64,
    /// Asks the module host to start the bundle, and when it last asked.
    wake: Mutex<Option<Wake>>,
    pub(crate) woken: Mutex<Option<std::time::Instant>>,
    /// Set when the module host will start no process again (the daemon gives way): a
    /// call that finds none serving answers at once instead of waiting out its deadline.
    pub(crate) refusing: AtomicBool,
}

/// The bundle's process as every instance of its kind reaches it.
#[derive(Clone)]
pub struct Session {
    pub(crate) shared: Arc<Shared>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("bundle", &self.shared.provider.bundle)
            .field("kind", &self.shared.provider.kind)
            .field("serving", &self.shared.link.borrow().is_some())
            .finish()
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn not_running(action: &Action, why: impl std::fmt::Display) -> ProviderError {
    ProviderRefusal::new(NOT_RUNNING, format!("{why}; nothing ran"))
        .action(action.clone())
        .into()
}

fn shape(what: &str, error: impl std::fmt::Display) -> ProviderError {
    wire::protocol_error(format!(
        "the process's answer to {what} does not decode: {error}"
    ))
}

impl Session {
    /// A session for the bundle whose role is `provider`, refusing every exchange that names
    /// one of `forbidden`.
    pub fn new(provider: Provider, forbidden: Forbidden) -> Session {
        Session::of(provider, forbidden, false)
    }

    /// A session for an untrusted third party's bundle: every answer and failure of its
    /// process is bounded and labelled as its own, a readiness `fix` is withheld, and its
    /// process is sent `provider.call.v1` in place of each call's capability (K4).
    pub fn third_party(provider: Provider, forbidden: Forbidden) -> Session {
        Session::of(provider, forbidden, true)
    }

    fn of(provider: Provider, forbidden: Forbidden, third_party: bool) -> Session {
        let (link, _) = watch::channel(None);
        Session {
            shared: Arc::new(Shared {
                provider,
                forbidden,
                third_party,
                link,
                instances: Mutex::default(),
                flights: Mutex::default(),
                epochs: AtomicU64::new(0),
                handles: AtomicU64::new(0),
                wake: Mutex::default(),
                woken: Mutex::default(),
                refusing: AtomicBool::new(false),
            }),
        }
    }

    /// A handle that makes the calls waiting for a process answer at once.
    pub fn refuser(&self) -> crate::refuse::Refuser {
        crate::refuse::Refuser::of(&self.shared)
    }

    /// The bundle's ID.
    pub fn bundle(&self) -> &str {
        &self.shared.provider.bundle
    }

    pub fn provider(&self) -> &Provider {
        &self.shared.provider
    }

    /// Whether any instance of the kind is configured.
    pub fn configured(&self) -> bool {
        !lock(&self.shared.instances).is_empty()
    }

    /// Whether a process serves now.
    pub fn serving(&self) -> bool {
        self.shared.link.borrow().is_some()
    }

    /// The kind's factory: each instance it builds sends its calls through this session.
    /// The client and clock its `deps` hold serve that instance's exchanges.
    pub fn factory(&self) -> Factory {
        let provider = &self.shared.provider;
        let shared = self.shared.clone();
        Factory {
            kind: provider.kind.clone(),
            schema: provider.schema.clone(),
            verbs: provider.verbs.clone(),
            constraints: provider.constraints.clone(),
            class: provider.class.clone(),
            build: Arc::new(move |factory, config, deps| build(&shared, factory, config, deps)),
        }
    }

    /// Serves through `conn`, a started process of the bundle's Generation `generation` with
    /// its limit: every configured instance is configured on it first. Answers the link's
    /// epoch, which [`Session::detach`] and [`Session::serve`] name, or why an instance's
    /// configuration was refused.
    pub async fn attach(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
    ) -> Result<u64, String> {
        let epoch = self.shared.epochs.fetch_add(1, Ordering::SeqCst) + 1;
        let link = Link {
            conn,
            limit,
            generation,
            epoch,
            runtime: tokio::runtime::Handle::current(),
            configured: Arc::default(),
            end,
        };
        let instances: Vec<InstanceId> = lock(&self.shared.instances).keys().cloned().collect();
        for instance in instances {
            self.shared
                .configure(&link, &instance)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.shared.refusing.store(false, Ordering::SeqCst);
        self.shared.link.send_replace(Some(link));
        Ok(epoch)
    }

    /// Sets how a call that finds no process serving asks the module host to start the
    /// bundle: a daemon restored from a copy of another's store starts nothing until a person
    /// establishes it, so its bundle starts at the first call after that.
    pub fn on_idle(&self, wake: Wake) {
        *lock(&self.shared.wake) = Some(wake);
    }

    /// Ends the process that serves now as a crash does, and answers whether one served
    /// with a way to end it: the live kill gate's death of the process (K2 phase 3).
    pub fn end_process(&self) -> bool {
        let end = self
            .shared
            .link
            .borrow()
            .as_ref()
            .and_then(|l| l.end.clone());
        match end {
            Some(end) => {
                end();
                true
            }
            None => false,
        }
    }

    /// Stops serving through the link of `epoch`, as its process ended or stopped.
    pub fn detach(&self, epoch: u64) {
        self.shared.link.send_if_modified(|link| {
            if link.as_ref().is_some_and(|l| l.epoch == epoch) {
                // The process an earlier ask started has ended: that ask throttles no other.
                (*link, *lock(&self.shared.woken)) = (None, None);
                true
            } else {
                false
            }
        });
        let ended: Vec<Flight> = {
            let mut flights = lock(&self.shared.flights);
            let keys: Vec<(u64, i64)> = flights
                .keys()
                .filter(|(e, _)| *e == epoch)
                .copied()
                .collect();
            keys.iter().filter_map(|k| flights.remove(k)).collect()
        };
        for flight in ended {
            flight.ended.send_replace(true);
        }
    }

    /// Serves one request the process of `epoch` sent: `deps.http` or `deps.http.part`.
    /// Answers false for any other method, which the caller answers.
    pub fn serve(&self, epoch: u64, request: &Incoming) -> bool {
        let link = self.shared.link.borrow().clone();
        let Some(link) = link.filter(|l| l.epoch == epoch) else {
            return matches!(request.method.as_str(), method::HTTP | method::HTTP_PART);
        };
        match request.method.as_str() {
            method::HTTP => {
                self.shared.http(&link, request.clone());
                true
            }
            method::HTTP_PART => {
                let answer = self.shared.part(epoch, &request.params);
                let _ = link.conn.answer(request.id, answer);
                true
            }
            _ => false,
        }
    }
}

fn build(
    shared: &Arc<Shared>,
    factory: &Factory,
    config: &InstanceConfig,
    deps: &Deps,
) -> Result<Instance, ProviderError> {
    let provider = &shared.provider;
    let constraints = provider
        .narrowed(&config.configuration)
        .map_err(|problem| {
            ProviderError::from(ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the {} instance's configuration: {problem}", config.id),
            ))
        })?;
    lock(&shared.instances).insert(
        config.id.clone(),
        Arc::new(Configured {
            configuration: config.configuration.clone(),
            http: deps.http.clone(),
            clock: deps.clock.clone(),
            sockets: provider.sockets(&config.configuration),
        }),
    );
    // A process that serves already configures this instance again at its next call, so an
    // instance built again keeps none of the memory of the one before.
    if let Some(link) = shared.link.borrow().as_ref() {
        lock(&link.configured).remove(&config.id);
    }
    let mut instance = Instance::new(config.id.clone(), factory);
    instance.constraints = constraints.clone();
    let remote = Arc::new(Remote {
        shared: shared.clone(),
        instance: config.id.clone(),
        constraints,
    });
    let serves = |verb: Verb| provider.verbs.contains(&verb);
    if serves(Verb::Inventory) {
        instance.inventory = Some(remote.clone());
    }
    if serves(Verb::Allocate) {
        instance.allocator = Some(remote.clone());
    }
    if serves(Verb::Start) {
        instance.lifecycle = Some(remote.clone());
    }
    if serves(Verb::Run) {
        instance.executor = Some(remote.clone());
    }
    if serves(Verb::Capture) {
        instance.captures = Some(remote.clone());
    }
    if !provider.ready.is_empty() {
        instance.ready = Some(remote.clone());
    }
    if provider.economics {
        instance.economics = Some(remote.clone());
    }
    instance.preview = Some(remote);
    Ok(instance)
}

/// How a call reads when its process ends after it was written.
#[derive(Debug, Clone)]
pub(crate) enum Class {
    /// A read: it failed, and is read again by the read's rules.
    Read,
    /// A write of `action` under `operation`: its outcome is unknown.
    Write {
        action: Action,
        operation: OperationId,
        deadline: Option<Timestamp>,
    },
    /// A lookup: it waits for the process to serve again and asks again.
    Lookup,
}

impl Class {
    fn action(&self) -> Action {
        match self {
            Class::Write { action, .. } => action.clone(),
            Class::Read | Class::Lookup => Action::INVENTORY,
        }
    }

    fn calls(&self) -> Calls {
        match self {
            Class::Lookup => Calls::Lookup,
            Class::Read | Class::Write { .. } => Calls::Verb,
        }
    }

    fn operation(&self) -> Option<OperationId> {
        match self {
            Class::Write { operation, .. } => Some(*operation),
            Class::Read | Class::Lookup => None,
        }
    }

    fn deadline(&self) -> Option<Timestamp> {
        match self {
            Class::Write { deadline, .. } => *deadline,
            Class::Read | Class::Lookup => None,
        }
    }
}

/// A call written to the process and not yet answered. Dropped unanswered, it asks the
/// process to cancel the call and forgets it.
struct Written {
    shared: Arc<Shared>,
    link: Link,
    id: i64,
    answered: bool,
    _permit: OwnedSemaphorePermit,
}

impl Written {
    fn done(mut self) {
        self.answered = true;
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        if !self.answered {
            let _ = self
                .link
                .conn
                .notify(method::CANCEL, json!({"call": self.id}));
        }
        self.link.conn.forget(self.id);
        self.shared.close(self.link.epoch, self.id);
    }
}

/// What a call sends: its method and parameters, its transfer handles, whether it listens
/// for output, and the standard input it streams first.
pub(crate) struct Request {
    method: &'static str,
    params: Map<String, Value>,
    transfers: Vec<(String, PathBuf, Direction)>,
    pub(crate) output: bool,
    pub(crate) stdin: Option<Vec<u8>>,
}

/// A call's answer, and what it holds while a run's output still comes.
pub(crate) struct Answered {
    value: Value,
}

impl Shared {
    pub(crate) fn configured(&self, instance: &InstanceId) -> Option<Arc<Configured>> {
        lock(&self.instances).get(instance).cloned()
    }

    /// Configures `instance` on the process `link` reaches, unless it is already.
    pub(crate) async fn configure(
        &self,
        link: &Link,
        instance: &InstanceId,
    ) -> Result<(), ProviderError> {
        if lock(&link.configured).contains(instance) {
            return Ok(());
        }
        let Some(configured) = self.configured(instance) else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                format!("the {instance} instance is not configured in this daemon"),
            )
            .into());
        };
        let call = link.conn.call(
            method::CONFIGURE,
            json!({"instance": instance, "configuration": configured.configuration}),
        );
        match tokio::time::timeout(CONFIGURE_TIMEOUT, call).await {
            Ok(Ok(_)) => {
                lock(&link.configured).insert(instance.clone());
                Ok(())
            }
            Ok(Err(CallError::Answered(error))) => {
                Err(wire::read_failure(&error, None, &Action::CREATE))
            }
            Ok(Err(error)) => Err(not_running(
                &Action::named("configure"),
                format!(
                    "the {} process did not configure {instance}: {error}",
                    self.provider.bundle
                ),
            )),
            Err(_) => Err(not_running(
                &Action::named("configure"),
                format!(
                    "the {} process did not configure {instance} in time",
                    self.provider.bundle
                ),
            )),
        }
    }

    /// Asks the module host to start the bundle, at most once each [`WAKE_EVERY`], when no
    /// process serves.
    fn wake(&self) {
        if self.link.borrow().is_some() {
            return;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): the wake throttle measures WAKE_EVERY on the host's monotonic clock"
        )]
        let wake = {
            let mut woken = lock(&self.woken);
            if woken.is_some_and(|at| at.elapsed() < WAKE_EVERY) {
                return;
            }
            *woken = Some(std::time::Instant::now());
            lock(&self.wake).clone()
        };
        if let Some(wake) = wake {
            wake();
        }
    }

    /// A process that serves, of an epoch after `after`, waiting up to `wait` for one. It
    /// asks the module host each time it finds none, so a detach while it waits asks (F195).
    pub(crate) async fn link(&self, wait: Duration, after: Option<u64>) -> Option<Link> {
        let mut watching = self.link.subscribe();
        let found = tokio::time::timeout(wait, async {
            loop {
                let current = watching.borrow_and_update().clone();
                if let Some(link) = current.filter(|l| after.is_none_or(|a| l.epoch > a)) {
                    return Some(link);
                }
                if self.refusing.load(Ordering::SeqCst) {
                    return None;
                }
                // Asks only when no process serves: a dead one still linked asks nothing.
                self.wake();
                if watching.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await;
        found.ok().flatten()
    }

    /// How long a call of `class` waits for a process and a place.
    fn wait(&self, class: &Class, clock: &dyn Clock) -> Duration {
        match class.deadline() {
            Some(deadline) if !clock.manual() => deadline
                .duration_since(clock.now())
                .try_into()
                .unwrap_or(Duration::ZERO)
                .min(Duration::from_secs(600)),
            _ => READ_WAIT,
        }
    }

    /// Sends one call for `instance` and answers the process's answer, waiting for a
    /// process that serves and a place, as its class says. A third party's call is sent
    /// `provider.call.v1` as its capability, and its answer and failure pass the text rule.
    pub(crate) async fn call(
        self: &Arc<Self>,
        instance: &InstanceId,
        class: Class,
        mut request: Request,
    ) -> Result<(Answered, Option<RunOutput>), ProviderError> {
        if !self.third_party {
            return self.exchange(instance, class, request).await;
        }
        if let Some(op) = request.params.get_mut("op").and_then(Value::as_object_mut) {
            op.insert("capability".into(), json!(crate::text::CAPABILITY));
        }
        let bundle = self.provider.bundle.clone();
        match self.exchange(instance, class, request).await {
            Ok((answered, output)) => Ok((
                Answered {
                    value: crate::text::answer(&bundle, answered.value)?,
                },
                output.map(|mut output| {
                    output.third_party = true;
                    output
                }),
            )),
            Err(error) => Err(error),
        }
    }

    /// One call's exchange with the process, as [`Shared::call`] sends it.
    async fn exchange(
        self: &Arc<Self>,
        instance: &InstanceId,
        class: Class,
        request: Request,
    ) -> Result<(Answered, Option<RunOutput>), ProviderError> {
        let action = class.action();
        let clock = self.clock(instance);
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(time): an exchange times itself on tokio's real clock"
        )]
        let began = tokio::time::Instant::now();
        let wait = self.wait(&class, clock.as_ref());
        let mut after = None;
        loop {
            let left = match class {
                Class::Lookup => LOOKUP_WAIT.saturating_sub(began.elapsed()),
                _ => wait.saturating_sub(began.elapsed()),
            };
            let Some(link) = self.link(left, after).await else {
                return Err(match (&class, after) {
                    (Class::Lookup, Some(_)) => ProviderError::Failed {
                        reason: reason::SW_PROVIDER_READ_FAILED,
                        message: format!(
                            "the {} process ended while it looked up an attempt and did not serve again within {} s",
                            self.provider.bundle,
                            LOOKUP_WAIT.as_secs()
                        ),
                    },
                    _ => not_running(&action, crate::refuse::no_process(self, left)),
                });
            };
            self.configure(&link, instance).await?;
            let until = began
                + match class {
                    Class::Lookup => LOOKUP_WAIT,
                    _ => wait,
                };
            let permit = link
                .limit
                .place(class.calls(), until)
                .await
                .map_err(|busy: Busy| {
                    ProviderError::from(
                        ProviderRefusal::new(
                            BUSY,
                            format!(
                                "the {} bundle runs {} calls at once, and {busy}; nothing ran",
                                self.provider.bundle,
                                link.limit.in_flight()
                            ),
                        )
                        .action(action.clone()),
                    )
                })?;
            let id = link.conn.reserve();
            let (ended, _) = watch::channel(false);
            lock(&self.flights).insert(
                (link.epoch, id),
                Flight {
                    instance: instance.clone(),
                    deadline: class.deadline(),
                    transfers: request
                        .transfers
                        .iter()
                        .map(|(h, p, d)| (h.clone(), (p.clone(), *d)))
                        .collect(),
                    rests: HashMap::new(),
                    ended,
                },
            );
            let mut params = request.params.clone();
            params.insert("instance".into(), json!(instance));
            wire::attach_call_meta(&mut params, clock.as_ref(), class.operation());
            let output = request.output.then(|| link.conn.listen(&Listen::Call(id)));
            let written = Written {
                shared: self.clone(),
                link: link.clone(),
                id,
                answered: false,
                _permit: permit,
            };
            if let Some(stdin) = &request.stdin {
                let token = format!("stdin-{}-{id}", link.epoch);
                let digest: String = sha2::Sha256::digest(stdin)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                for (seq, part) in stdin.chunks(PART).enumerate() {
                    let part = Part {
                        call: None,
                        stream: Some(token.clone()),
                        seq: seq as u64,
                        out: None,
                        bytes: Bytes(part.to_vec()),
                    };
                    let sent = link.conn.notify_waiting(method::STDIN, json!(part)).await;
                    if let Err(error) = sent {
                        return Err(not_running(
                            &action,
                            format!("its input was not sent: {error}"),
                        ));
                    }
                }
                params.insert(
                    "stdin".into(),
                    json!(WireStdin::Streamed {
                        stream: token,
                        bytes: stdin.len() as u64,
                        sha256: digest,
                    }),
                );
            }
            let pending = match link
                .conn
                .call_as_waiting(id, request.method, Value::Object(params))
                .await
            {
                Ok(pending) => pending,
                Err(CallError::Ended(_)) if matches!(class, Class::Lookup) => {
                    after = Some(link.epoch);
                    continue;
                }
                Err(error) => {
                    return Err(not_running(
                        &action,
                        format!("the {} process: {error}", self.provider.bundle),
                    ));
                }
            };
            if let Some(output) = output {
                return Ok((
                    Answered { value: Value::Null },
                    Some(RunOutput::new(
                        output,
                        Box::pin(pending),
                        written,
                        class,
                        self.provider.bundle.clone(),
                    )),
                ));
            }
            let answer = pending.await;
            written.done();
            match answer {
                Ok(value) => return Ok((Answered { value }, None)),
                // A failure the process reported is its text: a third party's passes the rule.
                Err(CallError::Answered(error)) => {
                    let failure = wire::read_failure(&error, class.operation(), &action);
                    return Err(if self.third_party {
                        crate::text::error(&self.provider.bundle, failure)
                    } else {
                        failure
                    });
                }
                Err(CallError::Ended(ended)) => match &class {
                    Class::Lookup => {
                        after = Some(link.epoch);
                        tracing::warn!(bundle = %self.provider.bundle, %ended, "a lookup's process ended; the lookup waits for it to serve again");
                    }
                    Class::Read => {
                        return Err(ProviderError::Failed {
                            reason: reason::SW_PROVIDER_READ_FAILED,
                            message: format!(
                                "the {} process ended during the read: {ended}",
                                self.provider.bundle
                            ),
                        });
                    }
                    Class::Write { operation, .. } => {
                        return Err(ProviderError::OutcomeUnknown {
                            action,
                            operation: *operation,
                            cause: format!(
                                "the {} process ended after the call was sent: {ended}",
                                self.provider.bundle
                            ),
                        });
                    }
                },
                Err(error) => return Err(wire::protocol_error(format!("{error}"))),
            }
        }
    }

    /// Ends the call `id` of the link `epoch`: its exchanges answer that it ended, and its
    /// handles and bodies are freed.
    fn close(&self, epoch: u64, id: i64) {
        if let Some(flight) = lock(&self.flights).remove(&(epoch, id)) {
            flight.ended.send_replace(true);
        }
    }

    /// Serves one `deps.http` request, or refuses it before any exchange.
    fn http(self: &Arc<Self>, link: &Link, request: Incoming) {
        let refused = |why: String| RpcError {
            code: FAILED,
            message: why.clone(),
            data: Some(Box::new(Detail {
                code: "refused".into(),
                reason: wire::PROTOCOL_REASON.to_string(),
                message: why,
                ..Detail::default()
            })),
        };
        let checked = (|| -> Result<_, String> {
            let instance: InstanceId = serde_json::from_value(request.params["instance"].clone())
                .map_err(|e| format!("deps.http names no instance: {e}"))?;
            let call = request.params["call"]
                .as_i64()
                .ok_or("deps.http names no call")?;
            let wire: WireHttp = serde_json::from_value(request.params["request"].clone())
                .map_err(|e| format!("deps.http's request does not decode: {e}"))?;
            let flights = lock(&self.flights);
            let flight = flights
                .get(&(link.epoch, call))
                .filter(|f| f.instance == instance)
                .ok_or_else(|| format!("no call {call} of the {instance} instance is in flight"))?;
            let configured = self
                .configured(&instance)
                .ok_or_else(|| format!("the {instance} instance is not configured"))?;
            if self.forbidden.refuses(&wire.socket) {
                return Err(format!(
                    "{} is the daemon's own; no bundle reaches it",
                    wire.socket.display()
                ));
            }
            if !configured.sockets.contains(&wire.socket) {
                return Err(format!(
                    "{} is not a socket the {instance} instance's configuration names",
                    wire.socket.display()
                ));
            }
            if wire.limit > HTTP_LIMIT {
                return Err(format!("its limit {} passes 1 GiB", wire.limit));
            }
            let handle = |h: &str, want: Direction| -> Result<PathBuf, String> {
                match flight.transfers.get(h) {
                    Some((path, d)) if *d == want => Ok(path.clone()),
                    _ => Err(format!("{h:?} is not a live transfer handle of this call")),
                }
            };
            let transfer = match &wire.transfer {
                WireTransfer::InMemory => sw_compute::Transfer::InMemory,
                WireTransfer::Upload(h) => {
                    sw_compute::Transfer::Upload(handle(h, Direction::Upload)?)
                }
                WireTransfer::Download(h) => {
                    sw_compute::Transfer::Download(handle(h, Direction::Download)?)
                }
            };
            let http = configured
                .http
                .clone()
                .ok_or_else(|| format!("the {instance} instance has no client for Unix sockets"))?;
            // A timeout past the call's deadline is cut to it: the process reckons time from
            // the daemon's clock as its last request carried it.
            let mut timeout = wire.timeout();
            if let Some(deadline) = flight.deadline {
                let left = deadline.duration_since(configured.clock.now());
                timeout = timeout.min(left.max(SignedDuration::ZERO));
            }
            Ok((
                http,
                configured.clock.clone(),
                HttpRequest {
                    socket: wire.socket,
                    method: wire.method,
                    path: wire.path,
                    headers: wire.headers,
                    body: wire.body.map(|b| b.0),
                    timeout,
                    limit: usize::try_from(wire.limit).unwrap_or(usize::MAX),
                    transfer,
                },
                flight.ended.subscribe(),
                call,
            ))
        })();
        let (http, clock, exchange, mut ended, call) = match checked {
            Ok(checked) => checked,
            Err(why) => {
                let _ = link.conn.answer(request.id, Err(refused(why)));
                return;
            }
        };
        let shared = self.clone();
        let conn = link.conn.clone();
        let epoch = link.epoch;
        let program = exchange.socket.display().to_string();
        #[expect(clippy::disallowed_methods, reason = "debt(spawn): an HTTP exchange's task on the link's runtime")]
        link.runtime.spawn(async move {
            let timeout = exchange.timeout;
            let answer = tokio::select! {
                answer = bounded(clock.as_ref(), timeout, http.request(exchange)) => answer,
                () = async { let _ended = ended.wait_for(|e| *e).await.is_ok(); } => {
                    let _ = conn.answer_waiting(request.id, Err(refused("the call ended".into()))).await;
                    return;
                }
            };
            let answer = match answer {
                None => WireHttpAnswer::Unanswered(WireProcessError::Timeout {
                    program,
                    timeout_ms: i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX),
                }),
                Some(Err(error)) => WireHttpAnswer::Unanswered(WireProcessError::from(&error)),
                Some(Ok(response)) => {
                    let mut body = response.body;
                    let rest = (body.len() > PART).then(|| {
                        let tail = body.split_off(PART);
                        let handle = format!(
                            "rest-{}",
                            shared.handles.fetch_add(1, Ordering::SeqCst) + 1
                        );
                        if let Some(flight) = lock(&shared.flights).get_mut(&(epoch, call)) {
                            flight
                                .rests
                                .insert(handle.clone(), tail.chunks(PART).map(<[u8]>::to_vec).collect());
                        }
                        handle
                    });
                    WireHttpAnswer::Answered {
                        status: response.status,
                        headers: response.headers,
                        body: Bytes(body),
                        rest,
                    }
                }
            };
            let _ = conn.answer_waiting(request.id, Ok(json!(answer))).await;
        });
    }

    /// The next part of a long body.
    fn part(&self, epoch: u64, params: &Value) -> Result<Value, RpcError> {
        let rest = params["rest"].as_str().unwrap_or_default();
        let mut flights = lock(&self.flights);
        let next = flights
            .iter_mut()
            .filter(|((e, _), _)| *e == epoch)
            .find_map(|(_, f)| {
                f.rests
                    .get_mut(rest)
                    .map(|parts| (parts.pop_front(), parts.is_empty()))
            });
        match next {
            Some((Some(body), last)) => Ok(json!(WirePart {
                body: Bytes(body),
                last,
            })),
            _ => Err(RpcError {
                code: FAILED,
                message: format!("{rest:?} is no body of a call in flight"),
                data: None,
            }),
        }
    }
}

/// `future`, or none once `timeout` passes on `clock`: a manual clock's sleep wakes when the
/// clock is moved, and the host's clock uses the runtime's timer.
pub(crate) async fn bounded<T>(
    clock: &dyn Clock,
    timeout: SignedDuration,
    future: impl std::future::Future<Output = T>,
) -> Option<T> {
    if clock.manual() {
        tokio::select! {
            answer = future => Some(answer),
            () = clock.sleep(timeout) => None,
        }
    } else {
        let span = Duration::try_from(timeout).unwrap_or(Duration::ZERO);
        tokio::time::timeout(span, future).await.ok()
    }
}

/// One instance's traits over the session.
pub(crate) struct Remote {
    pub(crate) shared: Arc<Shared>,
    pub(crate) instance: InstanceId,
    constraints: Constraints,
}

fn decode<T: DeserializeOwned>(what: &str, value: Value) -> Result<T, ProviderError> {
    serde_json::from_value(value).map_err(|e| shape(what, e))
}

impl Remote {
    pub(crate) fn request(method: &'static str, params: Value) -> Request {
        Request {
            method,
            params: match params {
                Value::Object(map) => map,
                _ => Map::new(),
            },
            transfers: Vec::new(),
            output: false,
            stdin: None,
        }
    }

    pub(crate) fn write(op: &OperationContext, action: Action) -> Class {
        Class::Write {
            action,
            operation: op.attempt.operation,
            deadline: op.deadline,
        }
    }

    async fn send<T: DeserializeOwned>(
        &self,
        class: Class,
        request: Request,
    ) -> Result<T, ProviderError> {
        let what = request.method;
        let (answered, _) = self.shared.call(&self.instance, class, request).await?;
        decode(what, answered.value)
    }

    pub(crate) async fn lookup(
        &self,
        at: &LookupContext,
        asked: Asked,
    ) -> Result<Disposition, ProviderError> {
        let mut params = serde_json::to_value(&asked).map_err(|e| shape("lookup", e))?;
        if let Value::Object(map) = &mut params {
            map.insert("at".into(), json!(WireLookup::from(at)));
        }
        let (answered, _) = self
            .shared
            .call(
                &self.instance,
                Class::Lookup,
                Self::request(method::LOOKUP, params),
            )
            .await?;
        let generation = self
            .shared
            .link
            .borrow()
            .as_ref()
            .map(|l| l.generation.clone())
            .unwrap_or_default();
        let disposition: WireDisposition = decode(method::LOOKUP, answered.value)?;
        Ok(disposition.disposition(self.instance.as_str(), &generation))
    }

    fn refuses(&self, action: &Action, spec: &sw_compute::Spec) -> Result<(), ProviderError> {
        match self.constraints.refuses(spec) {
            Some(constraint) => Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!("{} cannot create {spec:?}", self.instance),
            )
            .action(action.clone())
            .constraint(constraint)
            .into()),
            None => Ok(()),
        }
    }

    fn handle(&self, path: &Path, direction: Direction) -> (String, (String, PathBuf, Direction)) {
        let handle = format!(
            "forge-transfer:{}",
            self.shared.handles.fetch_add(1, Ordering::SeqCst) + 1
        );
        (handle.clone(), (handle, path.to_path_buf(), direction))
    }
}

impl Inventory for Remote {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(self.send(
            Class::Read,
            Self::request(method::INVENTORY, json!({"query": query})),
        ))
    }
}

impl Allocator for Remote {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        if let AllocationRequest::Create { spec, .. } = &request {
            self.refuses(&Action::CREATE, spec)?;
        }
        Ok(AllocationPlan {
            request,
            detail: json!({"instance": self.instance}),
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let action = plan.request.action();
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                method::ALLOCATE,
                json!({"op": WireOp::from(op), "request": plan.request}),
            ),
        ))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.lookup(at, Asked::allocation(request)))
    }
}

impl Lifecycle for Remote {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let action = Action::named(request.action.to_string());
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                method::TRANSITION,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.lookup(at, Asked::transition(request)))
    }

    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move {
            let _: Value = self
                .send(
                    Self::write(op, Action::named("adopt")),
                    Self::request(
                        method::ADOPT,
                        json!({"op": WireOp::from(op), "resource": resource}),
                    ),
                )
                .await?;
            Ok(())
        })
    }
}

#[path = "remote_output.rs"]
mod remote_output;
pub(crate) use remote_output::{First, RunOutput};

impl Captures for Remote {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        if let CaptureRequest::Restore {
            into: RestoreInto::New { spec, .. },
            ..
        } = request
        {
            self.refuses(&Action::RESTORE, spec)?;
        }
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let action = request.action();
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                method::CAPTURE,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.lookup(at, Asked::capture(request)))
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        self.shared.provider.sealed(capture)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        let (handle, transfer) = self.handle(into, Direction::Download);
        let mut request = Self::request(
            method::EXPORT,
            json!({"op": WireOp::from(op), "capture": capture, "into": handle}),
        );
        request.transfers.push(transfer);
        Box::pin(self.send(Self::write(op, Action::named("export")), request))
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let (handle, transfer) = self.handle(from, Direction::Upload);
        let mut request = Self::request(
            method::IMPORT,
            json!({"op": WireOp::from(op), "from": handle}),
        );
        request.transfers.push(transfer);
        Box::pin(self.send(Self::write(op, Action::named("import")), request))
    }
}

#[path = "remote_read.rs"]
mod remote_read;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::future::Future;
    use std::sync::atomic::AtomicUsize;
    use sw_kernel_types::SchemaDoc;
    use tokio::io::BufReader;

    pub(crate) fn session() -> Session {
        let member = json!({
            "kind": "k",
            "verbs": ["inventory"],
            "constraints": {"architectures": ["amd64"], "isolation": "container", "persistence": "persistent", "allocation": "allocate", "hosts": []},
            "class": "evidence_only",
        });
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema");
        Session::new(
            Provider::read("k", &member, schema).expect("a role"),
            Forbidden::default(),
        )
    }

    /// Counts each time the session asks the module host to start the bundle.
    pub(crate) fn asks(session: &Session) -> Arc<AtomicUsize> {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        session.on_idle(Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        }));
        asked
    }

    /// Attaches a process that has died: its peer is gone, and the link stays set until the
    /// test detaches it, as the module host's router does once it sees the end.
    pub(crate) async fn dead(session: &Session) -> u64 {
        let (ours, theirs) = tokio::io::duplex(64);
        drop(theirs);
        let (read, write) = tokio::io::split(ours);
        let (conn, _inbox) = Conn::open(BufReader::new(read), write);
        let epoch = session
            .attach(conn.clone(), Arc::new(Limit::new(1)), "g".into(), None)
            .await
            .expect("attached");
        // A call written to the dead process fails before the detach.
        assert!(matches!(
            conn.call(method::LOOKUP, json!({})).await,
            Err(CallError::Ended(_))
        ));
        epoch
    }

    /// Polls `future` once and answers whether it still waits.
    pub(crate) async fn waits<F: Future + Unpin>(future: &mut F) -> bool {
        tokio::select! {
            biased;
            _ = future => false,
            () = std::future::ready(()) => true,
        }
    }

    /// F195: a lookup whose process died before the router detached it waits for a newer
    /// process. Its wake finds the dead link still set and asks nothing, so the detach must
    /// lead to an ask, and at once, not when the lookup has waited out `LOOKUP_WAIT`.
    #[tokio::test]
    async fn a_lookup_past_a_dead_process_asks_for_another_once_it_is_detached() {
        let session = session();
        let asked = asks(&session);
        let epoch = dead(&session).await;
        let mut lookup = Box::pin(session.shared.link(LOOKUP_WAIT, Some(epoch)));
        assert!(waits(&mut lookup).await, "a lookup found a process");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "asked with a link set");
        session.detach(epoch);
        assert!(waits(&mut lookup).await, "a lookup found a process");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "nothing asked the module host for a process after the detach"
        );
    }

    /// F195, under the throttle: the dead process was the one an ask just started, so the
    /// ask after its detach comes within `WAKE_EVERY` of that ask, and is not lost to it.
    #[tokio::test]
    async fn the_ask_after_a_detach_is_not_lost_to_the_ask_that_started_the_process() {
        let session = session();
        let asked = asks(&session);
        assert!(session.shared.link(Duration::ZERO, None).await.is_none());
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "a call with no process asks"
        );
        let epoch = dead(&session).await;
        let mut lookup = Box::pin(session.shared.link(LOOKUP_WAIT, Some(epoch)));
        assert!(waits(&mut lookup).await, "a lookup found a process");
        session.detach(epoch);
        assert!(waits(&mut lookup).await, "a lookup found a process");
        assert_eq!(
            asked.load(Ordering::SeqCst),
            2,
            "nothing asked the module host for a process after the detach"
        );
    }

    /// F195's bounds: a detach with no call waiting asks nothing, and the bundle stays idle;
    /// a detach of an old process, after a newer one linked, asks nothing; many lookups
    /// waiting past one dead process ask once between them.
    #[tokio::test]
    async fn a_detach_asks_once_for_its_waiters_and_never_without_one() {
        let session = session();
        let asked = asks(&session);
        let alone = dead(&session).await;
        session.detach(alone);
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "asked with nothing waiting"
        );
        let old = dead(&session).await;
        let newer = dead(&session).await;
        let mut lookups: Vec<_> = (0..3)
            .map(|_| Box::pin(session.shared.link(LOOKUP_WAIT, Some(newer))))
            .collect();
        for lookup in &mut lookups {
            assert!(waits(lookup).await, "a lookup found a process");
        }
        session.detach(old);
        for lookup in &mut lookups {
            assert!(waits(lookup).await, "a lookup found a process");
        }
        assert_eq!(
            asked.load(Ordering::SeqCst),
            0,
            "an old process's detach asked"
        );
        session.detach(newer);
        for lookup in &mut lookups {
            assert!(waits(lookup).await, "a lookup found a process");
        }
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "the waiters asked other than once"
        );
    }
}
