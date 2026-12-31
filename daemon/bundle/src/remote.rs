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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Clock, Constraints, Deps, ExportedCapture, Factory,
    HttpRequest, ImportedCapture, Instance, InstanceConfig, InstanceId, Lifecycle, LookupContext,
    OperationContext, ProviderError, ProviderRefusal, RestoreInto, TransitionReceipt,
    TransitionRequest, UnixHttp, Verb, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, OperationId, Reason};
use tokio::sync::{OwnedSemaphorePermit, watch};

use crate::availability::{
    AvailabilityCell, AvailabilityHandle, CallBudget, LinkFailure, map_link_failure,
};
pub use crate::docker_socket::Forbidden;
use crate::docker_socket::{SocketResolutionError, resolve_allowed_socket};
use crate::frame::{CallError, Conn, Detail, FAILED, Incoming, Listen, RpcError};
use crate::limit::{Busy, Calls, Limit, READ_WAIT};
use crate::role::{AllowedSocket, Provider};
use crate::wire::{
    self, Asked, HTTP_LIMIT, Method, WireDisposition, WireHttp, WireHttpAnswer, WireLookup, WireOp,
    WireProcessError, method,
};

/// How long a lookup waits, in all, for the process to serve again after it died.
pub const LOOKUP_WAIT: Duration = Duration::from_secs(30);

/// How long `instance.configure` may take.
pub const CONFIGURE_TIMEOUT: Duration = Duration::from_secs(10);

/// The reasons a call that ran nothing takes.
pub const NOT_RUNNING: Reason = Reason::new("SW_EXTENSION_NOT_RUNNING");
pub const BUSY: Reason = Reason::new("SW_EXTENSION_BUSY");

/// One instance as the session configures it on each process, and serves its exchanges.
pub(crate) struct Configured {
    pub(crate) configuration: Value,
    pub(crate) http: Option<Arc<dyn UnixHttp>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) sockets: Vec<AllowedSocket>,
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
    /// The process's own broker socket announced in `hello`, allowed through `deps.http`
    /// even when it resides under `forbidden.state` (mirrors `role_session`).
    pub(crate) broker_socket: Option<PathBuf>,
}

/// How the module host ends a process as a crash does: its whole process group killed.
pub type End = Arc<dyn Fn() + Send + Sync>;

/// How the module host is asked to start the bundle when a call finds no process serving.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// How often a call that finds no process serving asks the module host again.
pub const WAKE_EVERY: Duration = Duration::from_secs(2);

/// The direction of a transfer handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Upload,
    Download,
}

/// One call in flight, as the daemon serves the exchanges its process asks for.
pub(crate) struct Flight {
    pub(crate) instance: InstanceId,
    pub(crate) deadline: Option<Timestamp>,
    pub(crate) transfers: HashMap<String, (PathBuf, Direction)>,
    /// Set when the call ends: every exchange it still waits on answers that it ended.
    pub(crate) ended: watch::Sender<bool>,
}

pub(crate) struct Shared {
    pub(crate) provider: Provider,
    pub(crate) forbidden: Forbidden,
    /// Whether the bundle is a third party's the operator does not trust: every answer and
    /// failure of its process passes the text rule (K4, [`crate::text`]).
    pub(crate) third_party: bool,
    pub(crate) link: watch::Sender<Option<Link>>,
    pub(crate) link_guard: Mutex<()>,
    pub(crate) availability: Arc<AvailabilityCell>,
    pub(crate) instances: Mutex<BTreeMap<InstanceId, Arc<Configured>>>,
    pub(crate) transfer_caps: Mutex<BTreeMap<InstanceId, sw_compute::TransferCapabilities>>,
    pub(crate) force_stop_instances: Mutex<BTreeSet<InstanceId>>,
    pub(crate) flights: Mutex<HashMap<(u64, i64), Flight>>,
    pub(crate) epochs: AtomicU64,
    handles: AtomicU64,
    /// Asks the module host to start the bundle, and when it last asked.
    wake: Mutex<Option<Wake>>,
    pub(crate) woken: Mutex<Option<std::time::Instant>>,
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

pub(crate) fn not_running(action: &Action, why: impl std::fmt::Display) -> ProviderError {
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
                link_guard: Mutex::new(()),
                availability: Arc::new(AvailabilityCell::new()),
                instances: Mutex::default(),
                transfer_caps: Mutex::default(),
                force_stop_instances: Mutex::default(),
                flights: Mutex::default(),
                epochs: AtomicU64::new(0),
                handles: AtomicU64::new(0),
                wake: Mutex::default(),
                woken: Mutex::default(),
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
        self.attach_with_broker(conn, limit, generation, end, None)
            .await
    }

    /// Like [`Self::attach`], also recording the process's own broker socket announced in
    /// `hello` so confined provider bundles (such as `[.Stdio]` Blood providers) can reach
    /// their broker listener via `deps.http` without opening sockets directly.
    pub async fn attach_with_broker(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
        broker_socket: Option<PathBuf>,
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
            broker_socket,
        };
        let instances: Vec<InstanceId> = lock(&self.shared.instances).keys().cloned().collect();
        for instance in instances {
            self.shared
                .configure(&link, &instance)
                .await
                .map_err(|e| e.to_string())?;
        }
        self.shared.publish_link(link)?;
        Ok(epoch)
    }

    pub fn availability(&self) -> AvailabilityHandle {
        self.shared.availability.handle()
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
        {
            let _guard = lock(&self.shared.link_guard);
            self.shared.link.send_if_modified(|link| {
                if link.as_ref().is_some_and(|l| l.epoch == epoch) {
                    // The process an earlier ask started has ended: that ask throttles no other.
                    (*link, *lock(&self.shared.woken)) = (None, None);
                    true
                } else {
                    false
                }
            });
            self.shared.availability.mark_detached(epoch);
        }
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

    /// Serves one request the process of `epoch` sent: `deps.http`.
    /// Answers false for any other method, which the caller answers.
    pub fn serve(&self, epoch: u64, request: &Incoming) -> bool {
        let link = self.shared.link.borrow().clone();
        let Some(link) = link.filter(|l| l.epoch == epoch) else {
            return request.method == method::HTTP;
        };
        match request.method.as_str() {
            method::HTTP => {
                self.shared.http(&link, request.clone());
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
            sockets: provider.allowed_sockets(&config.configuration),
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
    if provider.file_transfer {
        instance.file_transfer = Some(remote.clone());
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
    pub(crate) fn action(&self) -> Action {
        match self {
            Class::Write { action, .. } => action.clone(),
            Class::Read | Class::Lookup => Action::INVENTORY,
        }
    }

    pub(crate) fn calls(&self) -> Calls {
        match self {
            Class::Lookup => Calls::Lookup,
            Class::Read | Class::Write { .. } => Calls::Verb,
        }
    }

    pub(crate) fn operation(&self) -> Option<OperationId> {
        match self {
            Class::Write { operation, .. } => Some(*operation),
            Class::Read | Class::Lookup => None,
        }
    }

    pub(crate) fn deadline(&self) -> Option<Timestamp> {
        match self {
            Class::Write { deadline, .. } => *deadline,
            Class::Read | Class::Lookup => None,
        }
    }
}

/// A call written to the process and not yet answered. Dropped unanswered, it asks the
/// process to cancel the call and forgets it.
pub(crate) struct Written {
    pub(crate) shared: Arc<Shared>,
    pub(crate) link: Link,
    pub(crate) id: i64,
    pub(crate) sent: bool,
    pub(crate) answered: bool,
    pub(crate) _permit: Option<OwnedSemaphorePermit>,
}

impl Written {
    pub(crate) fn mark_sent(&mut self) {
        self.sent = true;
    }

    pub(crate) fn done(mut self) {
        self.answered = true;
    }
}

impl Drop for Written {
    fn drop(&mut self) {
        if self.sent && !self.answered {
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
/// for output, and optional pre-populated stdin to stream on `stream.chunk` right after opening
/// the call.
pub(crate) struct Request {
    pub(crate) method: &'static str,
    pub(crate) params: Map<String, Value>,
    pub(crate) transfers: Vec<(String, PathBuf, Direction)>,
    pub(crate) output: bool,
    pub(crate) stdin: Option<Vec<u8>>,
    pub(crate) stdin_stream: bool,
}

/// Handle returned alongside `RunOutput` when `executor.run` opens a bidirectional stream.
pub(crate) struct StdinLink {
    pub(crate) conn: Conn,
    pub(crate) token: String,
}

/// A call's answer, and what it holds while a run's output still comes.
pub(crate) struct Answered {
    pub(crate) value: Value,
}

impl Shared {
    pub(crate) fn configured(&self, instance: &InstanceId) -> Option<Arc<Configured>> {
        lock(&self.instances).get(instance).cloned()
    }

    /// Asks the module host to start the bundle, at most once each [`WAKE_EVERY`], when no
    /// process serves.
    fn wake(&self) {
        if self.link.borrow().is_some() || !self.availability.state().can_wake() {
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
    #[cfg(test)]
    pub(crate) async fn link(&self, wait: Duration, after: Option<u64>) -> Option<Link> {
        self.link_checked(wait, after).await.ok()
    }

    pub(crate) async fn link_checked(
        &self,
        wait: Duration,
        after: Option<u64>,
    ) -> Result<Link, LinkFailure> {
        self.availability
            .wait_for_link(
                &self.link,
                &self.provider.bundle,
                wait,
                after,
                |l| l.epoch,
                || self.wake(),
            )
            .await
    }

    /// Sends one call for `instance` and answers the process's answer, waiting for a
    /// process that serves and a place, as its class says. A third party's call is sent
    /// `provider.call.v1` as its capability, and its answer and failure pass the text rule.
    pub(crate) async fn call(
        self: &Arc<Self>,
        instance: &InstanceId,
        class: Class,
        mut request: Request,
    ) -> Result<(Answered, Option<(RunOutput, Option<StdinLink>)>), ProviderError> {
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
                output.map(|(mut output, stdin)| {
                    output.third_party = true;
                    (output, stdin)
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
    ) -> Result<(Answered, Option<(RunOutput, Option<StdinLink>)>), ProviderError> {
        let action = class.action();
        let clock = self.clock(instance);
        let wait_cap = match class {
            Class::Lookup => LOOKUP_WAIT,
            Class::Read | Class::Write { .. } => READ_WAIT,
        };
        let budget = CallBudget::for_session(class.deadline(), wait_cap, clock.as_ref());
        let mut after = None;
        loop {
            let left = budget.remaining_wait(clock.as_ref());
            let link = {
                let _w = self.wait_stage(request.method, "link", clock.as_ref());
                self.link_checked(left, after).await
            }
            .map_err(|failure| {
                map_link_failure(
                    failure,
                    &self.provider.bundle,
                    &action,
                    matches!(class, Class::Lookup) && after.is_some(),
                    LOOKUP_WAIT,
                    left,
                    &self.availability,
                )
            })?;
            let cfg_wait = CONFIGURE_TIMEOUT.min(budget.remaining_wait(clock.as_ref()));
            {
                let _w = self.wait_stage(request.method, "configure", clock.as_ref());
                self.configure_within(&link, instance, cfg_wait).await?;
            }
            let permit_wait = budget.remaining_wait(clock.as_ref());
            let permit = {
                let _w = self.wait_stage(request.method, "permit", clock.as_ref());
                link.limit.place_for(class.calls(), permit_wait).await
            }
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
                    deadline: budget.effective_deadline(clock.as_ref()),
                    transfers: request
                        .transfers
                        .iter()
                        .map(|(h, p, d)| (h.clone(), (p.clone(), *d)))
                        .collect(),
                    ended,
                },
            );
            let mut params = request.params.clone();
            params.insert("instance".into(), json!(instance));
            wire::attach_call_meta(&mut params, clock.as_ref(), class.operation());
            let stdin_token = (request.stdin.is_some() || request.stdin_stream)
                .then(|| format!("run-{}-{id}/stdin", link.epoch));
            if let Some(token) = &stdin_token {
                params.insert("stdin_stream".into(), json!(token));
            }
            let output = request.output.then(|| link.conn.listen(&Listen::Call(id)));
            let mut written = Written {
                shared: self.clone(),
                link: link.clone(),
                id,
                sent: false,
                answered: false,
                _permit: permit,
            };
            let send_left = budget.remaining_wait(clock.as_ref());
            if send_left.is_zero() {
                drop(written);
                return Err(not_running(
                    &action,
                    format!(
                        "the {} process did not accept {} within {} ms",
                        self.provider.bundle,
                        request.method,
                        budget.reported_ms()
                    ),
                ));
            }
            let pending = {
                let _w = self.wait_stage(request.method, "send", clock.as_ref());
                tokio::time::timeout(
                    send_left,
                    link.conn
                        .call_as_waiting(id, request.method, Value::Object(params)),
                )
                .await
            };
            let pending = match pending {
                Ok(Ok(pending)) => {
                    written.mark_sent();
                    pending
                }
                Ok(Err(CallError::Ended(_))) if matches!(class, Class::Lookup) => {
                    after = Some(link.epoch);
                    continue;
                }
                Ok(Err(error)) => {
                    return Err(not_running(
                        &action,
                        format!("the {} process: {error}", self.provider.bundle),
                    ));
                }
                Err(_) => {
                    drop(written);
                    return Err(not_running(
                        &action,
                        format!(
                            "the {} process did not accept {} within {} ms",
                            self.provider.bundle,
                            request.method,
                            budget.reported_ms()
                        ),
                    ));
                }
            };
            if let (Some(stdin), Some(token)) = (&request.stdin, &stdin_token) {
                let _w = self.wait_stage(request.method, "stream", clock.as_ref());
                crate::remote_exchange::send_stream_chunks(
                    &link.conn,
                    token,
                    stdin,
                    (clock.as_ref(), &budget),
                    &action,
                )
                .await?;
            }
            if let Some(output) = output {
                let stdin_link = (request.stdin_stream && request.stdin.is_none())
                    .then_some(stdin_token)
                    .flatten()
                    .map(|token| StdinLink {
                        conn: link.conn.clone(),
                        token,
                    });
                return Ok((
                    Answered { value: Value::Null },
                    Some((
                        RunOutput::new(
                            output,
                            Box::pin(pending),
                            written,
                            class,
                            self.provider.bundle.clone(),
                            clock,
                            budget.attempt(),
                        ),
                        stdin_link,
                    )),
                ));
            }
            let answer = self
                .await_reply(
                    pending,
                    written,
                    &class,
                    request.method,
                    (clock.as_ref(), &budget),
                )
                .await?;
            match answer {
                Ok(value) => return Ok((Answered { value }, None)),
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
                        tracing::warn!(
                            bundle = %self.provider.bundle,
                            %ended,
                            "a lookup's process ended; the lookup waits for it to serve again"
                        );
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
        let checked = (|| -> Result<_, SocketResolutionError> {
            let deny = SocketResolutionError::Refused;
            let instance: InstanceId =
                serde_json::from_value(request.params["instance"].clone())
                    .map_err(|e| deny(format!("deps.http names no instance: {e}")))?;
            let call = request.params["call"]
                .as_i64()
                .ok_or_else(|| deny("deps.http names no call".into()))?;
            let wire: WireHttp = serde_json::from_value(request.params["request"].clone())
                .map_err(|e| deny(format!("deps.http's request does not decode: {e}")))?;
            let flights = lock(&self.flights);
            let flight = flights
                .get(&(link.epoch, call))
                .filter(|f| f.instance == instance)
                .ok_or_else(|| {
                    deny(format!(
                        "no call {call} of the {instance} instance is in flight"
                    ))
                })?;
            let configured = self
                .configured(&instance)
                .ok_or_else(|| deny(format!("the {instance} instance is not configured")))?;
            let is_own_broker = link
                .broker_socket
                .as_ref()
                .is_some_and(|s| s == &wire.socket)
                && self.forbidden.socket.as_deref() != Some(wire.socket.as_path());
            let socket = if is_own_broker {
                wire.socket.clone()
            } else {
                resolve_allowed_socket(
                    &instance,
                    &configured.sockets,
                    &wire.socket,
                    &self.forbidden,
                )?
            };
            if wire.limit > HTTP_LIMIT {
                return Err(deny(format!("its limit {} passes 1 GiB", wire.limit)));
            }
            let transfer =
                crate::remote_exchange::resolve_wire_transfer(&wire.transfer, &flight.transfers)
                    .map_err(deny)?;
            let http = configured.http.clone().ok_or_else(|| {
                deny(format!(
                    "the {instance} instance has no client for Unix sockets"
                ))
            })?;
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
                    socket,
                    method: wire.method,
                    path: wire.path,
                    headers: wire.headers,
                    body: wire.body.map(|b| b.0),
                    timeout,
                    limit: usize::try_from(wire.limit).unwrap_or(usize::MAX),
                    transfer,
                },
                flight.ended.subscribe(),
            ))
        })();
        let (http, clock, exchange, mut ended) = match checked {
            Ok(checked) => checked,
            Err(SocketResolutionError::Refused(why)) => {
                let _ = link.conn.answer(request.id, Err(refused(why)));
                return;
            }
            Err(SocketResolutionError::Unavailable { program, message }) => {
                let answer = WireHttpAnswer::Unanswered(WireProcessError::Io { program, message });
                let _ = link.conn.answer(request.id, Ok(json!(answer)));
                return;
            }
        };
        let conn = link.conn.clone();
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
                    match crate::role_http::stream_http_response(&conn, request.id, response).await {
                        Ok(answered) => answered,
                        Err(err) => {
                            let _ = conn
                                .answer_waiting(
                                    request.id,
                                    Err(refused(format!("deps.http body stream failed: {err}"))),
                                )
                                .await;
                            return;
                        }
                    }
                }
            };
            let _ = conn.answer_waiting(request.id, Ok(json!(answer))).await;
        });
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
            stdin_stream: false,
        }
    }

    pub(crate) fn write(op: &OperationContext, action: Action) -> Class {
        Class::Write {
            action,
            operation: op.attempt.operation,
            deadline: op.deadline,
        }
    }

    pub(crate) async fn send<T: DeserializeOwned>(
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
        let expected_generation = match &plan.request {
            AllocationRequest::Delete { generation, .. } => Some(*generation),
            AllocationRequest::Create { .. } => None,
        };
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                Method::AllocatorApply.name(),
                json!({"op": WireOp::fenced(op, expected_generation), "request": plan.request}),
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
    fn supports_force_stop(&self) -> bool {
        lock(&self.shared.force_stop_instances).contains(&self.instance)
    }

    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let action = Action::named(request.action.to_string());
        let expected_generation = request.generation;
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                Method::LifecycleTransition.name(),
                json!({"op": WireOp::fenced(op, expected_generation), "request": request}),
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
        let expected_generation = match &request {
            CaptureRequest::Capture { generation, .. } => *generation,
            CaptureRequest::Restore { .. } | CaptureRequest::Retire { .. } => None,
        };
        Box::pin(self.send(
            Self::write(op, action),
            Self::request(
                Method::CapturesApply.name(),
                json!({"op": WireOp::fenced(op, expected_generation), "request": request}),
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

    #[tokio::test]
    async fn commit_swap_updates_availability_and_old_detach_keeps_new_epoch_serving() {
        let session = session();
        let e1 = dead(&session).await;
        assert_eq!(
            session.availability().state(),
            crate::BundleAvailability::Serving {
                epoch: e1,
                generation: "g".into(),
            }
        );

        let (a, b) = tokio::io::duplex(64);
        let (c, d) = tokio::io::duplex(64);
        let (conn2, _inbox2) = Conn::open(BufReader::new(a), c);
        drop((b, d));
        let e2 = session.shared.epochs.fetch_add(1, Ordering::SeqCst) + 1;
        let link2 = Link {
            conn: conn2,
            limit: Arc::new(Limit::new(1)),
            generation: "g2".into(),
            epoch: e2,
            runtime: tokio::runtime::Handle::current(),
            configured: Arc::default(),
            end: None,
            broker_socket: None,
        };
        let prev = session
            .shared
            .publish_link(link2)
            .expect("publish epoch 2")
            .expect("replaced epoch 1");
        assert_eq!(prev.epoch, e1);
        assert_eq!(
            session.availability().state(),
            crate::BundleAvailability::Serving {
                epoch: e2,
                generation: "g2".into(),
            }
        );

        // Old supervisor detaching epoch 1 MUST NOT downgrade availability to Idle!
        session.detach(e1);
        assert_eq!(
            session.availability().state(),
            crate::BundleAvailability::Serving {
                epoch: e2,
                generation: "g2".into(),
            }
        );

        // Reverse-order attach with stale epoch 1 MUST be refused and never overwrite epoch 2.
        let (a3, b3) = tokio::io::duplex(64);
        let (c3, d3) = tokio::io::duplex(64);
        let (conn_stale, _inbox_stale) = Conn::open(BufReader::new(a3), c3);
        drop((b3, d3));
        let stale = Link {
            conn: conn_stale,
            limit: Arc::new(Limit::new(1)),
            generation: "g-stale".into(),
            epoch: e1,
            runtime: tokio::runtime::Handle::current(),
            configured: Arc::default(),
            end: None,
            broker_socket: None,
        };
        assert!(session.shared.publish_link(stale).is_err());
        assert_eq!(
            session.availability().state(),
            crate::BundleAvailability::Serving {
                epoch: e2,
                generation: "g2".into(),
            }
        );
    }

    #[tokio::test]
    async fn deps_http_allows_attached_broker_socket_under_state_dir_but_refuses_daemon_and_other_sockets()
     {
        use sw_compute::{
            Deps, HttpRequest, HttpResponse, InstanceConfig, ProcessError, ProviderKind, UnixHttp,
        };

        #[derive(Debug)]
        struct RecordingHttp(AtomicUsize);
        impl UnixHttp for RecordingHttp {
            fn request(
                &self,
                req: HttpRequest,
            ) -> std::pin::Pin<
                Box<dyn Future<Output = Result<HttpResponse, ProcessError>> + Send + '_>,
            > {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    Ok(HttpResponse {
                        status: 200,
                        headers: vec![("x-socket".into(), req.socket.display().to_string())],
                        body: b"ok".to_vec(),
                    })
                })
            }
        }

        let state_dir = PathBuf::from("/tmp/sw-test-state-remote-broker");
        let daemon_sock = state_dir.join("sw-api.sock");
        let broker_sock = state_dir.join("extensions/123/op/broker.sock");
        let sibling_sock = state_dir.join("extensions/123/other/broker.sock");

        let member = json!({
            "kind": "boat",
            "verbs": ["inventory"],
            "constraints": {
                "architectures": ["amd64"],
                "isolation": "vm",
                "persistence": "persistent",
                "allocation": "allocate",
                "hosts": []
            },
            "class": "evidence_only",
        });
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let session = Session::new(
            Provider::read("sw-kind-boat", &member, schema).expect("provider"),
            Forbidden {
                socket: Some(daemon_sock.clone()),
                state: Some(state_dir.clone()),
            },
        );
        let http = Arc::new(RecordingHttp(AtomicUsize::new(0)));
        let factory = session.factory();
        let instance_id = InstanceId::new("boat").expect("instance id");
        let config = InstanceConfig {
            id: instance_id.clone(),
            kind: ProviderKind::new("boat").expect("provider kind"),
            configuration: json!({}),
        };
        let mut deps = Deps::clock(Arc::new(sw_compute::SystemClock));
        deps.http = Some(http.clone());
        let _instance = (factory.build)(&factory, &config, &deps).expect("build instance");

        // Pair a live duplex Conn and drive the process side to accept configure and issue deps.http.
        let (host_io, proc_io) = tokio::io::duplex(64 * 1024);
        let (host_r, host_w) = tokio::io::split(host_io);
        let (proc_r, proc_w) = tokio::io::split(proc_io);
        let (host_conn, mut host_inbox) = Conn::open(BufReader::new(host_r), host_w);
        let (proc_conn, mut proc_inbox) = Conn::open(BufReader::new(proc_r), proc_w);

        let proc_configure = tokio::spawn(async move {
            let req = proc_inbox.requests.recv().await.expect("configure request");
            assert_eq!(req.method, method::CONFIGURE);
            proc_conn
                .answer(req.id, Ok(json!({})))
                .expect("answer configure");
            (proc_conn, proc_inbox)
        });

        let epoch = session
            .attach_with_broker(
                host_conn,
                Arc::new(Limit::new(2)),
                "gen-blood".into(),
                None,
                Some(broker_sock.clone()),
            )
            .await
            .expect("attach with broker");
        let (proc_conn, _proc_inbox) = proc_configure.await.expect("configure task");

        // Register a synthetic in-flight call so deps.http passes flight lookup.
        let (ended_tx, _ended_rx) = watch::channel(false);
        lock(&session.shared.flights).insert(
            (epoch, 7),
            Flight {
                instance: instance_id.clone(),
                deadline: None,
                transfers: HashMap::new(),
                ended: ended_tx,
            },
        );

        let serve_session = session.clone();
        let router = tokio::spawn(async move {
            while let Some(incoming) = host_inbox.requests.recv().await {
                assert!(serve_session.serve(epoch, &incoming));
            }
        });

        let make_params = |sock: &PathBuf| {
            json!({
                "instance": "boat",
                "call": 7,
                "request": {
                    "socket": sock,
                    "method": "GET",
                    "path": "/boat/sandboxes",
                    "headers": [],
                    "timeout_ms": 5000,
                    "limit": 65536,
                    "transfer": "in_memory"
                }
            })
        };

        // 1. Own broker socket under forbidden.state MUST succeed.
        let ok = proc_conn
            .call(method::HTTP, make_params(&broker_sock))
            .await
            .expect("own broker socket allowed");
        assert_eq!(ok["answered"]["status"], 200);
        assert_eq!(http.0.load(Ordering::SeqCst), 1);

        // 2. Sibling bundle's socket under forbidden.state MUST be refused.
        let sibling_err = proc_conn
            .call(method::HTTP, make_params(&sibling_sock))
            .await
            .expect_err("sibling socket refused");
        assert!(sibling_err.to_string().contains("daemon's own"));

        // 3. Daemon's own API socket MUST be refused.
        let daemon_err = proc_conn
            .call(method::HTTP, make_params(&daemon_sock))
            .await
            .expect_err("daemon socket refused");
        assert!(daemon_err.to_string().contains("daemon's own"));
        assert_eq!(http.0.load(Ordering::SeqCst), 1);

        session.detach(epoch);
        drop(proc_conn);
        drop(_proc_inbox);
        router.abort();
    }
}
