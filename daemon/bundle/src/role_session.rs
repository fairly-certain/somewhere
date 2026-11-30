//! Shared daemon-side RPC session for Protocol 2 role adapters (`RemoteTicketSource`,
//! `RemoteCodeHost`, and `RemoteArtifactRegistry`).
//!
//! Mirrors [`crate::remote::Session`] for role subprocesses:
//! - Holds one live process link (`Conn` + [`Limit`] + Generation + epoch + optional [`End`]).
//! - Acquires concurrency permits via [`Limit`] (`Calls::Verb` vs `Calls::Lookup`).
//! - Wakes an idle bundle via [`Wake`], throttled on [`Clock::awake`] (never wall-clock sleeps).
//! - Maps pre-write `NotRunning` to `SW_EXTENSION_NOT_RUNNING`, mid-read process death to
//!   `SW_PROVIDER_READ_FAILED`, mid-write process death to [`ProviderError::OutcomeUnknown`]
//!   (never re-sending writes), and mid-lookup process death to a bounded retry once a newer
//!   process attaches.
//! - Passes answers and errors from untrusted third-party bundles through [`crate::text`].
//! - Serves `deps.http` / `deps.http.part` broker socket forwarding via [`crate::role_http`].

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sw_compute::{Action, Clock, ProviderError, ProviderRefusal, SystemClock, UnixHttp, reason};
use sw_kernel_types::OperationId;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tokio::task::JoinSet;

use crate::frame::{CallError, Conn, Incoming};
use crate::limit::{Busy, Calls, Limit, READ_WAIT};
use crate::remote::{BUSY, End, Forbidden, LOOKUP_WAIT, NOT_RUNNING, WAKE_EVERY, Wake};
use crate::role_http::{reply_timeout_error, send_stream_parts, serve_http, serve_http_part};
use crate::wire::{self, method};

/// Maximum consecutive process deaths a single lookup will retry across before failing.
const MAX_LOOKUP_RETRIES: usize = 16;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn not_running(action: &Action, why: impl std::fmt::Display) -> ProviderError {
    ProviderRefusal::new(NOT_RUNNING, format!("{why}; nothing ran"))
        .action(action.clone())
        .into()
}

fn decode<T: DeserializeOwned>(what: &str, value: Value) -> Result<T, ProviderError> {
    serde_json::from_value(value).map_err(|e| {
        wire::protocol_error(format!(
            "the process's answer to {what} does not decode: {e}"
        ))
    })
}

/// How a role call behaves when its process ends after the request was written.
#[derive(Debug, Clone)]
pub(crate) enum RoleCallClass {
    /// A read: mid-flight death returns `SW_PROVIDER_READ_FAILED`.
    Read { action: Action },
    /// A write: mid-flight death returns `OutcomeUnknown` and is never re-sent automatically.
    Write {
        action: Action,
        operation: OperationId,
    },
    /// A lookup: uses dedicated lookup permits and waits for a restarted process up to `lookup_wait`.
    Lookup { action: Action },
}

impl RoleCallClass {
    fn action(&self) -> Action {
        match self {
            Self::Read { action } | Self::Write { action, .. } | Self::Lookup { action } => {
                action.clone()
            }
        }
    }

    fn calls(&self) -> Calls {
        match self {
            Self::Lookup { .. } => Calls::Lookup,
            Self::Read { .. } | Self::Write { .. } => Calls::Verb,
        }
    }

    fn operation(&self) -> Option<OperationId> {
        match self {
            Self::Write { operation, .. } => Some(*operation),
            Self::Read { .. } | Self::Lookup { .. } => None,
        }
    }
}

/// Optional streamed binary payload sent as chunk notifications before the request frame.
pub(crate) struct StreamPayload<'a> {
    pub(crate) part_method: &'static str,
    pub(crate) field: &'static str,
    pub(crate) bytes: &'a [u8],
}

#[derive(Clone)]
pub(crate) struct RoleLink {
    pub(crate) conn: Conn,
    pub(crate) limit: Arc<Limit>,
    pub(crate) generation: String,
    pub(crate) epoch: u64,
    pub(crate) runtime: tokio::runtime::Handle,
    pub(crate) end: Option<End>,
    pub(crate) broker_socket: Option<PathBuf>,
}

pub(crate) struct RoleFlight {
    pub(crate) rests: HashMap<String, VecDeque<Vec<u8>>>,
    pub(crate) ended: watch::Sender<bool>,
}

pub(crate) struct RoleShared {
    pub(crate) bundle: String,
    pub(crate) forbidden: Forbidden,
    third_party: bool,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) http: Option<Arc<dyn UnixHttp>>,
    pub(crate) allowed_sockets: Vec<PathBuf>,
    read_wait: Duration,
    lookup_wait: Duration,
    call_timeout: Duration,
    link: watch::Sender<Option<RoleLink>>,
    pub(crate) flights: Mutex<HashMap<(u64, i64), RoleFlight>>,
    pub(crate) http_tasks: Mutex<JoinSet<()>>,
    epochs: AtomicU64,
    pub(crate) handles: AtomicU64,
    wake: Mutex<Option<Wake>>,
    woken: Mutex<Option<Duration>>,
}

/// Shared daemon-side session for one or more role adapters backed by a Protocol 2 subprocess.
#[derive(Clone)]
pub struct RoleSession {
    shared: Arc<RoleShared>,
}

impl std::fmt::Debug for RoleSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoleSession")
            .field("bundle", &self.shared.bundle)
            .field("third_party", &self.shared.third_party)
            .field("serving", &self.shared.link.borrow().is_some())
            .finish()
    }
}

/// Builder options for constructing a [`RoleSession`].
#[derive(Debug)]
pub struct RoleSessionOptions {
    pub forbidden: Forbidden,
    pub third_party: bool,
    pub clock: Arc<dyn Clock>,
    pub http: Option<Arc<dyn UnixHttp>>,
    pub allowed_sockets: Vec<PathBuf>,
    pub read_wait: Duration,
    pub lookup_wait: Duration,
    /// Deadline for waiting on a reply after the request frame has been sent.
    /// When exceeded, the call is cancelled, its pending slot and concurrency permit
    /// are released, writes fail with [`ProviderError::OutcomeUnknown`], and reads or
    /// lookups fail with `SW_PROVIDER_READ_FAILED`.
    pub call_timeout: Duration,
}

impl Default for RoleSessionOptions {
    fn default() -> Self {
        Self {
            forbidden: Forbidden::default(),
            third_party: false,
            clock: Arc::new(SystemClock),
            http: None,
            allowed_sockets: Vec::new(),
            read_wait: READ_WAIT,
            lookup_wait: LOOKUP_WAIT,
            call_timeout: READ_WAIT,
        }
    }
}

impl RoleSession {
    /// Creates a trusted role session for `bundle` with default host clock and timeouts.
    pub fn new(bundle: impl Into<String>, forbidden: Forbidden) -> Self {
        Self::with_options(
            bundle,
            RoleSessionOptions {
                forbidden,
                ..RoleSessionOptions::default()
            },
        )
    }

    /// Creates an untrusted third-party role session for `bundle`: every answer and failure
    /// passes [`crate::text`] before reaching families or agents.
    pub fn third_party(bundle: impl Into<String>, forbidden: Forbidden) -> Self {
        Self::with_options(
            bundle,
            RoleSessionOptions {
                forbidden,
                third_party: true,
                ..RoleSessionOptions::default()
            },
        )
    }

    /// Creates a role session with explicit clock, broker HTTP client, allowed sockets, and waits.
    pub fn with_options(bundle: impl Into<String>, options: RoleSessionOptions) -> Self {
        let (link, _) = watch::channel(None);
        Self {
            shared: Arc::new(RoleShared {
                bundle: bundle.into(),
                forbidden: options.forbidden,
                third_party: options.third_party,
                clock: options.clock,
                http: options.http,
                allowed_sockets: options.allowed_sockets,
                read_wait: options.read_wait,
                lookup_wait: options.lookup_wait,
                call_timeout: options.call_timeout,
                link,
                flights: Mutex::default(),
                http_tasks: Mutex::new(JoinSet::new()),
                epochs: AtomicU64::new(0),
                handles: AtomicU64::new(0),
                wake: Mutex::default(),
                woken: Mutex::default(),
            }),
        }
    }

    pub fn bundle(&self) -> &str {
        &self.shared.bundle
    }

    pub fn is_third_party(&self) -> bool {
        self.shared.third_party
    }

    pub fn serving(&self) -> bool {
        self.shared.link.borrow().is_some()
    }

    pub fn active_epoch(&self) -> Option<u64> {
        self.shared.link.borrow().as_ref().map(|l| l.epoch)
    }

    pub fn active_generation(&self) -> Option<String> {
        self.shared
            .link
            .borrow()
            .as_ref()
            .map(|l| l.generation.clone())
    }

    /// Registers a callback invoked when a call arrives while no process is serving.
    pub fn on_idle(&self, wake: Wake) {
        *lock(&self.shared.wake) = Some(wake);
    }

    /// Attaches a running role subprocess connection and returns its link epoch.
    pub fn attach(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
    ) -> u64 {
        self.attach_with_broker(conn, limit, generation, end, None)
    }

    /// Attaches a serving subprocess connection along with its optional broker Unix socket
    /// path, allowing `deps.http` calls from that process to reach its own broker listener.
    pub fn attach_with_broker(
        &self,
        conn: Conn,
        limit: Arc<Limit>,
        generation: String,
        end: Option<End>,
        broker_socket: Option<PathBuf>,
    ) -> u64 {
        let epoch = self.shared.epochs.fetch_add(1, Ordering::SeqCst) + 1;
        let link = RoleLink {
            conn,
            limit,
            generation,
            epoch,
            runtime: tokio::runtime::Handle::current(),
            end,
            broker_socket,
        };
        self.shared.link.send_replace(Some(link));
        epoch
    }

    /// Ends the currently serving process as a crash does, if an [`End`] hook was attached.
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

    /// Stops serving through the link of `epoch` and closes all in-flight exchanges on it.
    pub fn detach(&self, epoch: u64) {
        self.shared.link.send_if_modified(|link| {
            if link.as_ref().is_some_and(|l| l.epoch == epoch) {
                (*link, *lock(&self.shared.woken)) = (None, None);
                true
            } else {
                false
            }
        });
        let ended: Vec<RoleFlight> = {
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

    /// Serves one inbound `deps.http` or `deps.http.part` request from the process of `epoch`.
    /// Returns `false` for any other method.
    pub fn serve(&self, epoch: u64, request: &Incoming) -> bool {
        let link = self.shared.link.borrow().clone();
        let Some(link) = link.filter(|l| l.epoch == epoch) else {
            return matches!(request.method.as_str(), method::HTTP | method::HTTP_PART);
        };
        match request.method.as_str() {
            method::HTTP => {
                serve_http(&self.shared, &link, request.clone());
                true
            }
            method::HTTP_PART => {
                let answer = serve_http_part(&self.shared.flights, epoch, &request.params);
                let _ = link.conn.answer(request.id, answer);
                true
            }
            _ => false,
        }
    }

    /// Refuses an undeclared role verb immediately without touching the subprocess.
    pub(crate) fn unsupported(
        &self,
        role_kind: &str,
        action: &'static str,
        verb: &str,
    ) -> ProviderError {
        ProviderError::refused(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            Action::named(action),
            format!(
                "the {} ({role_kind}) bundle does not declare the `{verb}` verb",
                self.shared.bundle
            ),
        )
    }

    /// Sends one typed request and decodes the typed response envelope.
    pub(crate) async fn call<Req: Serialize, Res: DeserializeOwned>(
        &self,
        method: &'static str,
        class: RoleCallClass,
        request: &Req,
        stream: Option<StreamPayload<'_>>,
    ) -> Result<Res, ProviderError> {
        let value = serde_json::to_value(request).map_err(|e| {
            wire::protocol_error(format!("the request {method} does not encode: {e}"))
        })?;
        let params = match value {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let answered = self.shared.call(method, class, params, stream).await?;
        decode(method, answered)
    }
}

/// Guard for an in-flight role call: sends `cancel` (only if the request frame was actually
/// sent) and forgets the pending ID / releases the concurrency permit if dropped early.
struct RoleWritten {
    shared: Arc<RoleShared>,
    link: RoleLink,
    id: i64,
    sent: bool,
    answered: bool,
    _permit: OwnedSemaphorePermit,
}

impl RoleWritten {
    fn mark_sent(&mut self) {
        self.sent = true;
    }

    fn done(mut self) {
        self.answered = true;
    }
}

impl Drop for RoleWritten {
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

impl RoleShared {
    fn close(&self, epoch: u64, id: i64) {
        if let Some(flight) = lock(&self.flights).remove(&(epoch, id)) {
            flight.ended.send_replace(true);
        }
    }

    fn wake(&self) {
        if self.link.borrow().is_some() {
            return;
        }
        let now = self.clock.awake();
        let wake = {
            let mut woken = lock(&self.woken);
            if woken.is_some_and(|at| now.saturating_sub(at) < WAKE_EVERY) {
                return;
            }
            *woken = Some(now);
            lock(&self.wake).clone()
        };
        if let Some(wake) = wake {
            wake();
        }
    }

    async fn link(&self, wait: Duration, after: Option<u64>) -> Option<RoleLink> {
        let mut watching = self.link.subscribe();
        let found = tokio::time::timeout(wait, async {
            loop {
                let current = watching.borrow_and_update().clone();
                if let Some(link) = current.filter(|l| after.is_none_or(|a| l.epoch > a)) {
                    return Some(link);
                }
                self.wake();
                if watching.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await;
        found.ok().flatten()
    }

    async fn call(
        self: &Arc<Self>,
        method_name: &'static str,
        class: RoleCallClass,
        base_params: Map<String, Value>,
        stream: Option<StreamPayload<'_>>,
    ) -> Result<Value, ProviderError> {
        let value = self
            .exchange(method_name, class, base_params, stream)
            .await?;
        if self.third_party {
            crate::text::answer(&self.bundle, value)
        } else {
            Ok(value)
        }
    }

    async fn exchange(
        self: &Arc<Self>,
        method_name: &'static str,
        class: RoleCallClass,
        base_params: Map<String, Value>,
        stream: Option<StreamPayload<'_>>,
    ) -> Result<Value, ProviderError> {
        let action = class.action();
        let began = self.clock.awake();
        let budget = match class {
            RoleCallClass::Lookup { .. } => self.lookup_wait,
            RoleCallClass::Read { .. } | RoleCallClass::Write { .. } => self.read_wait,
        };
        let mut after = None;
        let mut retries = 0usize;
        loop {
            let left = budget.saturating_sub(self.clock.awake().saturating_sub(began));
            let Some(link) = self.link(left, after).await else {
                return Err(match (&class, after) {
                    (RoleCallClass::Lookup { .. }, Some(_)) => ProviderError::Failed {
                        reason: reason::SW_PROVIDER_READ_FAILED,
                        message: format!(
                            "the {} process ended during lookup and did not serve again within {} s",
                            self.bundle,
                            self.lookup_wait.as_secs()
                        ),
                    },
                    _ => not_running(
                        &action,
                        format!(
                            "no process of the {} bundle serves within {} s",
                            self.bundle,
                            left.as_secs()
                        ),
                    ),
                });
            };
            let permit_wait = budget.saturating_sub(self.clock.awake().saturating_sub(began));
            let permit = link
                .limit
                .place_for(class.calls(), permit_wait)
                .await
                .map_err(|busy: Busy| {
                    ProviderError::from(
                        ProviderRefusal::new(
                            BUSY,
                            format!(
                                "the {} bundle runs {} calls at once, and {busy}; nothing ran",
                                self.bundle,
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
                RoleFlight {
                    rests: HashMap::new(),
                    ended,
                },
            );
            let mut params = base_params.clone();
            wire::attach_call_meta(&mut params, self.clock.as_ref(), class.operation());
            let mut written = RoleWritten {
                shared: self.clone(),
                link: link.clone(),
                id,
                sent: false,
                answered: false,
                _permit: permit,
            };
            let reply_timeout = self.call_timeout;
            let call_started = self.clock.awake();
            let remaining =
                || reply_timeout.saturating_sub(self.clock.awake().saturating_sub(call_started));
            if let Some(stream) = &stream {
                send_stream_parts(
                    &link,
                    id,
                    stream,
                    &mut params,
                    (self.clock.as_ref(), call_started, reply_timeout),
                    &action,
                )
                .await?;
            }
            let pending = match tokio::time::timeout(
                remaining(),
                link.conn
                    .call_as_waiting(id, method_name, Value::Object(params)),
            )
            .await
            {
                Ok(Ok(pending)) => {
                    written.mark_sent();
                    pending
                }
                Ok(Err(CallError::Ended(_)))
                    if matches!(class, RoleCallClass::Lookup { .. })
                        && retries < MAX_LOOKUP_RETRIES =>
                {
                    retries += 1;
                    after = Some(link.epoch);
                    continue;
                }
                Ok(Err(CallError::Shape(why))) => {
                    return Err(wire::protocol_error(format!(
                        "the request {method_name} could not be framed: {why}"
                    )));
                }
                Ok(Err(error)) => {
                    return Err(not_running(
                        &action,
                        format!("the {} process: {error}", self.bundle),
                    ));
                }
                Err(_) => {
                    // Request frame never left the send queue before deadline: drop `written`
                    // without marking sent (releasing the permit immediately, no cancel) and
                    // return `not_running` — never `OutcomeUnknown` for an unsent write.
                    drop(written);
                    return Err(not_running(
                        &action,
                        format!(
                            "the {} process did not accept {method_name} within {} ms",
                            self.bundle,
                            reply_timeout.as_millis()
                        ),
                    ));
                }
            };
            let answer = match tokio::time::timeout(remaining(), pending).await {
                Ok(answer) => {
                    written.done();
                    answer
                }
                Err(_) => {
                    // Dropping `written` without calling `done()` sends `cancel`, forgets the
                    // pending call ID, closes the flight entry, and releases the permit.
                    drop(written);
                    return Err(reply_timeout_error(
                        &class,
                        &self.bundle,
                        method_name,
                        reply_timeout,
                        action,
                    ));
                }
            };
            match answer {
                Ok(value) => return Ok(value),
                Err(CallError::Answered(error)) => {
                    let failure = wire::read_failure(&error, class.operation(), &action);
                    return Err(if self.third_party {
                        crate::text::error(&self.bundle, failure)
                    } else {
                        failure
                    });
                }
                Err(CallError::Ended(ended)) => match &class {
                    RoleCallClass::Lookup { .. } if retries < MAX_LOOKUP_RETRIES => {
                        retries += 1;
                        after = Some(link.epoch);
                        tracing::warn!(
                            bundle = %self.bundle,
                            %ended,
                            "a role lookup's process ended; waiting for it to serve again"
                        );
                    }
                    RoleCallClass::Lookup { .. } | RoleCallClass::Read { .. } => {
                        return Err(ProviderError::Failed {
                            reason: reason::SW_PROVIDER_READ_FAILED,
                            message: format!(
                                "the {} process ended during {method_name}: {ended}",
                                self.bundle
                            ),
                        });
                    }
                    RoleCallClass::Write { operation, .. } => {
                        return Err(ProviderError::OutcomeUnknown {
                            action,
                            operation: *operation,
                            cause: format!(
                                "the {} process ended after {method_name} was sent: {ended}",
                                self.bundle
                            ),
                        });
                    }
                },
                Err(error) => return Err(wire::protocol_error(format!("{error}"))),
            }
        }
    }
}
