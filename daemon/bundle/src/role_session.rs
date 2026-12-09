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
use serde_json::{Map, Value};
use sw_compute::{Action, Clock, ProviderError, ProviderRefusal, SystemClock, UnixHttp, reason};
use sw_kernel_types::enter_wait_if_active;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::availability::{
    AvailabilityCell, AvailabilityHandle, CallBudget, LinkFailure, map_link_failure,
};

use crate::frame::{CallError, Conn, Incoming};
use crate::limit::{Busy, Limit, READ_WAIT};
use crate::remote::{BUSY, End, Forbidden, LOOKUP_WAIT, NOT_RUNNING, WAKE_EVERY, Wake};
pub(crate) use crate::role_http::{RoleCallClass, StreamPayload};
use crate::role_http::{
    RoleWritten, reply_timeout_error, send_stream_parts, serve_http, serve_http_part,
};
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
    link_guard: Mutex<()>,
    availability: Arc<AvailabilityCell>,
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
                link_guard: Mutex::new(()),
                availability: Arc::new(AvailabilityCell::new()),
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

    pub fn availability(&self) -> AvailabilityHandle {
        self.shared.availability.handle()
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
        let gen_label = generation.clone();
        let link = RoleLink {
            conn,
            limit,
            generation,
            epoch,
            runtime: tokio::runtime::Handle::current(),
            end,
            broker_socket,
        };
        {
            let _guard = lock(&self.shared.link_guard);
            self.shared.link.send_replace(Some(link));
            *lock(&self.shared.woken) = None;
            self.shared.availability.mark_serving(epoch, gen_label);
        }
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
        {
            let _guard = lock(&self.shared.link_guard);
            self.shared.link.send_if_modified(|link| {
                if link.as_ref().is_some_and(|l| l.epoch == epoch) {
                    (*link, *lock(&self.shared.woken)) = (None, None);
                    true
                } else {
                    false
                }
            });
            self.shared.availability.mark_detached(epoch);
        }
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
        self.call_with_provenance_and_budget(method, class, request, stream, None)
            .await
            .map(|(res, _)| res)
    }

    /// Sends one typed request under an optional `budget_cap`, returning both the decoded
    /// response and the exact [`crate::ticket_role::CallProvenance`] of the link that answered.
    pub(crate) async fn call_with_provenance_and_budget<Req: Serialize, Res: DeserializeOwned>(
        &self,
        method: &'static str,
        class: RoleCallClass,
        request: &Req,
        stream: Option<StreamPayload<'_>>,
        budget_cap: Option<Duration>,
    ) -> Result<(Res, crate::ticket_role::CallProvenance), ProviderError> {
        let value = serde_json::to_value(request).map_err(|e| {
            wire::protocol_error(format!("the request {method} does not encode: {e}"))
        })?;
        let params = match value {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        let (answered, provenance) = self
            .shared
            .call(method, class, params, stream, budget_cap)
            .await?;
        Ok((decode(method, answered)?, provenance))
    }
}

impl RoleShared {
    pub(crate) fn close(&self, epoch: u64, id: i64) {
        if let Some(flight) = lock(&self.flights).remove(&(epoch, id)) {
            flight.ended.send_replace(true);
        }
    }

    fn wake(&self) {
        if self.link.borrow().is_some() || !self.availability.state().can_wake() {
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

    fn wait_stage(&self, method: &str, stage: &str) -> sw_kernel_types::WaitGuard {
        enter_wait_if_active(self.bundle.as_str(), "role", method, stage, || {
            self.clock.now()
        })
    }

    async fn link(&self, wait: Duration, after: Option<u64>) -> Result<RoleLink, LinkFailure> {
        self.availability
            .wait_for_link(
                &self.link,
                &self.bundle,
                wait,
                after,
                |l| l.epoch,
                || self.wake(),
            )
            .await
    }

    async fn call(
        self: &Arc<Self>,
        method_name: &'static str,
        class: RoleCallClass,
        base_params: Map<String, Value>,
        stream: Option<StreamPayload<'_>>,
        budget_cap: Option<Duration>,
    ) -> Result<(Value, crate::ticket_role::CallProvenance), ProviderError> {
        let (value, provenance) = self
            .exchange(method_name, class, base_params, stream, budget_cap)
            .await?;
        let value = if self.third_party {
            crate::text::answer(&self.bundle, value)?
        } else {
            value
        };
        Ok((value, provenance))
    }

    async fn exchange(
        self: &Arc<Self>,
        method_name: &'static str,
        class: RoleCallClass,
        base_params: Map<String, Value>,
        stream: Option<StreamPayload<'_>>,
        budget_cap: Option<Duration>,
    ) -> Result<(Value, crate::ticket_role::CallProvenance), ProviderError> {
        let action = class.action();
        let wait_cap = match class {
            RoleCallClass::Lookup { .. } => self.lookup_wait,
            RoleCallClass::Read { .. } | RoleCallClass::Write { .. } => self.read_wait,
        };
        let effective_wait = budget_cap.map_or(wait_cap, |c| wait_cap.min(c));
        let effective_reply = budget_cap.map_or(self.call_timeout, |c| self.call_timeout.min(c));
        let budget = CallBudget::for_role(effective_wait, effective_reply, self.clock.as_ref());
        let stage_started = self.clock.awake();
        let mut after = None;
        let mut retries = 0usize;
        loop {
            let left = budget.remaining_wait(self.clock.as_ref());
            let link = {
                let _w = self.wait_stage(method_name, "link");
                self.link(left, after).await
            }
            .map_err(|failure| {
                map_link_failure(
                    failure,
                    &self.bundle,
                    &action,
                    matches!(class, RoleCallClass::Lookup { .. }) && after.is_some(),
                    self.lookup_wait,
                    left,
                    &self.availability,
                )
            })?;
            let permit_wait = budget.remaining_wait(self.clock.as_ref());
            let permit = {
                let _w = self.wait_stage(method_name, "permit");
                link.limit.place_for(class.calls(), permit_wait).await
            }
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
            let call_started = budget_cap.map_or_else(|| self.clock.awake(), |_| stage_started);
            let reported_timeout =
                Duration::from_millis(u64::try_from(budget.reported_ms()).unwrap_or(u64::MAX));
            if let Some(stream) = &stream {
                let _w = self.wait_stage(method_name, "stream");
                send_stream_parts(
                    &link,
                    id,
                    stream,
                    &mut params,
                    (self.clock.as_ref(), &budget, call_started),
                    &action,
                )
                .await?;
            }
            let send_left = budget.remaining_reply(self.clock.as_ref(), call_started);
            if send_left.is_zero() {
                drop(written);
                return Err(not_running(
                    &action,
                    format!(
                        "the {} process did not accept {method_name} within {} ms",
                        self.bundle,
                        budget.reported_ms()
                    ),
                ));
            }
            let pending = {
                let _w = self.wait_stage(method_name, "send");
                tokio::time::timeout(
                    send_left,
                    link.conn
                        .call_as_waiting(id, method_name, Value::Object(params)),
                )
                .await
            };
            let pending = match pending {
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
                            budget.reported_ms()
                        ),
                    ));
                }
            };
            let reply_left = budget.remaining_reply(self.clock.as_ref(), call_started);
            let answer = {
                let _w = self.wait_stage(method_name, "reply");
                tokio::time::timeout(reply_left, pending).await
            };
            let answer = match answer {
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
                        reported_timeout,
                        action,
                    ));
                }
            };
            match answer {
                Ok(value) => {
                    return Ok((
                        value,
                        crate::ticket_role::CallProvenance {
                            bundle: self.bundle.clone(),
                            generation: link.generation.clone(),
                        },
                    ));
                }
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
