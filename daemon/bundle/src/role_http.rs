//! Shared `deps.http` / `deps.http.part` broker socket forwarding helpers for Protocol 2 role
//! adapters (both the daemon-side request server used by [`crate::role_session::RoleSession`]
//! and the process-side [`RoleDeps`] / `UnixHttp` client used by [`crate::serve_role`]).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{Clock, HttpRequest, HttpResponse, ProcessError, Transfer, UnixHttp};
use sw_kernel_types::EffectFuture;

use crate::frame::{Conn, Detail, FAILED, Incoming, RpcError};
use crate::role_session::{RoleLink, RoleShared};
use crate::serve::current_call_id;
use crate::serve_clock::DaemonClock;
use crate::wire::{
    self, Bytes, HTTP_LIMIT, PART, WireHttp, WireHttpAnswer, WirePart, WireProcessError,
    WireTransfer, method,
};

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn forged(message: impl Into<String>) -> ProcessError {
    ProcessError::Io {
        program: "swd".into(),
        message: message.into(),
    }
}

/// Wire dependencies passed to role constructors via `serve_*_with`: the daemon clock, a
/// `deps.http` broker socket client, and the broker socket path announced in `hello`.
#[derive(Clone)]
pub struct RoleDeps {
    pub clock: Arc<DaemonClock>,
    pub http: Arc<dyn UnixHttp>,
    broker: Arc<Mutex<Option<PathBuf>>>,
}

impl std::fmt::Debug for RoleDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoleDeps")
            .field("broker", &self.broker())
            .finish_non_exhaustive()
    }
}

impl RoleDeps {
    pub(crate) fn new(
        conn: Conn,
        clock: Arc<DaemonClock>,
        broker: Arc<Mutex<Option<PathBuf>>>,
    ) -> Self {
        Self {
            clock,
            http: Arc::new(RoleHttpClient { conn }),
            broker,
        }
    }

    /// Returns the broker Unix socket path announced by the daemon in `hello`, if any.
    pub fn broker(&self) -> Option<PathBuf> {
        lock(&self.broker).clone()
    }
}

#[derive(Debug)]
struct RoleHttpClient {
    conn: Conn,
}

impl UnixHttp for RoleHttpClient {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let call = current_call_id();
        Box::pin(async move {
            let call = call.ok_or_else(|| forged("an exchange outside any call of the daemon"))?;
            let limit = request.limit;
            let in_memory = request.transfer == Transfer::InMemory;
            let params = json!({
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

pub(crate) fn serve_http(shared: &Arc<RoleShared>, link: &RoleLink, request: Incoming) {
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
        let call = request.params["call"]
            .as_i64()
            .ok_or("deps.http names no call")?;
        let wire: WireHttp = serde_json::from_value(request.params["request"].clone())
            .map_err(|e| format!("deps.http's request does not decode: {e}"))?;
        let flights = lock(&shared.flights);
        let flight = flights
            .get(&(link.epoch, call))
            .ok_or_else(|| format!("no role call {call} is in flight"))?;
        if shared.forbidden.socket.as_deref() == Some(wire.socket.as_path()) {
            return Err(format!(
                "{} is the daemon's own; no bundle reaches it",
                wire.socket.display()
            ));
        }
        let allowed = shared.allowed_sockets.contains(&wire.socket)
            || link
                .broker_socket
                .as_ref()
                .is_some_and(|s| s == &wire.socket);
        if !allowed {
            if shared.forbidden.refuses(&wire.socket) {
                return Err(format!(
                    "{} is the daemon's own; no bundle reaches it",
                    wire.socket.display()
                ));
            }
            return Err(format!(
                "{} is not an allowed broker socket for bundle {}",
                wire.socket.display(),
                shared.bundle
            ));
        }
        if wire.limit > HTTP_LIMIT {
            return Err(format!("its limit {} passes 1 GiB", wire.limit));
        }
        if wire.transfer != WireTransfer::InMemory {
            return Err("role deps.http supports in-memory bodies only".into());
        }
        let http = shared
            .http
            .clone()
            .ok_or_else(|| format!("bundle {} has no client for Unix sockets", shared.bundle))?;
        let timeout = wire.timeout();
        Ok((
            http,
            shared.clock.clone(),
            HttpRequest {
                socket: wire.socket,
                method: wire.method,
                path: wire.path,
                headers: wire.headers,
                body: wire.body.map(|b| b.0),
                timeout,
                limit: usize::try_from(wire.limit).unwrap_or(usize::MAX),
                transfer: Transfer::InMemory,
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
    let shared_task = shared.clone();
    let conn = link.conn.clone();
    let epoch = link.epoch;
    let program = exchange.socket.display().to_string();
    let mut tasks = lock(&shared.http_tasks);
    while tasks.try_join_next().is_some() {}
    tasks.spawn_on(
        async move {
            let timeout = exchange.timeout;
            let answer = tokio::select! {
                answer = bounded(clock.as_ref(), timeout, http.request(exchange)) => answer,
                () = async { let _ = ended.wait_for(|e| *e).await; } => {
                    let _ = conn
                        .answer_waiting(request.id, Err(refused("the call ended".into())))
                        .await;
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
                            shared_task.handles.fetch_add(1, Ordering::SeqCst) + 1
                        );
                        if let Some(flight) = lock(&shared_task.flights).get_mut(&(epoch, call)) {
                            flight.rests.insert(
                                handle.clone(),
                                tail.chunks(PART).map(<[u8]>::to_vec).collect(),
                            );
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
        },
        &link.runtime,
    );
}

pub(crate) fn serve_http_part(
    flights: &Mutex<HashMap<(u64, i64), crate::role_session::RoleFlight>>,
    epoch: u64,
    params: &Value,
) -> Result<Value, RpcError> {
    let rest = params["rest"].as_str().unwrap_or_default();
    let mut flights = lock(flights);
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

async fn bounded<T>(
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

/// How a role call behaves when its process ends after the request was written.
#[derive(Debug, Clone)]
pub(crate) enum RoleCallClass {
    /// A read: mid-flight death returns `SW_PROVIDER_READ_FAILED`.
    Read { action: sw_compute::Action },
    /// A write: mid-flight death returns `OutcomeUnknown` and is never re-sent automatically.
    Write {
        action: sw_compute::Action,
        operation: sw_kernel_types::OperationId,
    },
    /// A lookup: uses dedicated lookup permits and waits for a restarted process up to `lookup_wait`.
    Lookup { action: sw_compute::Action },
}

impl RoleCallClass {
    pub(crate) fn action(&self) -> sw_compute::Action {
        match self {
            Self::Read { action } | Self::Write { action, .. } | Self::Lookup { action } => {
                action.clone()
            }
        }
    }

    pub(crate) fn calls(&self) -> crate::limit::Calls {
        match self {
            Self::Lookup { .. } => crate::limit::Calls::Lookup,
            Self::Read { .. } | Self::Write { .. } => crate::limit::Calls::Verb,
        }
    }

    pub(crate) fn operation(&self) -> Option<sw_kernel_types::OperationId> {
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

/// Streams `stream.bytes` as `PART`-sized notifications under `budget` measured against
/// `clock`, inserting the `WireArtifactBytes::Streamed` descriptor into `params`.
pub(crate) async fn send_stream_parts(
    link: &RoleLink,
    id: i64,
    stream: &StreamPayload<'_>,
    params: &mut serde_json::Map<String, Value>,
    timing: (&dyn Clock, &crate::availability::CallBudget, Duration),
    action: &sw_compute::Action,
) -> Result<(), sw_compute::ProviderError> {
    use sha2::Digest as _;
    let (clock, budget, reply_started) = timing;
    let token = format!("role-stream-{}-{id}", link.epoch);
    let digest: String = sha2::Sha256::digest(stream.bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut sent_any = false;
    for (seq, chunk) in stream.bytes.chunks(PART).enumerate() {
        let part = crate::wire::Part {
            call: None,
            stream: Some(token.clone()),
            seq: seq as u64,
            out: None,
            bytes: Bytes(chunk.to_vec()),
        };
        let remaining = budget.remaining_reply(clock, reply_started);
        if remaining.is_zero() {
            if sent_any {
                let _ = link
                    .conn
                    .notify(crate::wire::method::CANCEL, json!({"stream": token}));
            }
            return Err(crate::role_session::not_running(
                action,
                format!(
                    "its payload was not sent within {} ms",
                    budget.reported_ms()
                ),
            ));
        }
        match tokio::time::timeout(
            remaining,
            link.conn.notify_waiting(stream.part_method, json!(part)),
        )
        .await
        {
            Ok(Ok(())) => {
                sent_any = true;
            }
            Ok(Err(error)) => {
                if sent_any {
                    let _ = link
                        .conn
                        .notify(crate::wire::method::CANCEL, json!({"stream": token}));
                }
                return Err(crate::role_session::not_running(
                    action,
                    format!("its payload was not sent: {error}"),
                ));
            }
            Err(_) => {
                if sent_any {
                    let _ = link
                        .conn
                        .notify(crate::wire::method::CANCEL, json!({"stream": token}));
                }
                return Err(crate::role_session::not_running(
                    action,
                    format!(
                        "its payload was not sent within {} ms",
                        budget.reported_ms()
                    ),
                ));
            }
        }
    }
    params.insert(
        stream.field.into(),
        json!(crate::role_wire::WireArtifactBytes::Streamed {
            stream: token,
            bytes: stream.bytes.len() as u64,
            sha256: digest,
        }),
    );
    Ok(())
}

/// Maps a post-send reply timeout to `OutcomeUnknown` for writes and `SW_PROVIDER_READ_FAILED`
/// for reads/lookups.
pub(crate) fn reply_timeout_error(
    class: &crate::role_session::RoleCallClass,
    bundle: &str,
    method_name: &str,
    reply_timeout: Duration,
    action: sw_compute::Action,
) -> sw_compute::ProviderError {
    match class {
        crate::role_session::RoleCallClass::Write { operation, .. } => {
            sw_compute::ProviderError::OutcomeUnknown {
                action,
                operation: *operation,
                cause: format!(
                    "the {bundle} process did not answer {method_name} within {} ms",
                    reply_timeout.as_millis()
                ),
            }
        }
        crate::role_session::RoleCallClass::Read { .. }
        | crate::role_session::RoleCallClass::Lookup { .. } => sw_compute::ProviderError::Failed {
            reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
            message: format!(
                "the {bundle} process did not answer {method_name} within {} ms",
                reply_timeout.as_millis()
            ),
        },
    }
}

/// Guard for an in-flight role call: sends `cancel` (only if the request frame was actually
/// sent) and forgets the pending ID / releases the concurrency permit if dropped early.
pub(crate) struct RoleWritten {
    pub(crate) shared: Arc<RoleShared>,
    pub(crate) link: RoleLink,
    pub(crate) id: i64,
    pub(crate) sent: bool,
    pub(crate) answered: bool,
    pub(crate) _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl RoleWritten {
    pub(crate) fn mark_sent(&mut self) {
        self.sent = true;
    }

    pub(crate) fn done(mut self) {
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
