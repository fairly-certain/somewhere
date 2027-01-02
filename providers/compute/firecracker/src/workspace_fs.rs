//! [`WorkspaceFs`] for Firecracker guests: each call goes over the machine's warm protocol v2
//! session from the [`MuxPool`](crate::pool::MuxPool), and to the executor fallback when the
//! guest speaks v1 only or lacks the method.
//!
//! A read, search, stat or list whose connection ended is sent once more on a new session. A
//! patch or a warm exec is never sent again: its connection may have ended after the guest
//! ran it, so the caller is told the outcome is unknown and reads before it retries.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sw_compute::workspace_fs::{
    FsFuture, ListReply, ListRequest, PatchReply, PatchRequest, ReadReply, ReadRequest,
    SearchReply, SearchRequest, StatReply, StatRequest, WarmExecReply, WarmExecRequest,
};
use sw_compute::{
    ExecutorFsFallback, MachineState, OperationContext, ProviderError, ProviderRefusal,
    WorkspaceFs, WorkspaceFsReply, reason,
};
use sw_guest_protocol::mux::{CallError, MuxClient};
use sw_guest_protocol::wire::Method;

use crate::client::RuntimeError;
use crate::guest::blocking;
use crate::instance::{Firecracker, state};
use crate::pool::{BootKey, Lease, MuxPool, PoolError};
use crate::wire_fs as convert;

/// Time past a warm exec's own limit for the guest to report its steps.
const EXEC_SLACK: Duration = Duration::from_secs(5);

/// The instance's workspace calls.
pub(crate) struct FirecrackerFs {
    pub(crate) provider: Arc<Firecracker>,
    pub(crate) fallback: ExecutorFsFallback,
    /// Cache of `(machine_name -> Target)` for machines currently holding a live
    /// [`SlotKind::Live`] session in [`MuxPool`], skipping redundant `GET /v1/observations` IPC
    /// calls on the warm fast path. Invalidated on eviction, teardown, or transport error.
    targets: Mutex<HashMap<String, Target>>,
    /// Last observed `(machine_name -> BootKey)` from `locate()` or warm-target caching,
    /// used to scope fallback caches (such as `send-file` absence) to a specific boot without
    /// extra `GET /v1/observations` calls.
    last_boot_keys: Mutex<HashMap<String, BootKey>>,
}

impl FirecrackerFs {
    pub(crate) fn new(provider: Arc<Firecracker>, fallback: ExecutorFsFallback) -> Self {
        Self {
            provider,
            fallback,
            targets: Mutex::new(HashMap::new()),
            last_boot_keys: Mutex::new(HashMap::new()),
        }
    }
}

/// A running machine a call goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) key: BootKey,
    pub(crate) user: String,
    pub(crate) name: String,
}

/// How a v2 exchange ended.
#[derive(Debug)]
pub(crate) enum Outcome<T> {
    Reply(T),
    /// The guest returned a typed failure code/message for the call.
    GuestFailure {
        code: String,
        message: String,
    },
    /// Not over v2: the executor fallback serves the call. Nothing was sent.
    Fallback,
}

fn wait(timeout: jiff::SignedDuration) -> Duration {
    Duration::try_from(timeout).unwrap_or(Duration::ZERO)
}

fn remaining(
    clock: &dyn sw_compute::Clock,
    deadline: jiff::Timestamp,
    method: &str,
    name: &str,
    timeout: Duration,
) -> Result<Duration, ProviderError> {
    let left = deadline.duration_since(clock.now());
    if left <= jiff::SignedDuration::ZERO {
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_TIMEOUT,
            message: format!("{method} in {name} timed out after {timeout:?}"),
        });
    }
    Duration::try_from(left).map_err(|_| ProviderError::Failed {
        reason: reason::SW_PROVIDER_TIMEOUT,
        message: format!("{method} in {name} timed out after {timeout:?}"),
    })
}

fn map_pool_error(method: &str, name: &str, timeout: Duration, error: PoolError) -> ProviderError {
    match error {
        PoolError::LaunchChanged(message) => ProviderError::Failed {
            reason: reason::SW_PROVIDER_TARGET_CHANGED,
            message: format!("{method} in {name}: launch changed ({message})"),
        },
        PoolError::Timeout => ProviderError::Failed {
            reason: reason::SW_PROVIDER_TIMEOUT,
            message: format!("{method} in {name} timed out after {timeout:?}"),
        },
        PoolError::Stopping(message) => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("{method} in {name}: {message}"),
        },
        PoolError::Transport(message) => ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("{method} in {name}: {message}"),
        },
    }
}

/// Result of sending one v2 request on a checked-out session.
enum InvokeResult<T> {
    Outcome(Outcome<T>),
    Lost(CallError),
}

fn invoke_fn_on_lease<R>(
    lease: &crate::pool::SessionLease,
    method: &'static str,
    name: &str,
    timeout: Duration,
    left: Duration,
    call: impl FnOnce(&MuxClient, Duration) -> Result<R, CallError>,
) -> Result<InvokeResult<R>, ProviderError> {
    if !lease.client().supports(method) {
        return Ok(InvokeResult::Outcome(Outcome::Fallback));
    }
    match call(lease.client(), left) {
        Ok(reply) => Ok(InvokeResult::Outcome(Outcome::Reply(reply))),
        Err(CallError::Unsupported(_)) => Ok(InvokeResult::Outcome(Outcome::Fallback)),
        Err(CallError::Failure(f)) if f.code == "unknown_method" => {
            Ok(InvokeResult::Outcome(Outcome::Fallback))
        }
        Err(CallError::Failure(f)) => Ok(InvokeResult::Outcome(Outcome::GuestFailure {
            code: f.code,
            message: f.message,
        })),
        Err(CallError::Timeout) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_TIMEOUT,
            message: format!("{method} in {name} timed out after {timeout:?}"),
        }),
        Err(CallError::Decode(e)) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("{method} in {name}: {e}"),
        }),
        Err(lost @ (CallError::Closed(_) | CallError::Io(_))) => Ok(InvokeResult::Lost(lost)),
    }
}

/// Sends `request` over the machine's session, dialling one when it has none. A lost
/// connection is evicted; an idempotent call is then sent once more on a new session within the
/// caller's remaining deadline. Fallback is restricted strictly to confirmed v1-only guests or
/// unsupported methods; transient transport or launch-change failures always surface as errors.
#[derive(Clone, Copy)]
struct CallBudget {
    timeout: Duration,
    deadline: jiff::Timestamp,
}

#[cfg(test)]
pub(crate) fn exchange<M: Method>(
    pool: &Arc<MuxPool>,
    target: &Target,
    request: &M,
    timeout: Duration,
    idempotent: bool,
) -> Result<Outcome<M::Reply>, ProviderError> {
    let span = jiff::SignedDuration::try_from(timeout).unwrap_or(jiff::SignedDuration::MAX);
    let deadline = pool
        .clock()
        .now()
        .checked_add(span)
        .unwrap_or(jiff::Timestamp::MAX);
    exchange_attempts_fn(
        pool,
        target,
        M::NAME,
        CallBudget { timeout, deadline },
        idempotent,
        if idempotent { 2 } else { 1 },
        |client, wait| client.invoke(request, Some(wait)),
    )
}

fn exchange_attempts_fn<R>(
    pool: &Arc<MuxPool>,
    target: &Target,
    method: &'static str,
    budget: CallBudget,
    idempotent: bool,
    max_attempts: usize,
    mut call: impl FnMut(&MuxClient, Duration) -> Result<R, CallError>,
) -> Result<Outcome<R>, ProviderError> {
    let CallBudget { timeout, deadline } = budget;
    let name = &target.name;
    for attempt in 0..max_attempts {
        let left = remaining(pool.clock().as_ref(), deadline, method, name, timeout)?;
        let lease = match pool.lease(&target.key, &target.user, left) {
            Ok(Lease::V2(lease)) => lease,
            Ok(Lease::V1Only) => return Ok(Outcome::Fallback),
            Err(error) => return Err(map_pool_error(method, name, timeout, error)),
        };
        let left = remaining(pool.clock().as_ref(), deadline, method, name, timeout)?;
        let lost = match invoke_fn_on_lease(&lease, method, name, timeout, left, |c, w| call(c, w))?
        {
            InvokeResult::Outcome(outcome) => return Ok(outcome),
            InvokeResult::Lost(lost) => lost,
        };
        pool.evict_session(&target.key.machine_id, lease.client());
        drop(lease);
        if !idempotent {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!(
                    "the session to {name} ended during {method} ({lost}); it may have run, so read the workspace before sending it again"
                ),
            });
        }
        if attempt + 1 == max_attempts {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("{method} in {name}: {lost}"),
            });
        }
    }
    Err(ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: format!("{method} in {name}: session retries exhausted"),
    })
}

impl FirecrackerFs {
    fn pool(&self) -> &Arc<MuxPool> {
        &self.provider.workspace
    }

    fn cached_target(&self, name: &str) -> Option<Target> {
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    fn cache_target(&self, name: &str, target: Target) {
        self.record_boot_key(name, target.key.clone());
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), target);
    }

    fn invalidate_target(&self, name: &str) {
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    pub(crate) fn last_boot_key(&self, name: &str) -> Option<BootKey> {
        self.last_boot_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    fn record_boot_key(&self, name: &str, key: BootKey) {
        self.last_boot_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), key);
    }

    fn clear_boot_key(&self, name: &str) {
        self.last_boot_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
    }

    /// The running machine `name` names, or its state. A machine that is not running loses
    /// its session and is never started.
    async fn locate(&self, name: &str) -> Result<Result<Target, MachineState>, ProviderError> {
        let unread = |e: RuntimeError| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: e.to_string(),
        };
        let Some(found) = self.provider.find_for_exec(name).await.map_err(unread)? else {
            self.invalidate_target(name);
            self.clear_boot_key(name);
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("{} lists no machine {name}", self.provider.id),
            )
            .resource(name)
            .into());
        };
        let machine_id = found.machine.id.clone();
        let current = state(&found.state);
        if current != MachineState::Running {
            self.pool().evict(&machine_id);
            self.invalidate_target(name);
            self.clear_boot_key(name);
            return Ok(Err(current));
        }
        let Some(user) = found.machine.guest_user.clone() else {
            self.invalidate_target(name);
            self.clear_boot_key(name);
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!("the runtime names no guest user for {name}"),
            )
            .resource(name)
            .into());
        };
        let target = Target {
            key: BootKey {
                machine_id,
                boot: found.attempt_id.clone().unwrap_or_default(),
            },
            user,
            name: name.to_owned(),
        };
        self.record_boot_key(name, target.key.clone());
        Ok(Ok(target))
    }

    /// Runs `request` over v2 on its own thread, or answers that the fallback must.
    ///
    /// When a live v2 session is already pooled for the machine's cached [`Target`], the call
    /// runs directly on that warm session without calling `GET /v1/observations` (which
    /// live-probes systemd and vsock in `sw-machined`). If the warm session is absent, evicted,
    /// closed, or drops mid-call, the cached `Target` is invalidated and this falls back to
    /// `locate()` + `exchange_attempts()` within the caller's remaining deadline.
    pub(crate) async fn over_v2<M>(
        &self,
        machine: &str,
        request: M,
        timeout: Duration,
        idempotent: bool,
    ) -> Result<WorkspaceFsReply<Outcome<M::Reply>>, ProviderError>
    where
        M: Method + Send + 'static,
        M::Reply: Send + 'static,
    {
        self.over_v2_fn(
            machine,
            M::NAME,
            timeout,
            idempotent,
            move |client, wait| client.invoke(&request, Some(wait)),
        )
        .await
    }

    pub(crate) async fn over_v2_fn<R, F>(
        &self,
        machine: &str,
        method: &'static str,
        timeout: Duration,
        idempotent: bool,
        mut call: F,
    ) -> Result<WorkspaceFsReply<Outcome<R>>, ProviderError>
    where
        R: Send + 'static,
        F: FnMut(&MuxClient, Duration) -> Result<R, CallError> + Send + 'static,
    {
        let pool = Arc::clone(self.pool());
        let span = jiff::SignedDuration::try_from(timeout).unwrap_or(jiff::SignedDuration::MAX);
        let deadline = pool
            .clock()
            .now()
            .checked_add(span)
            .unwrap_or(jiff::Timestamp::MAX);
        let mut max_attempts = if idempotent { 2 } else { 1 };
        if let Some(target) = self.cached_target(machine) {
            match pool.try_lease_warm_for(&target.key) {
                Err(error) => {
                    self.invalidate_target(machine);
                    return Err(map_pool_error(method, machine, timeout, error));
                }
                Ok(Some(lease)) => {
                    let left =
                        remaining(pool.clock().as_ref(), deadline, method, machine, timeout)?;
                    let name = target.name.clone();
                    let pool_for_call = Arc::clone(&pool);
                    let id_for_call = target.key.machine_id.clone();
                    let (result, returned) = blocking("fc-guest-v2", move || {
                        let res =
                            invoke_fn_on_lease(&lease, method, &name, timeout, left, |c, w| {
                                call(c, w)
                            });
                        if matches!(res, Ok(InvokeResult::Lost(_))) {
                            pool_for_call.evict_session(&id_for_call, lease.client());
                        }
                        drop(lease);
                        (res, call)
                    })
                    .await
                    .map_err(|err| {
                        self.invalidate_target(machine);
                        err.into_provider_error()
                    })?;
                    call = returned;
                    match result {
                        Ok(InvokeResult::Outcome(outcome)) => {
                            if matches!(outcome, Outcome::Fallback) || !pool.is_live(&target.key) {
                                self.invalidate_target(machine);
                            }
                            return Ok(WorkspaceFsReply::Ok(outcome));
                        }
                        Ok(InvokeResult::Lost(lost)) => {
                            self.invalidate_target(machine);
                            if !idempotent {
                                return Err(ProviderError::Failed {
                                    reason: reason::SW_PROVIDER_FAILED,
                                    message: format!(
                                        "the session to {machine} ended during {method} ({lost}); it may have run, so read the workspace before sending it again"
                                    ),
                                });
                            }
                            let _ = remaining(
                                pool.clock().as_ref(),
                                deadline,
                                method,
                                machine,
                                timeout,
                            )?;
                            max_attempts = 1;
                        }
                        Err(err) => {
                            if !pool.is_live(&target.key) {
                                self.invalidate_target(machine);
                            }
                            return Err(err);
                        }
                    }
                }
                Ok(None) => {
                    self.invalidate_target(machine);
                }
            }
        }
        let target = match self.locate(machine).await? {
            Ok(target) => target,
            Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
        };
        let target_for_call = target.clone();
        let pool_for_call = Arc::clone(&pool);
        let outcome = blocking("fc-guest-v2", move || {
            exchange_attempts_fn(
                &pool_for_call,
                &target_for_call,
                method,
                CallBudget { timeout, deadline },
                idempotent,
                max_attempts,
                call,
            )
        })
        .await
        .map_err(|err| {
            self.invalidate_target(machine);
            err.into_provider_error()
        })?;
        match outcome {
            Ok(outcome) => {
                if matches!(outcome, Outcome::Reply(_)) && pool.is_live(&target.key) {
                    self.cache_target(machine, target);
                } else {
                    self.invalidate_target(machine);
                }
                Ok(WorkspaceFsReply::Ok(outcome))
            }
            Err(err) => {
                self.invalidate_target(machine);
                Err(err)
            }
        }
    }
}

/// Answers a call from its v2 reply, or from the fallback.
macro_rules! served {
    ($self:ident, $op:ident, $request:ident, $method:ident, $wire:expr, $reply:path, $timeout:expr, $idempotent:expr) => {
        Box::pin(async move {
            let wire = $wire(&$request);
            match $self
                .over_v2(&$request.machine, wire, $timeout, $idempotent)
                .await?
            {
                WorkspaceFsReply::NotRunning(state) => Ok(WorkspaceFsReply::NotRunning(state)),
                WorkspaceFsReply::Ok(Outcome::Reply(reply)) => {
                    Ok(WorkspaceFsReply::Ok($reply(reply)))
                }
                WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                    Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: format!("in {}: {code}: {message}", $request.machine),
                    })
                }
                WorkspaceFsReply::Ok(Outcome::Fallback) => {
                    $self.fallback.$method($op, $request).await
                }
            }
        })
    };
}

impl WorkspaceFs for FirecrackerFs {
    fn read<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ReadRequest,
    ) -> FsFuture<'a, ReadReply> {
        let timeout = wait(request.timeout);
        served!(
            self,
            op,
            request,
            read,
            convert::read_request,
            convert::read_reply,
            timeout,
            true
        )
    }

    fn patch<'a>(
        &'a self,
        op: &'a OperationContext,
        request: PatchRequest,
    ) -> FsFuture<'a, PatchReply> {
        let timeout = wait(request.timeout);
        served!(
            self,
            op,
            request,
            patch,
            convert::patch_request,
            convert::patch_reply,
            timeout,
            false
        )
    }

    fn search<'a>(
        &'a self,
        op: &'a OperationContext,
        request: SearchRequest,
    ) -> FsFuture<'a, SearchReply> {
        let timeout = wait(request.timeout);
        served!(
            self,
            op,
            request,
            search,
            convert::search_request,
            convert::search_reply,
            timeout,
            true
        )
    }

    fn stat<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StatRequest,
    ) -> FsFuture<'a, StatReply> {
        let timeout = wait(request.timeout);
        served!(
            self,
            op,
            request,
            stat,
            convert::stat_request,
            convert::stat_reply,
            timeout,
            true
        )
    }

    fn list<'a>(
        &'a self,
        op: &'a OperationContext,
        request: ListRequest,
    ) -> FsFuture<'a, ListReply> {
        let timeout = wait(request.timeout);
        served!(
            self,
            op,
            request,
            list,
            convert::list_request,
            convert::list_reply,
            timeout,
            true
        )
    }

    fn warm_exec<'a>(
        &'a self,
        op: &'a OperationContext,
        request: WarmExecRequest,
    ) -> FsFuture<'a, WarmExecReply> {
        let timeout = wait(request.timeout) + EXEC_SLACK;
        served!(
            self,
            op,
            request,
            warm_exec,
            convert::exec_request,
            convert::exec_reply,
            timeout,
            false
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::task::{Context, Poll, Wake, Waker};

    use serde_json::json;
    use sw_compute::{HttpRequest, HttpResponse, InstanceId, ManualClock, ProcessError, UnixHttp};
    use sw_guest_protocol::frame;
    use sw_guest_protocol::mux::MuxClient;
    use sw_guest_protocol::v2::{self, Assembler, CALL, RESULT};
    use sw_guest_protocol::wire::{ReadRequest as WireReadRequest, ReadResponse, Wire};
    use sw_kernel_types::EffectFuture;

    use super::*;
    use crate::client::Runtime;
    use crate::guest::GuestChannel;
    use crate::pool::{Dial, DialError};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        struct Notify {
            woken: Mutex<bool>,
            cv: Condvar,
        }
        impl Wake for Notify {
            fn wake(self: Arc<Self>) {
                *self.woken.lock().unwrap_or_else(PoisonError::into_inner) = true;
                self.cv.notify_all();
            }
        }
        let notify = Arc::new(Notify {
            woken: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&notify));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => {
                    let guard = notify.woken.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut guard = notify
                        .cv
                        .wait_while(guard, |w| !*w)
                        .unwrap_or_else(PoisonError::into_inner);
                    *guard = false;
                }
            }
        }
    }

    #[derive(Debug)]
    struct CountingRuntime {
        observation_calls: AtomicUsize,
    }

    impl UnixHttp for CountingRuntime {
        fn request(
            &self,
            request: HttpRequest,
        ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
            let body = match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/v1/status") => json!({
                    "protocol": 1,
                    "registry_schema": 72,
                    "capabilities": crate::wire::NEEDED,
                }),
                ("GET", path) if path.starts_with("/v1/observations") => {
                    self.observation_calls.fetch_add(1, Ordering::SeqCst);
                    let machine = json!({
                        "machine": {
                            "id": "face0000000000000000000000000078",
                            "created_at": "2026-11-07T09:00:00Z",
                            "architecture": "amd64",
                            "guest_user": "dev",
                            "spec": {"name": "int-1"}
                        },
                        "state": "running",
                        "desired": "running",
                        "attempt_id": "attempt-1"
                    });
                    json!({
                        "started_at": "2026-11-26T09:00:00Z",
                        "completed_at": "2026-11-26T09:00:00Z",
                        "machines": [machine]
                    })
                }
                (method, path) => {
                    let message = format!("unexpected {method} {path}");
                    return Box::pin(async move {
                        Err(ProcessError::Io {
                            program: "counting".into(),
                            message,
                        })
                    });
                }
            };
            Box::pin(async move {
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: body.to_string().into_bytes(),
                })
            })
        }
    }

    struct ScriptedDial {
        dials: AtomicUsize,
        hang_up_next: AtomicBool,
        guests: Mutex<Vec<std::thread::JoinHandle<()>>>,
    }

    impl ScriptedDial {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                dials: AtomicUsize::new(0),
                hang_up_next: AtomicBool::new(false),
                guests: Mutex::new(Vec::new()),
            })
        }

        fn join_guests(&self) {
            for handle in
                std::mem::take(&mut *self.guests.lock().unwrap_or_else(PoisonError::into_inner))
            {
                let _ = handle.join();
            }
        }
    }

    impl Dial for Arc<ScriptedDial> {
        fn dial(
            &self,
            _key: &BootKey,
            user: &str,
            _timeout: Duration,
        ) -> Result<MuxClient, DialError> {
            let index = self.dials.fetch_add(1, Ordering::SeqCst);
            let (host, guest) = UnixStream::pair()
                .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
            let mut reader = guest
                .try_clone()
                .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
            let mut writer = guest;
            let dial = Arc::clone(self);
            self.guests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(std::thread::spawn(move || {
                    let Ok((frame::REQUEST, _)) = frame::read_frame(&mut reader) else {
                        return;
                    };
                    let ready = v2::encode_ready("test", b"boot", v2::CAPABILITIES);
                    if frame::write_frame(&mut writer, frame::READY, &ready).is_err()
                        || writer.flush().is_err()
                    {
                        return;
                    }
                    let mut assembler = Assembler::new();
                    while let Ok((header, data)) = v2::read_frame(&mut reader) {
                        let Ok(Some((stream, CALL, _data))) = assembler.push(header, data) else {
                            continue;
                        };
                        if dial.hang_up_next.swap(false, Ordering::SeqCst) {
                            return;
                        }
                        let reply = ReadResponse {
                            total_bytes: index as u64,
                            ..ReadResponse::default()
                        }
                        .encode();
                        if v2::write_message(&mut writer, stream, RESULT, &reply).is_err()
                            || writer.flush().is_err()
                        {
                            return;
                        }
                    }
                }));
            let mut h_reader = host
                .try_clone()
                .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
            let mut h_writer = host
                .try_clone()
                .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
            let ready = MuxClient::handshake(
                &mut h_reader,
                &mut h_writer,
                &MuxClient::session_request(user, ""),
            )
            .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))?;
            MuxClient::from_parts(
                h_reader,
                h_writer,
                ready,
                Some(Box::new(move || {
                    let _ = host.shutdown(Shutdown::Both);
                })),
            )
            .map_err(|e| DialError::Pool(PoolError::Transport(e.to_string())))
        }
    }

    #[test]
    fn target_cache_skips_observations_while_live_and_invalidates_on_eviction_or_transport_error() {
        let clock = Arc::new(ManualClock::new("2026-11-26T09:00:00Z".parse().unwrap()));
        let runtime_http = Arc::new(CountingRuntime {
            observation_calls: AtomicUsize::new(0),
        });
        let dial = ScriptedDial::new();
        let pool = Arc::new(MuxPool::new(Box::new(Arc::clone(&dial)), clock.clone()));
        let provider = Arc::new(Firecracker {
            id: InstanceId::new("fc-test").unwrap(),
            runtime: Runtime::new(
                runtime_http.clone(),
                PathBuf::from("/fake.sock"),
                clock.clone(),
            ),
            clock: clock.clone(),
            configured: BTreeSet::new(),
            guest: GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: Mutex::new(None),
            runtime_known: std::sync::atomic::AtomicBool::new(false),
            exec_ids: Mutex::new(HashMap::new()),
            guest_versions: Mutex::new(HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: Mutex::new(HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::clone(&pool),
        });
        let fs = FirecrackerFs::new(
            provider.clone(),
            ExecutorFsFallback::new(provider).with_clock(clock),
        );

        // 1. Cold call: observes runtime once, dials once, caches Target for "int-1".
        let first = block_on(fs.over_v2(
            "int-1",
            WireReadRequest::default(),
            Duration::from_secs(5),
            true,
        ))
        .unwrap();
        assert!(matches!(
            first,
            WorkspaceFsReply::Ok(Outcome::Reply(ref r)) if r.total_bytes == 0
        ));
        assert_eq!(runtime_http.observation_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dial.dials.load(Ordering::SeqCst), 1);
        assert!(fs.cached_target("int-1").is_some());

        // 2. Subsequent fast-path calls hit cached Target + SlotKind::Live with ZERO extra
        //    `GET /v1/observations` IPC calls and ZERO extra dials.
        for _ in 0..5 {
            let warm = block_on(fs.over_v2(
                "int-1",
                WireReadRequest::default(),
                Duration::from_secs(5),
                true,
            ))
            .unwrap();
            assert!(matches!(
                warm,
                WorkspaceFsReply::Ok(Outcome::Reply(ref r)) if r.total_bytes == 0
            ));
        }
        assert_eq!(runtime_http.observation_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dial.dials.load(Ordering::SeqCst), 1);

        // 3. Evicting the session from MuxPool invalidates the cached Target and forces a fresh
        //    observation + dial on the next call.
        pool.evict("face0000000000000000000000000078");
        let after_evict = block_on(fs.over_v2(
            "int-1",
            WireReadRequest::default(),
            Duration::from_secs(5),
            true,
        ))
        .unwrap();
        assert!(matches!(
            after_evict,
            WorkspaceFsReply::Ok(Outcome::Reply(ref r)) if r.total_bytes == 1
        ));
        assert_eq!(runtime_http.observation_calls.load(Ordering::SeqCst), 2);
        assert_eq!(dial.dials.load(Ordering::SeqCst), 2);
        assert!(fs.cached_target("int-1").is_some());

        // 4. A transport hang-up on the warm fast path invalidates the cached Target and recovers
        //    on idempotent calls via fresh locate() + re-dial.
        dial.hang_up_next.store(true, Ordering::SeqCst);
        let after_drop = block_on(fs.over_v2(
            "int-1",
            WireReadRequest::default(),
            Duration::from_secs(5),
            true,
        ))
        .unwrap();
        assert!(matches!(
            after_drop,
            WorkspaceFsReply::Ok(Outcome::Reply(ref r)) if r.total_bytes == 2
        ));
        assert_eq!(runtime_http.observation_calls.load(Ordering::SeqCst), 3);
        assert_eq!(dial.dials.load(Ordering::SeqCst), 3);
        assert!(fs.cached_target("int-1").is_some());

        drop(fs);
        drop(pool);
        dial.join_guests();
    }
}
