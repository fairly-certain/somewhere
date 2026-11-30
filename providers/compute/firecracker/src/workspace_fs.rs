//! [`WorkspaceFs`] for Firecracker guests: each call goes over the machine's warm protocol v2
//! session from the [`MuxPool`](crate::pool::MuxPool), and to the executor fallback when the
//! guest speaks v1 only or lacks the method.
//!
//! A read, search, stat or list whose connection ended is sent once more on a new session. A
//! patch or a warm exec is never sent again: its connection may have ended after the guest
//! ran it, so the caller is told the outcome is unknown and reads before it retries.

use std::sync::Arc;
use std::time::Duration;

use sw_compute::workspace_fs::{
    FsFuture, ListReply, ListRequest, PatchReply, PatchRequest, ReadReply, ReadRequest,
    SearchReply, SearchRequest, StatReply, StatRequest, WarmExecReply, WarmExecRequest,
};
use sw_compute::{
    ExecutorFsFallback, MachineState, OperationContext, ProviderError, ProviderRefusal,
    WorkspaceFs, WorkspaceFsReply, reason,
};
use sw_guest_protocol::mux::CallError;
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
}

/// A running machine a call goes to.
pub(crate) struct Target {
    pub(crate) key: BootKey,
    pub(crate) user: String,
    pub(crate) name: String,
}

/// How a v2 exchange ended.
#[derive(Debug)]
pub(crate) enum Outcome<T> {
    Reply(T),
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

fn invoke_on_lease<M: Method>(
    lease: &crate::pool::SessionLease,
    name: &str,
    request: &M,
    timeout: Duration,
    left: Duration,
) -> Result<InvokeResult<M::Reply>, ProviderError> {
    if !lease.client().supports(M::NAME) {
        return Ok(InvokeResult::Outcome(Outcome::Fallback));
    }
    match lease.client().invoke(request, Some(left)) {
        Ok(reply) => Ok(InvokeResult::Outcome(Outcome::Reply(reply))),
        Err(CallError::Unsupported(_)) => Ok(InvokeResult::Outcome(Outcome::Fallback)),
        Err(CallError::Failure(f)) if f.code == "unknown_method" => {
            Ok(InvokeResult::Outcome(Outcome::Fallback))
        }
        Err(CallError::Failure(f)) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("{} in {name}: {}: {}", M::NAME, f.code, f.message),
        }),
        Err(CallError::Timeout) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_TIMEOUT,
            message: format!("{} in {name} timed out after {timeout:?}", M::NAME),
        }),
        Err(CallError::Decode(e)) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("{} in {name}: {e}", M::NAME),
        }),
        Err(lost @ (CallError::Closed(_) | CallError::Io(_))) => Ok(InvokeResult::Lost(lost)),
    }
}

/// Sends `request` over the machine's session, dialling one when it has none. A lost
/// connection is evicted; an idempotent call is then sent once more on a new session within the
/// caller's remaining deadline. Fallback is restricted strictly to confirmed v1-only guests or
/// unsupported methods; transient transport or launch-change failures always surface as errors.
#[cfg(test)]
pub(crate) fn exchange<M: Method>(
    pool: &Arc<MuxPool>,
    target: &Target,
    request: &M,
    timeout: Duration,
    idempotent: bool,
) -> Result<Outcome<M::Reply>, ProviderError> {
    exchange_attempts(
        pool,
        target,
        request,
        timeout,
        idempotent,
        if idempotent { 2 } else { 1 },
    )
}

fn exchange_attempts<M: Method>(
    pool: &Arc<MuxPool>,
    target: &Target,
    request: &M,
    timeout: Duration,
    idempotent: bool,
    max_attempts: usize,
) -> Result<Outcome<M::Reply>, ProviderError> {
    let name = &target.name;
    let span = jiff::SignedDuration::try_from(timeout).unwrap_or(jiff::SignedDuration::MAX);
    let deadline = pool
        .clock()
        .now()
        .checked_add(span)
        .unwrap_or(jiff::Timestamp::MAX);
    for attempt in 0..max_attempts {
        let left = remaining(pool.clock().as_ref(), deadline, M::NAME, name, timeout)?;
        let lease = match pool.lease(&target.key, &target.user, left) {
            Ok(Lease::V2(lease)) => lease,
            Ok(Lease::V1Only) => return Ok(Outcome::Fallback),
            Err(error) => return Err(map_pool_error(M::NAME, name, timeout, error)),
        };
        let left = remaining(pool.clock().as_ref(), deadline, M::NAME, name, timeout)?;
        let lost = match invoke_on_lease(&lease, name, request, timeout, left)? {
            InvokeResult::Outcome(outcome) => return Ok(outcome),
            InvokeResult::Lost(lost) => lost,
        };
        pool.evict_session(&target.key.machine_id, lease.client());
        drop(lease);
        if !idempotent {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!(
                    "the session to {name} ended during {} ({lost}); it may have run, so read the workspace before sending it again",
                    M::NAME
                ),
            });
        }
        if attempt + 1 == max_attempts {
            return Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("{} in {name}: {lost}", M::NAME),
            });
        }
    }
    Err(ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: format!("{} in {name}: session retries exhausted", M::NAME),
    })
}

impl FirecrackerFs {
    fn pool(&self) -> &Arc<MuxPool> {
        &self.provider.workspace
    }

    /// The running machine `name` names, or its state. A machine that is not running loses
    /// its session and is never started.
    async fn locate(&self, name: &str) -> Result<Result<Target, MachineState>, ProviderError> {
        let unread = |e: RuntimeError| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: e.to_string(),
        };
        let Some(found) = self.provider.find_for_exec(name).await.map_err(unread)? else {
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
            return Ok(Err(current));
        }
        let Some(user) = found.machine.guest_user.clone() else {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!("the runtime names no guest user for {name}"),
            )
            .resource(name)
            .into());
        };
        Ok(Ok(Target {
            key: BootKey {
                machine_id,
                boot: found.attempt_id.clone().unwrap_or_default(),
            },
            user,
            name: name.to_owned(),
        }))
    }

    /// Runs `request` over v2 on its own thread, or answers that the fallback must.
    ///
    /// When a live v2 session is already pooled for the machine's cached runtime ID, the call
    /// runs directly on that warm session without calling `GET /v1/observations?machine=<id>`
    /// (which live-probes systemd and vsock in `sw-machined`). If the warm session is absent,
    /// closed, or drops mid-call on an idempotent verb, this falls back to `locate()` +
    /// `exchange()` within the caller's remaining deadline.
    async fn over_v2<M>(
        &self,
        machine: &str,
        mut request: M,
        timeout: Duration,
        idempotent: bool,
    ) -> Result<WorkspaceFsReply<Outcome<M::Reply>>, ProviderError>
    where
        M: Method + Send + 'static,
        M::Reply: Send + 'static,
    {
        let pool = Arc::clone(self.pool());
        let span = jiff::SignedDuration::try_from(timeout).unwrap_or(jiff::SignedDuration::MAX);
        let deadline = pool
            .clock()
            .now()
            .checked_add(span)
            .unwrap_or(jiff::Timestamp::MAX);
        let mut remaining_timeout = timeout;
        let mut max_attempts = if idempotent { 2 } else { 1 };
        if let Some(machine_id) = self.provider.cached_exec_id(machine) {
            match pool.try_lease_warm(&machine_id) {
                Err(error) => {
                    return Err(map_pool_error(M::NAME, machine, timeout, error));
                }
                Ok(Some(lease)) => {
                    let left =
                        remaining(pool.clock().as_ref(), deadline, M::NAME, machine, timeout)?;
                    let name = machine.to_owned();
                    let pool_for_call = Arc::clone(&pool);
                    let id_for_call = machine_id.clone();
                    let (result, returned) = blocking("fc-guest-v2", move || {
                        let res = invoke_on_lease(&lease, &name, &request, timeout, left);
                        if matches!(res, Ok(InvokeResult::Lost(_))) {
                            pool_for_call.evict_session(&id_for_call, lease.client());
                        }
                        drop(lease);
                        (res, request)
                    })
                    .await;
                    request = returned;
                    match result? {
                        InvokeResult::Outcome(outcome) => {
                            return Ok(WorkspaceFsReply::Ok(outcome));
                        }
                        InvokeResult::Lost(lost) => {
                            if !idempotent {
                                return Err(ProviderError::Failed {
                                    reason: reason::SW_PROVIDER_FAILED,
                                    message: format!(
                                        "the session to {machine} ended during {} ({lost}); it may have run, so read the workspace before sending it again",
                                        M::NAME
                                    ),
                                });
                            }
                            remaining_timeout = remaining(
                                pool.clock().as_ref(),
                                deadline,
                                M::NAME,
                                machine,
                                timeout,
                            )?;
                            max_attempts = 1;
                        }
                    }
                }
                Ok(None) => {}
            }
        }
        let target = match self.locate(machine).await? {
            Ok(target) => target,
            Err(state) => return Ok(WorkspaceFsReply::NotRunning(state)),
        };
        let outcome = blocking("fc-guest-v2", move || {
            exchange_attempts(
                &pool,
                &target,
                &request,
                remaining_timeout,
                idempotent,
                max_attempts,
            )
        })
        .await?;
        Ok(WorkspaceFsReply::Ok(outcome))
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
