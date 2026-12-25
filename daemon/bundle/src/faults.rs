//! The faults at the pipe (provider-kinds-k3.md, "The faults at the pipe"): a kind's process is
//! put under every fault of [`sw_compute::faults`] without a line of fault code in the kind.
//! [`Pipe`] wraps the daemon's side of a started bundle: the calls the adapter writes to the
//! process, and every exchange the process makes through `deps.http` or the broker.
//!
//! | Fault | Where | What happens |
//! | --- | --- | --- |
//! | `HangBefore` | The call | The call is held and never written. At its deadline on the suite's clock it is refused `SW_PROVIDER_TIMEOUT` |
//! | `HangAfter` | The call | The call is written and its answer held until its deadline, then answered as an unknown outcome |
//! | `LoseAnswer` | The call | The call is written and its answer dropped: an unknown outcome at once |
//! | `KillProcess` | The exchanges | Once the call's `after`-th exchange has answered, or at its first exchange when `after` is 0, the process group is killed |
//! | `FailRead` | The exchanges | Each exchange of the listing that names the resource is refused, every exchange when none is named. A listing none of whose exchanges names the resource has them all refused, so a kind that reads its machines in one exchange fails the whole read |
//! | `HangListing` | The call | The listing is held until the fault is cleared |
//! | `ExpireCredentials` | The broker | Every request goes upstream with a credential the upstream refuses, as an expired one is |
//!
//! [`Faults::effects`] answers none: the suite counts effects by listing. [`Faults::exchanges`]
//! counts the exchanges, so the suite knows where a write can be killed.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use serde_json::Value;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Clock, Executor, ExportedCapture, Fault, FaultKind,
    Faults, HttpRequest, HttpResponse, ImportedCapture, Instance, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LookupContext, OperationContext, ProcessError, ProviderError,
    ReadinessReading, Ready, RunReply, RunRequest, TransitionReceipt, TransitionRequest, UnixHttp,
    reason,
};
use sw_kernel_types::{Disposition, EffectFuture};

/// Kills the process that serves now.
pub type Kill = Arc<dyn Fn() + Send + Sync>;

/// What the pipe does with one exchange the process asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// Send it on.
    Pass,
    /// The process was killed at this exchange: answer nothing.
    Killed,
    /// Refuse it, as a failed read.
    Refuse,
    /// Send it with a credential the upstream refuses.
    Expired,
}

/// How a listing under a read fault treats its exchanges.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reading {
    /// The first pass: note whether an exchange names the resource.
    Noting(String),
    /// Refuse each exchange that names the resource.
    Naming(String),
    /// Refuse every exchange.
    Every,
}

#[derive(Default)]
struct State {
    armed: VecDeque<Fault>,
    hang_listing: bool,
    expired: bool,
    reading: Option<Reading>,
    named: bool,
    /// The last listing under a read fault for one resource failed whole: none of its
    /// exchanges named the resource alone.
    whole: bool,
    /// The kill armed for the call running now: kill once this many exchanges answered.
    kill_after: Option<u32>,
    answered: u32,
    killed: bool,
    listing_waker: Option<Waker>,
}

/// The pipe's faults over one started bundle.
pub struct Pipe {
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
    kill: Kill,
    held: AtomicUsize,
    exchanges: AtomicUsize,
}

impl std::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipe").finish_non_exhaustive()
    }
}

fn name_of(request: &HttpRequest) -> String {
    request.path.clone()
}

impl Pipe {
    pub fn new(clock: Arc<dyn Clock>, kill: Kill) -> Arc<Pipe> {
        Arc::new(Pipe {
            state: Mutex::default(),
            clock,
            kill,
            held: AtomicUsize::new(0),
            exchanges: AtomicUsize::new(0),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the pipe holds a call now.
    pub fn held(&self) -> bool {
        self.held.load(Ordering::SeqCst) > 0
    }

    /// The fault armed for the next call of `action` naming `resource`, taken.
    fn take(&self, action: &Action, resource: Option<&str>) -> Option<FaultKind> {
        let mut state = self.state();
        let at = state.armed.iter().position(|f| {
            &f.action == action
                && f.resource
                    .as_deref()
                    .is_none_or(|r| resource.is_some_and(|n| n == r))
        })?;
        let fault = state.armed.get_mut(at)?;
        let kind = fault.kind.clone();
        fault.times = fault.times.saturating_sub(1);
        if fault.times == 0 {
            state.armed.remove(at);
        }
        Some(kind)
    }

    /// One exchange the process asks for, by its path and query: what to do with it. The
    /// broker's authorizer and `deps.http` ask it alike.
    pub fn exchange(&self, path: &str) -> Exchange {
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        let kill = {
            let mut state = self.state();
            let kill = state.kill_after == Some(0) && !state.killed;
            if kill {
                state.killed = true;
            }
            kill
        };
        if kill {
            (self.kill)();
            return Exchange::Killed;
        }
        let mut state = self.state();
        let refused = match &state.reading {
            Some(Reading::Noting(resource)) => {
                if path.contains(resource.as_str()) {
                    state.named = true;
                }
                false
            }
            Some(Reading::Naming(resource)) => path.contains(resource.as_str()),
            Some(Reading::Every) => true,
            None => false,
        };
        if refused {
            Exchange::Refuse
        } else if state.expired {
            Exchange::Expired
        } else {
            Exchange::Pass
        }
    }

    /// An exchange answered: the armed kill falls due once enough have.
    pub fn answered(&self) {
        let kill = {
            let mut state = self.state();
            state.answered += 1;
            let due = state
                .kill_after
                .is_some_and(|after| state.answered >= after)
                && !state.killed;
            if due {
                state.killed = true;
            }
            due
        };
        if kill {
            (self.kill)();
        }
    }

    /// The daemon's `deps.http` client with the pipe's exchange faults.
    pub fn http(self: &Arc<Self>, inner: Arc<dyn UnixHttp>) -> Arc<dyn UnixHttp> {
        Arc::new(Http {
            pipe: self.clone(),
            inner,
        })
    }

    /// `instance` with the pipe's call faults: its faults are the pipe's.
    pub fn instance(self: &Arc<Self>, instance: Instance) -> Instance {
        let wrap = Arc::new(Piped {
            pipe: self.clone(),
            inner: instance.clone(),
        });
        let mut piped = instance.clone();
        piped.inventory = instance
            .inventory
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Inventory>);
        piped.allocator = instance
            .allocator
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Allocator>);
        piped.lifecycle = instance
            .lifecycle
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Lifecycle>);
        piped.executor = instance
            .executor
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Executor>);
        piped.captures = instance
            .captures
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Captures>);
        piped.ready = instance
            .ready
            .as_ref()
            .map(|_| wrap.clone() as Arc<dyn Ready>);
        piped.economics = instance.economics.clone();
        piped.preview = instance.preview.clone();
        piped.faults = Some(self.clone());
        piped
    }

    /// Runs `call`, a write of `action` under `op`, under the fault armed for it.
    fn write<'a, T: Send + 'a>(
        self: Arc<Self>,
        op: &'a OperationContext,
        action: Action,
        resource: Option<String>,
        call: EffectFuture<'a, Result<T, ProviderError>>,
    ) -> EffectFuture<'a, Result<T, ProviderError>> {
        let fault = self.take(&action, resource.as_deref());
        Box::pin(async move {
            let unknown = |cause: &str| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: cause.to_owned(),
            };
            match fault {
                Some(FaultKind::HangBefore) => {
                    let _held = Holding::new(&self.held);
                    drop(call);
                    self.until(op.deadline).await;
                    Err(ProviderError::refused(
                        reason::SW_PROVIDER_TIMEOUT,
                        action.clone(),
                        "the pipe held the call, unwritten, past its deadline",
                    ))
                }
                Some(FaultKind::HangAfter) => {
                    let _ = call.await;
                    let _held = Holding::new(&self.held);
                    self.until(op.deadline).await;
                    Err(unknown("the pipe held the answer past the call's deadline"))
                }
                Some(FaultKind::LoseAnswer) => {
                    let _ = call.await;
                    Err(unknown("the pipe dropped the answer"))
                }
                Some(FaultKind::KillProcess { after }) => {
                    {
                        let mut state = self.state();
                        state.kill_after = Some(after);
                        state.answered = 0;
                        state.killed = false;
                    }
                    let answer = call.await;
                    let killed = {
                        let mut state = self.state();
                        state.kill_after = None;
                        let killed = state.killed;
                        state.killed = false;
                        killed
                    };
                    if !killed {
                        // The write made fewer exchanges than the kill waited for: it is
                        // killed after its answer, as a process that dies at once would be.
                        (self.kill)();
                    }
                    answer
                }
                _ => call.await,
            }
        })
    }

    /// Waits until `deadline` on the suite's clock, or for ever with none.
    async fn until(&self, deadline: Option<jiff::Timestamp>) {
        loop {
            match deadline {
                Some(d) if self.clock.now() >= d => return,
                Some(d) => self.clock.sleep(d.duration_since(self.clock.now())).await,
                None => std::future::pending::<()>().await,
            }
        }
    }
}

/// One call the pipe holds, counted while it lives.
struct Holding<'a>(&'a AtomicUsize);

impl<'a> Holding<'a> {
    fn new(count: &'a AtomicUsize) -> Holding<'a> {
        count.fetch_add(1, Ordering::SeqCst);
        Holding(count)
    }
}

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The daemon's `deps.http` client under the pipe's exchange faults.
struct Http {
    pipe: Arc<Pipe>,
    inner: Arc<dyn UnixHttp>,
}

impl std::fmt::Debug for Http {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http").finish_non_exhaustive()
    }
}

fn refused_exchange(why: &str) -> ProcessError {
    ProcessError::Io {
        program: "sw-conform".into(),
        message: why.to_owned(),
    }
}

impl UnixHttp for Http {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let exchange = self.pipe.exchange(&name_of(&request));
        Box::pin(async move {
            match exchange {
                Exchange::Refuse => Err(refused_exchange(
                    "the pipe refused the exchange: a read fault",
                )),
                Exchange::Killed => {
                    Err(refused_exchange("the process was killed at this exchange"))
                }
                // A Unix socket carries no credential to expire.
                Exchange::Pass | Exchange::Expired => {
                    let answer = self.inner.request(request).await;
                    self.pipe.answered();
                    answer
                }
            }
        })
    }
}

impl Faults for Pipe {
    fn inject(&self, fault: Fault) {
        let mut state = self.state();
        match fault.kind {
            FaultKind::HangListing => state.hang_listing = true,
            FaultKind::ExpireCredentials { .. } => state.expired = true,
            _ => state.armed.push_back(fault),
        }
    }

    fn clear(&self) {
        let waker = {
            let mut state = self.state();
            state.armed.clear();
            state.hang_listing = false;
            state.expired = false;
            state.reading = None;
            state.listing_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn exchanges(&self) -> Option<usize> {
        Some(self.exchanges.load(Ordering::SeqCst))
    }

    fn whole_read(&self) -> bool {
        self.state().whole
    }
}

/// An instance's traits under the pipe's call faults.
struct Piped {
    pipe: Arc<Pipe>,
    inner: Instance,
}

fn missing() -> ! {
    panic!("a piped instance serves only what its instance serves")
}

impl Piped {
    /// The read fault armed for the next listing, taken: its resource, if it names one.
    fn read_fault(&self) -> Option<Option<String>> {
        let mut state = self.pipe.state();
        let at = state
            .armed
            .iter()
            .position(|f| f.kind == FaultKind::FailRead && f.action == Action::INVENTORY)?;
        let fault = state.armed.get_mut(at)?;
        let resource = fault.resource.clone();
        fault.times = fault.times.saturating_sub(1);
        if fault.times == 0 {
            state.armed.remove(at);
        }
        Some(resource)
    }

    fn reading(&self, reading: Option<Reading>) {
        let mut state = self.pipe.state();
        state.reading = reading;
        state.named = false;
    }
}

impl Inventory for Piped {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let Some(inner) = self.inner.inventory.clone() else {
            missing()
        };
        Box::pin(async move {
            if self.pipe.state().hang_listing {
                let _held = Holding::new(&self.pipe.held);
                std::future::poll_fn(|cx| {
                    let mut state = self.pipe.state();
                    if state.hang_listing {
                        state.listing_waker = Some(cx.waker().clone());
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
            }
            let Some(fault) = self.read_fault() else {
                return inner.observe(query).await;
            };
            self.pipe.state().whole = false;
            let reading = match fault {
                None => Reading::Every,
                Some(resource) => {
                    // A first pass notes whether any exchange of the listing names the
                    // resource: a listing that reads every machine in one exchange cannot
                    // fail for one alone, so its every exchange is refused.
                    self.reading(Some(Reading::Noting(resource.clone())));
                    let _ = inner.observe(query.clone()).await;
                    let mut state = self.pipe.state();
                    if state.named {
                        Reading::Naming(resource)
                    } else {
                        state.whole = true;
                        Reading::Every
                    }
                }
            };
            self.reading(Some(reading));
            let page = inner.observe(query).await;
            self.reading(None);
            page
        })
    }
}

fn allocation_resource(request: &AllocationRequest) -> Option<String> {
    match request {
        AllocationRequest::Create { name, .. } => name.clone(),
        AllocationRequest::Delete { id, .. } => Some(id.0.clone()),
    }
}

impl Allocator for Piped {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        let Some(inner) = &self.inner.allocator else {
            missing()
        };
        inner.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let Some(inner) = &self.inner.allocator else {
            missing()
        };
        let action = plan.request.action();
        let resource = allocation_resource(&plan.request);
        self.pipe
            .clone()
            .write(op, action, resource, inner.apply(op, plan))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.inner.allocator else {
            missing()
        };
        inner.reconcile(at, request)
    }
}

impl Lifecycle for Piped {
    fn supports_force_stop(&self) -> bool {
        self.inner
            .lifecycle
            .as_ref()
            .is_some_and(|inner| inner.supports_force_stop())
    }

    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let Some(inner) = &self.inner.lifecycle else {
            missing()
        };
        let action = request.action.action();
        let resource = Some(request.resource.clone());
        self.pipe
            .clone()
            .write(op, action, resource, inner.transition(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.inner.lifecycle else {
            missing()
        };
        inner.reconcile(at, request)
    }

    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let Some(inner) = &self.inner.lifecycle else {
            missing()
        };
        inner.adopt(op, resource)
    }
}

impl Executor for Piped {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let Some(inner) = &self.inner.executor else {
            missing()
        };
        let resource = Some(request.machine.clone());
        let call: EffectFuture<'a, Result<RunReply, ProviderError>> = inner.run(op, request);
        self.pipe.clone().write(op, Action::EXEC, resource, call)
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.inner.executor else {
            missing()
        };
        inner.reconcile(at, request)
    }
}

fn capture_resource(request: &CaptureRequest) -> Option<String> {
    match request {
        CaptureRequest::Capture { resource, .. } | CaptureRequest::Retire { resource, .. } => {
            Some(resource.clone())
        }
        CaptureRequest::Restore { into, .. } => Some(match into {
            sw_compute::RestoreInto::New { name, .. } => name.clone(),
            sw_compute::RestoreInto::InPlace { resource, .. } => resource.clone(),
        }),
    }
}

impl Captures for Piped {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        let Some(inner) = &self.inner.captures else {
            missing()
        };
        inner.plan(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let Some(inner) = &self.inner.captures else {
            missing()
        };
        let action = request.action();
        let resource = capture_resource(&request);
        self.pipe
            .clone()
            .write(op, action, resource, inner.apply(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let Some(inner) = &self.inner.captures else {
            missing()
        };
        inner.reconcile(at, request)
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        let Some(inner) = &self.inner.captures else {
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
        let Some(inner) = &self.inner.captures else {
            missing()
        };
        inner.export(op, capture, into)
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let Some(inner) = &self.inner.captures else {
            missing()
        };
        inner.import(op, from)
    }
}

impl Ready for Piped {
    fn steps(&self) -> Vec<String> {
        let Some(inner) = &self.inner.ready else {
            missing()
        };
        inner.steps()
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        let Some(inner) = &self.inner.ready else {
            missing()
        };
        inner.check(step)
    }
}
