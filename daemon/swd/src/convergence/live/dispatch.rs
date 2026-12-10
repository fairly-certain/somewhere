//! [`DaemonDispatch`]: the daemon-backed [`FleetDispatch`]. Targets resolve through this
//! daemon's identity and its `peers` View. A step's Intent is the child of the Operation the
//! step runs in, as its caller (principal, delegation and Context from the
//! [`StepContext`]): submitted here, or carried to the peer that owns its target through the
//! federation proxy (`Daemon::carry`), which carries a person or a delegated run and refuses
//! a root daemon principal.
//!
//! Every child that has not settled is tracked by its run, durably and before the step waits
//! on it ([`super::children`]), so a step that runs past its bound, a wave that halts, a run
//! the driver aborts at its capability's bound, or a crash cancels it here or at its owner
//! rather than leaving it to change the target after the run gave up on it. A timed-out child
//! stays tracked until its cancellation is delivered or it settled; the next start recovers
//! the children of runs that are no longer running ([`DaemonDispatch::recover`]).

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_core::{Daemon, DaemonSlot, Remote};
use sw_kernel::{
    Budget, CapabilityName, ContextId, Intent, IntentKey, OperationId, OperationIntent, Submitted,
    ViewRequest,
};

use super::children::{Child, ChildLedger};
pub(crate) use super::wire::resolve_in;
use super::wire::{failed, from_core, settled, settled_wire, stopped, timed_out};
use super::{Dispatched, FleetDispatch, Route};
use crate::convergence::{StepContext, reason};

/// How long a dispatched step may take before the executor gives up on it: inside the
/// 5-minute bound of the capability that runs it.
pub const DEFAULT_SETTLE_TIMEOUT: SignedDuration = SignedDuration::from_mins(4);
const POLL: SignedDuration = SignedDuration::from_millis(250);

/// A child that has not settled: its Operation and the daemon that owns it, when another.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Live {
    operation: OperationId,
    owner: Option<String>,
}

/// The daemon-backed [`FleetDispatch`].
pub struct DaemonDispatch {
    daemon: DaemonSlot,
    clock: Arc<dyn Clock>,
    settle_timeout: SignedDuration,
    /// The children that have not settled, by the run whose step submitted them.
    children: ChildLedger,
}

impl fmt::Debug for DaemonDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonDispatch")
            .field("settle_timeout", &self.settle_timeout)
            .finish_non_exhaustive()
    }
}

impl DaemonDispatch {
    pub fn new(daemon: DaemonSlot, clock: Arc<dyn Clock>) -> Self {
        Self {
            daemon,
            clock,
            settle_timeout: DEFAULT_SETTLE_TIMEOUT,
            children: ChildLedger::default(),
        }
    }

    /// A dispatcher whose unsettled children are kept in `dir/active_children.json`,
    /// reloading what a previous start left there for [`Self::recover`].
    pub fn durable(daemon: DaemonSlot, clock: Arc<dyn Clock>, dir: &Path) -> Result<Self, String> {
        Ok(Self {
            children: ChildLedger::durable(dir)?,
            ..Self::new(daemon, clock)
        })
    }

    #[must_use]
    pub fn with_settle_timeout(mut self, timeout: SignedDuration) -> Self {
        self.settle_timeout = timeout;
        self
    }

    /// Records `child` of `ctx`'s run durably before anything waits on it. When it cannot be
    /// recorded, it is cancelled at once and the step fails: a crash would orphan it.
    async fn track(&self, daemon: &Daemon, ctx: &StepContext, child: &Live) -> Option<Dispatched> {
        let record = Child {
            operation: child.operation.to_string(),
            owner: child.owner.clone(),
            caller: ctx.persisted(),
        };
        let Err(e) = self.children.track(&ctx.run, record) else {
            return None;
        };
        let cancelled = self.cancel(daemon, ctx, child).await;
        Some(Dispatched::Failed {
            reason: reason::SW_CONVERGE_STATE_UNWRITTEN.as_str().to_owned(),
            message: format!(
                "child {} was not recorded durably ({e}), so it was cancelled (delivered: {cancelled})",
                child.operation
            ),
        })
    }

    fn untrack(&self, run: &str, operation: OperationId) {
        self.children.untrack(run, &operation.to_string());
    }

    /// Whether `child` has settled, here or as its owner last answered.
    async fn settled_now(&self, daemon: &Daemon, child: &Live) -> bool {
        match &child.owner {
            // An Operation this daemon does not know cannot still change anything.
            None => match daemon.operation(child.operation).await {
                Ok(Some(read)) => settled(&read).is_some(),
                Ok(None) => true,
                Err(_) => false,
            },
            Some(_) => match daemon.remote(child.operation).await {
                Some(Remote::Replicated { read, .. }) => settled(&read).is_some(),
                Some(Remote::Answered { operation, .. }) => settled_wire(&operation)
                    .is_some_and(|d| !matches!(d, Dispatched::AwaitingDecision { .. })),
                None => false,
            },
        }
    }

    /// Cancels `child` of `run` as `ctx`'s caller, and forgets it once the cancellation was
    /// delivered or it settled: one that is neither stays recorded for the next attempt.
    async fn withdraw(&self, daemon: &Daemon, ctx: &StepContext, run: &str, child: &Live) -> bool {
        if self.settled_now(daemon, child).await {
            self.untrack(run, child.operation);
            return false;
        }
        if self.cancel(daemon, ctx, child).await {
            self.untrack(run, child.operation);
            return true;
        }
        tracing::warn!(operation = %child.operation, owner = ?child.owner, "fleet.converge: a live child could not be cancelled; it stays recorded");
        false
    }

    /// Cancels the recorded children of every run that is no longer running (a run the
    /// driver aborted, or one a crash stopped), and forgets those that settled. Answers the
    /// Operations it cancelled.
    pub async fn recover(&self) -> Vec<String> {
        let Some(daemon) = self.daemon.get() else {
            return Vec::new();
        };
        let mut cancelled = Vec::new();
        for (run, child) in self.children.all() {
            let Ok(operation) = child.operation.parse::<OperationId>() else {
                self.children.untrack(&run, &child.operation);
                continue;
            };
            // A run still running halts or finishes its own children.
            if let Ok(parent) = run.parse::<OperationId>()
                && let Ok(Some(read)) = daemon.operation(parent).await
                && !matches!(read.record.state, sw_kernel::OperationState::Settled(_))
            {
                continue;
            }
            let Some(ctx) = StepContext::replayed(&child.caller, "recover") else {
                tracing::warn!(%run, operation = %child.operation, "fleet.converge: an orphaned child names no caller to cancel it as");
                continue;
            };
            let live = Live {
                operation,
                owner: child.owner.clone(),
            };
            if self.withdraw(daemon, &ctx, &run, &live).await {
                cancelled.push(child.operation.clone());
            }
        }
        cancelled
    }

    async fn rows(&self, view: &str, context: &ContextId) -> Result<Vec<Value>, String> {
        let Some(daemon) = self.daemon.get() else {
            return Err(format!(
                "the {view} View cannot be read: the daemon is not running"
            ));
        };
        // The catalogue serves the federation's Views (`peers`) and replicated rows
        // (`machines`), as the transport does; without one it is the kernel's View.
        let page = daemon
            .catalogue_view(ViewRequest {
                view: view.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: context.clone(),
            })
            .await;
        page.map(|p| p.rows)
            .map_err(|e| format!("the {view} View cannot be read: {e}"))
    }

    async fn settle_local(
        &self,
        operation: OperationId,
        deadline: Timestamp,
    ) -> Option<Dispatched> {
        let daemon = self.daemon.get()?;
        let mut changes = daemon.feed().changes();
        loop {
            changes.borrow_and_update();
            match daemon.operation(operation).await {
                Ok(Some(read)) => {
                    if let Some(done) = settled(&read) {
                        return Some(done);
                    }
                }
                Ok(None) => {}
                Err(e) => return Some(from_core(e)),
            }
            if self.clock.now() >= deadline {
                return None;
            }
            tokio::select! {
                _ = changes.changed() => {}
                () = self.clock.sleep(POLL) => {}
            }
        }
    }

    /// Follows a carried child. The owner's authenticated answer carries its output under
    /// `result` ([`super::wire::wire_output`]): a success that names its output is taken as it
    /// is, without waiting for the replicated journal; one that names none is followed to the
    /// replica for it, and past the deadline the known success is kept rather than discarded.
    async fn settle_remote(
        &self,
        operation: OperationId,
        deadline: Timestamp,
    ) -> Option<Dispatched> {
        let daemon = self.daemon.get()?;
        let mut succeeded = false;
        loop {
            match daemon.remote(operation).await {
                Some(Remote::Replicated { read, .. }) => {
                    if let Some(done) = settled(&read) {
                        return Some(done);
                    }
                }
                Some(Remote::Answered {
                    operation: wire, ..
                }) => match settled_wire(&wire) {
                    Some(Dispatched::Succeeded { output }) if !output.is_null() => {
                        return Some(Dispatched::Succeeded { output });
                    }
                    Some(Dispatched::Succeeded { .. }) => succeeded = true,
                    Some(done) => return Some(done),
                    None => {}
                },
                None => {}
            }
            if self.clock.now() >= deadline {
                return succeeded.then_some(Dispatched::Succeeded {
                    output: Value::Null,
                });
            }
            self.clock.sleep(POLL).await;
        }
    }

    /// Asks for `child` to be cancelled as `ctx`'s caller: delivered here, or carried to its
    /// owner as `kernel.operation.cancel.v1` naming it. Answers whether it was delivered.
    async fn cancel(&self, daemon: &Daemon, ctx: &StepContext, child: &Live) -> bool {
        let Ok(key) = IntentKey::new(format!("cancel-{}", child.operation)) else {
            return false;
        };
        match &child.owner {
            None => daemon
                .deliver(
                    child.operation,
                    OperationIntent::Cancel { key },
                    ctx.principal.clone(),
                )
                .await
                .is_ok(),
            Some(owner) => {
                let Ok(capability) = CapabilityName::new(sw_names::KERNEL_OPERATION_CANCEL_V1)
                else {
                    return false;
                };
                let intent = Intent {
                    principal: ctx.principal.clone(),
                    delegation: ctx.delegation.clone(),
                    parent: Some(child.operation),
                    key,
                    capability,
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ctx.context.clone(),
                };
                daemon.carry(owner, intent).await.is_ok()
            }
        }
    }

    /// Follows `child`, recorded first, until it settles or `deadline` passes; past it,
    /// cancels the child, which stays recorded until the cancellation was delivered.
    async fn follow(
        &self,
        daemon: &Daemon,
        ctx: &StepContext,
        child: Live,
        deadline: Timestamp,
    ) -> Dispatched {
        if let Some(refused) = self.track(daemon, ctx, &child).await {
            return refused;
        }
        let settled = match child.owner {
            None => self.settle_local(child.operation, deadline).await,
            Some(_) => self.settle_remote(child.operation, deadline).await,
        };
        match settled {
            // A child waiting on a person stays tracked, so a halt withdraws its ask.
            Some(done @ Dispatched::AwaitingDecision { .. }) => done,
            Some(done) => {
                self.untrack(&ctx.run, child.operation);
                done
            }
            None => {
                let cancelled = self.withdraw(daemon, ctx, &ctx.run, &child).await;
                timed_out(child.operation, cancelled)
            }
        }
    }
}

impl FleetDispatch for DaemonDispatch {
    fn resolve<'a>(&'a self, target: &'a str) -> sw_kernel::EffectFuture<'a, Option<Route>> {
        Box::pin(async move {
            let daemon = self.daemon.get()?;
            let target = target.trim();
            if target.eq_ignore_ascii_case(&daemon.info().id.to_string()) {
                return Some(Route::Local);
            }
            let rows = self.rows("peers", &ContextId::default()).await;
            resolve_in(&rows.unwrap_or_default(), target)
        })
    }

    fn has_capability(&self, capability: &str) -> bool {
        let (Some(daemon), Ok(name)) = (self.daemon.get(), CapabilityName::new(capability)) else {
            return false;
        };
        daemon.registry().get(&name).is_some()
    }

    fn local_daemon(&self) -> Option<String> {
        self.daemon.get().map(|d| d.info().id.to_string())
    }

    fn view_rows<'a>(
        &'a self,
        view: &'a str,
        context: &'a ContextId,
    ) -> sw_kernel::EffectFuture<'a, Result<Vec<Value>, String>> {
        Box::pin(async move {
            Ok(self
                .rows(view, context)
                .await?
                .into_iter()
                .map(|row| {
                    let Some(mut current) = row.get("current").cloned() else {
                        return row;
                    };
                    // The catalogue labels a row's owner (and its key) beside its value.
                    if let Some(members) = current.as_object_mut() {
                        for label in ["key", "owner"] {
                            if let Some(v) = row.get(label).filter(|v| !v.is_null())
                                && !members.contains_key(label)
                            {
                                members.insert(label.into(), v.clone());
                            }
                        }
                    }
                    current
                })
                .collect())
        })
    }

    fn dispatch<'a>(
        &'a self,
        ctx: &'a StepContext,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> sw_kernel::EffectFuture<'a, Dispatched> {
        Box::pin(async move {
            let Some(daemon) = self.daemon.get() else {
                return stopped();
            };
            let (name, key) = match (CapabilityName::new(capability), IntentKey::new(key)) {
                (Ok(c), Ok(k)) => (c, k),
                (Err(e), _) => return failed(reason::SW_CONVERGE_ARGUMENTS.as_str(), e),
                (_, Err(e)) => return failed(reason::SW_CONVERGE_ARGUMENTS.as_str(), e),
            };
            let owner = match route {
                Route::Peer { daemon: peer } => Some(peer.clone()),
                // A machine another daemon owns goes to that daemon, by the catalogue.
                Route::Local => daemon.owner_of_call(&name, &arguments).await,
            };
            let intent = Intent {
                principal: ctx.principal.clone(),
                delegation: ctx.delegation.clone(),
                parent: ctx.parent,
                key,
                capability: name,
                arguments,
                expires: None,
                preconditions: Vec::new(),
                context: ctx.context.clone(),
            };
            let deadline = self.clock.now() + self.settle_timeout;
            if let Some(owner) = owner {
                let carried = match daemon.carry(&owner, intent).await {
                    Ok(c) => c,
                    Err(e) => return from_core(e),
                };
                let Some(id) = carried
                    .operation
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| id.parse::<OperationId>().ok())
                else {
                    return Dispatched::Failed {
                        reason: reason::SW_CONVERGE_HALTED.as_str().to_owned(),
                        message: format!("{owner} answered an Operation with no ID"),
                    };
                };
                let child = Live {
                    operation: id,
                    owner: Some(owner),
                };
                match settled_wire(&carried.operation) {
                    // Tracked before it is answered, so a halt withdraws the ask at its owner.
                    Some(done @ Dispatched::AwaitingDecision { .. }) => {
                        return self.track(daemon, ctx, &child).await.unwrap_or(done);
                    }
                    // The owner's authenticated answer names the output: it holds as it is.
                    Some(Dispatched::Succeeded { output }) if !output.is_null() => {
                        return Dispatched::Succeeded { output };
                    }
                    // A success with no output is followed to the replica for it.
                    Some(Dispatched::Succeeded { .. }) | None => {}
                    Some(done) => return done,
                }
                return self.follow(daemon, ctx, child, deadline).await;
            }
            match daemon.submit(intent).await {
                Ok(Submitted::Asked { operation, .. }) => {
                    // Tracked, so a halt withdraws the ask rather than leaving it pending.
                    let child = Live {
                        operation,
                        owner: None,
                    };
                    self.track(daemon, ctx, &child)
                        .await
                        .unwrap_or(Dispatched::AwaitingDecision {
                            operation: operation.to_string(),
                        })
                }
                Ok(submitted) => {
                    let child = Live {
                        operation: submitted.operation(),
                        owner: None,
                    };
                    self.follow(daemon, ctx, child, deadline).await
                }
                Err(e) => from_core(e),
            }
        })
    }

    fn cancel_children<'a>(
        &'a self,
        ctx: &'a StepContext,
    ) -> sw_kernel::EffectFuture<'a, Vec<String>> {
        Box::pin(async move {
            let Some(daemon) = self.daemon.get() else {
                return Vec::new();
            };
            let mut cancelled = Vec::new();
            for child in self.children.of_run(&ctx.run) {
                let Ok(operation) = child.operation.parse::<OperationId>() else {
                    self.children.untrack(&ctx.run, &child.operation);
                    continue;
                };
                let live = Live {
                    operation,
                    owner: child.owner,
                };
                if self.withdraw(daemon, ctx, &ctx.run, &live).await {
                    cancelled.push(child.operation);
                }
            }
            cancelled
        })
    }

    fn recover_children(&self) -> sw_kernel::EffectFuture<'_, Vec<String>> {
        Box::pin(self.recover())
    }
}
