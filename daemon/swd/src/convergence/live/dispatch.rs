//! [`DaemonDispatch`]: the daemon-backed [`FleetDispatch`]. Targets resolve through this
//! daemon's identity and its `peers` View. A step's Intent is the child of the Operation the
//! step runs in, as its caller (principal, delegation and Context from the
//! [`StepContext`]): submitted here, or carried to the peer that owns its target through the
//! federation proxy (`Daemon::carry`), which carries a person or a delegated run and refuses
//! a root daemon principal.
//!
//! Every child that has not settled is tracked by its parent, so a step that runs past its
//! bound, or a wave that halts, cancels it here or at its owner rather than leaving it to
//! change the target after the run gave up on it.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_core::{Daemon, DaemonSlot, Remote};
use sw_kernel::{
    Budget, CapabilityName, Intent, IntentKey, OperationId, OperationIntent, Submitted, ViewRequest,
};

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
    live: Mutex<BTreeMap<String, Vec<Live>>>,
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
            live: Mutex::default(),
        }
    }

    #[must_use]
    pub fn with_settle_timeout(mut self, timeout: SignedDuration) -> Self {
        self.settle_timeout = timeout;
        self
    }

    fn track(&self, run: &str, child: Live) {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(run.to_owned())
            .or_default()
            .push(child);
    }

    fn untrack(&self, run: &str, operation: OperationId) {
        let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(children) = live.get_mut(run) {
            children.retain(|c| c.operation != operation);
            if children.is_empty() {
                live.remove(run);
            }
        }
    }

    async fn rows(&self, view: &str) -> Vec<Value> {
        let Some(daemon) = self.daemon.get() else {
            return Vec::new();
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
                context: Default::default(),
            })
            .await;
        page.map(|p| p.rows).unwrap_or_default()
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

    /// Follows `child` until it settles or `deadline` passes; past it, cancels the child.
    async fn follow(
        &self,
        daemon: &Daemon,
        ctx: &StepContext,
        child: Live,
        deadline: Timestamp,
    ) -> Dispatched {
        self.track(&ctx.run, child.clone());
        let settled = match child.owner {
            None => self.settle_local(child.operation, deadline).await,
            Some(_) => self.settle_remote(child.operation, deadline).await,
        };
        let done = match settled {
            Some(done) => done,
            None => {
                let cancelled = self.cancel(daemon, ctx, &child).await;
                timed_out(child.operation, cancelled)
            }
        };
        // A child waiting on a person stays tracked, so a halt withdraws its ask.
        if !matches!(done, Dispatched::AwaitingDecision { .. }) {
            self.untrack(&ctx.run, child.operation);
        }
        done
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
            resolve_in(&self.rows("peers").await, target)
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

    fn view_rows<'a>(&'a self, view: &'a str) -> sw_kernel::EffectFuture<'a, Vec<Value>> {
        Box::pin(async move {
            self.rows(view)
                .await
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
                .collect()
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
                        self.track(&ctx.run, child);
                        return done;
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
                    self.track(
                        &ctx.run,
                        Live {
                            operation,
                            owner: None,
                        },
                    );
                    Dispatched::AwaitingDecision {
                        operation: operation.to_string(),
                    }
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
            let children = self
                .live
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&ctx.run)
                .unwrap_or_default();
            let mut cancelled = Vec::new();
            for child in children {
                if self.cancel(daemon, ctx, &child).await {
                    cancelled.push(child.operation.to_string());
                } else {
                    tracing::warn!(operation = %child.operation, owner = ?child.owner, "fleet.converge: a live child could not be cancelled");
                }
            }
            cancelled
        })
    }
}
