//! The ports the live executor drives: where a target runs ([`Route`]), how a dispatched
//! capability settled ([`Dispatched`]), and the dispatch, host-updater and release-locator
//! seams the daemon and the tests fill.

use std::fmt;

use serde_json::{Value, json};
use sw_kernel::{EffectFuture, Reason};

use super::ReleaseArtifacts;
use crate::convergence::{TargetOutcome, reason};

/// Where a convergence target runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// This daemon's own host.
    Local,
    /// An enrolled peer daemon, by its daemon ID.
    Peer { daemon: String },
}

impl Route {
    pub(crate) fn as_json(&self) -> Value {
        match self {
            Route::Local => json!({"kind": "local"}),
            Route::Peer { daemon } => json!({"kind": "peer", "daemon": daemon}),
        }
    }
}

/// How a dispatched capability settled.
#[derive(Debug, Clone, PartialEq)]
pub enum Dispatched {
    /// The Operation succeeded with this output.
    Succeeded { output: Value },
    /// The Operation failed, or the owner refused it, for a reason that holds.
    Failed { reason: String, message: String },
    /// The owner could not be reached: not answering, its link failing, or revoked.
    Unreachable { message: String },
    /// A transient failure worth retrying: a busy daemon, a timeout, a 5xx.
    Transient { reason: String, message: String },
    /// The Operation waits on a person's decision.
    AwaitingDecision { operation: String },
}

/// Resolves convergence targets and sends capabilities to them (the daemon, or a test fake).
pub trait FleetDispatch: Send + Sync + fmt::Debug {
    /// The route `target` names: this host, an enrolled peer, or none when it is neither.
    fn resolve<'a>(&'a self, target: &'a str) -> EffectFuture<'a, Option<Route>>;

    /// Whether this daemon registered `capability`.
    fn has_capability(&self, capability: &str) -> bool;

    /// Submits `capability` with `arguments` under `key` along `route` and waits until it
    /// settles, within the dispatcher's own bound.
    fn dispatch<'a>(
        &'a self,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> EffectFuture<'a, Dispatched>;
}

/// One run of the host updater.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostUpdateRequest {
    pub version: String,
    /// `stable`, `beta` or `canary`; none follows the updater's own.
    pub channel: Option<String>,
    /// Verify and commit the release under `releases/` without making it current.
    pub stage_only: bool,
    /// Apply the release's `swd` and reconcile supervisors with its health gate.
    pub apply_daemon: bool,
}

/// What the host updater did.
#[derive(Debug, Clone, PartialEq)]
pub enum HostUpdateOutcome {
    /// It finished; `result` is the updater's JSON `Result`.
    Done { result: Value },
    /// It refused or failed, with its `SW_*` reason.
    Failed {
        reason: String,
        message: String,
        retryable: bool,
    },
}

/// The host updater (`sw update` / `sw rollback`), or a test fake.
pub trait HostUpdater: Send + Sync + fmt::Debug {
    fn update<'a>(&'a self, request: &'a HostUpdateRequest) -> EffectFuture<'a, HostUpdateOutcome>;

    /// Swaps back to the previously active release.
    fn rollback(&self) -> EffectFuture<'_, HostUpdateOutcome>;
}

/// Finds a release's signed manifest and guest agent on this host for `guest.upgrade.v1`.
pub trait ReleaseLocator: Send + Sync + fmt::Debug {
    fn artifacts(&self, version: &str) -> Result<ReleaseArtifacts, String>;
}

/// Maps a dispatched capability's settlement to a convergence outcome.
pub(crate) fn outcome_of(
    route: &Route,
    capability: &str,
    target: &str,
    dispatched: Dispatched,
) -> TargetOutcome {
    match dispatched {
        Dispatched::Succeeded { output } => TargetOutcome::Succeeded {
            detail: json!({
                "target": target,
                "capability": capability,
                "route": route.as_json(),
                "output": output,
            }),
        },
        Dispatched::Failed { reason, message } => TargetOutcome::Failed {
            reason: Reason::read(reason),
            message: format!("{capability} on {target}: {message}"),
        },
        Dispatched::Unreachable { message } => TargetOutcome::DeferredOffline {
            reason: format!("{target} is unreachable: {message}"),
        },
        Dispatched::Transient { reason, message } => TargetOutcome::RetryableError {
            reason: Reason::read(reason),
            message: format!("{capability} on {target}: {message}"),
        },
        Dispatched::AwaitingDecision { operation } => TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_APPROVAL_REQUIRED,
            message: format!(
                "{capability} on {target} waits on a decision (Operation {operation}); answer it, then converge again"
            ),
        },
    }
}
