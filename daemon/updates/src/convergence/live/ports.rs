//! The ports the live executor drives: where a target runs ([`Route`]), how a dispatched
//! capability settled ([`Dispatched`]), and the dispatch, host-updater, release-locator and
//! activation seams the daemon and the tests fill.

use std::fmt;

use serde_json::{Value, json};
use sw_kernel::{ContextId, EffectFuture, Reason};

use super::ReleaseArtifacts;
use crate::convergence::{StepContext, TargetOutcome, reason};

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

/// Live release digest and daemon epoch reported by a peer health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHealth {
    pub digest: Option<String>,
    pub epoch: Option<i64>,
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

    /// This daemon's own ID, which a `machines` row it owns may name as its `owner`; none when
    /// the daemon is not running (a test).
    fn local_daemon(&self) -> Option<String>;

    /// The rows of the View `view` on this daemon, each its `current` member when it has one,
    /// with the row's catalogue labels (`key`, `owner`) beside its members when it has none.
    /// The rows are those of `context`, as the kernel folds each Context apart. An error
    /// when the View cannot be read: a caller that guards on it fails closed.
    fn view_rows<'a>(
        &'a self,
        view: &'a str,
        context: &'a ContextId,
    ) -> EffectFuture<'a, Result<Vec<Value>, String>>;

    /// Submits `capability` with `arguments` under `key` along `route` as `ctx`'s caller and
    /// as a child of its Operation, and waits until it settles within the dispatcher's own
    /// bound. A step that does not settle in time is cancelled before it is reported.
    fn dispatch<'a>(
        &'a self,
        ctx: &'a StepContext,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> EffectFuture<'a, Dispatched>;

    /// Cancels the children of `ctx`'s Operation that have not settled, here or at their
    /// owner, and answers the Operations it asked to cancel.
    fn cancel_children<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Vec<String>>;

    /// Cancels the recorded children of runs that are no longer running (aborted, or stopped
    /// by a crash), at a start. Answers the Operations it cancelled.
    fn recover_children(&self) -> EffectFuture<'_, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Attaches the live federation handle so canary verification can query a peer's live
    /// `/v1/peers/hello` instead of a stale enrolment snapshot.
    fn attach_federation(&self, federation: std::sync::Arc<sw_federation::Federation>) {
        let _ = federation;
    }

    /// Queries `daemon`'s live `/v1/peers/hello` for its currently advertised manifest digest.
    /// Returns `Some(digest)` when a live federation answered (do not fall back to the stale
    /// `peers` View), or `None` when running without a live federation (unit tests).
    fn live_peer_release_digest<'a>(
        &'a self,
        daemon: &'a str,
    ) -> EffectFuture<'a, Option<Option<String>>> {
        let _ = daemon;
        Box::pin(async { None })
    }

    /// Queries `daemon`'s live health (`digest` and daemon `epoch`) for canary soak checks.
    /// Returns `Some(health)` when the peer answered, or `None` when unreachable / failed.
    /// Default reads the `peers` View row so test fakes work without live federation.
    fn live_peer_health<'a>(&'a self, daemon: &'a str) -> EffectFuture<'a, Option<PeerHealth>> {
        Box::pin(async move {
            let rows = self.view_rows("peers", &ContextId::default()).await.ok()?;
            super::wire::peer_health(&rows, daemon)
        })
    }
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
    /// Refuse a release whose canonical manifest digest is not this one, before anything is
    /// committed (`--expect-manifest-digest`).
    pub expect_manifest_digest: Option<String>,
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

/// Finds a release's signed manifest and guest agent on this host for `guest.upgrade.v1`,
/// and reads a staged release's manifest.
pub trait ReleaseLocator: Send + Sync + fmt::Debug {
    /// The staged release `version` with the guest agent for `platform` (`linux-amd64`,
    /// `linux-arm64`). Its digest is always hashed from the manifest bytes found; a `pinned`
    /// digest skips every candidate whose manifest does not hash to it, and a `channel` every
    /// candidate whose signed manifest names another channel.
    fn artifacts(
        &self,
        version: &str,
        platform: &str,
        pinned: Option<&str>,
        channel: Option<&str>,
    ) -> Result<ReleaseArtifacts, String>;

    /// The `release-manifest.json` text committed in `release_dir`.
    fn manifest_at(&self, release_dir: &str) -> Result<String, String>;

    /// The canonical digest of the release that is current on this host, when one is.
    fn current_digest(&self) -> Option<String>;
}

/// Starts the detached activation of a staged release, outside the Operation that staged it.
pub trait ActivationLauncher: Send + Sync + fmt::Debug {
    /// Starts `program` with `args` in its own session, its output appended to `log`, and
    /// answers once it is started, never waiting for it to finish.
    fn launch<'a>(
        &'a self,
        program: &'a std::path::Path,
        args: Vec<String>,
        log: &'a std::path::Path,
        unit: &'a str,
    ) -> EffectFuture<'a, Result<(), String>>;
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
