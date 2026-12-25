//! The provider conformance suite ("Provider addition"; rust-r2.md, "forge-compute"): any
//! kind runs it through [`run`] with its factory and a [`Harness`] saying what the suite may
//! do with the instance. Nine of its twelve lines are the Go suite's: inventory identity,
//! unsupported actions, timeout, cancellation, duplicate Intent, ambiguous remote outcome,
//! exact-target deletion, partial observation and resource leaks. Three are K1's: lookup
//! after restart (F147), capture and restore, and run a command. A part that needs a real
//! machine, a verb or a fault the instance cannot serve is skipped with its reason, never
//! passed.
//!
//! Rust states the Go suite's context semantics through the future: a deadline is the
//! [`OperationContext`]'s, which the provider honours by the harness's manual clock, and a
//! cancellation is the future dropped mid-call. The reconcile read of the same attempt then
//! states what happened, as the kernel's recovery asks it. It takes a [`LookupContext`],
//! which has no deadline, and the request the write took.
//!
//! The lookup-after-restart line builds a second instance from the same factory and
//! configuration, with no memory of the first, and asks it about the first's creates,
//! deletes, starts, stops and captures. Each answer is completed, or absent with its proof, never
//! unknown: a kind answers a lookup from its provider, never from its own memory. Each part
//! also asks about the attempt before its write runs, which must read absent.
//!
//! The suite polls every call with a no-op waker and moves the manual clock while a call
//! waits, so a run is the same every time.
//!
//! The unsupported-actions line holds each listed resource to the lifecycle actions it names:
//! every one it names is taken, never refused as unsupported, and every one it leaves out is
//! refused before any effect, naming the action and the constraint that rules it out, because
//! a machines row offers a wake or a sleep from that set. A start or stop that changed the
//! resource is undone with the other. Its state refusals hold each verb to the states it
//! starts from: a delete of a running machine and a start of a paused one are refused before
//! any effect, naming the state.
//!
//! The capture-and-restore line captures a stopped machine through [`Captures`]: a running
//! one is refused, one key makes one capture, a lost answer is found by its lookup, a new
//! machine comes from a capture after the original is deleted, and another instance's
//! capture is refused. Track D adds two parts: a restore in place puts a stopped machine back
//! to a capture under the same name and resource ID, refuses a running one, and is found by
//! its lookup after a lost answer; a retire removes a capture once, is found by its lookup
//! after a lost answer, and leaves nothing to restore from.
//!
//! The run-command line runs plain argument vectors through [`Executor`]: a non-zero exit is
//! an answer, a machine at rest answers that it is not running and nothing starts, and a
//! run's lookup answers unknown, or from a record of runs by key, never absent from the
//! machine's state.
//!
//! An instance with a lifecycle and a seeded resource also runs the timeout, cancellation,
//! duplicate and ambiguous-outcome lines on transitions: a start of the seeded resource held
//! by a fault, dropped, repeated under one attempt, or with its answer lost, each followed by
//! the reconcile read of the same attempt and a stop that puts the resource back at rest. A
//! transition or a create reached over a socket cannot tell a request held before its effect
//! from one held after it, so either may answer an unknown outcome; the reconcile read must
//! then state which it was.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod bundle_matrix;
mod cycle1_invariants;
mod dogfood;
mod drive;
pub mod file_transfer;
pub mod host_faults;
pub mod network;
pub mod pack_behaviour;
pub mod roles;
mod sdk_contract;
mod terminal;

pub use cycle1_invariants::binary_output_reply;
pub use dogfood::stdin_digest_reply;
use drive::{drive, kill_points, poll_once};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_kernel_types::{
    CapabilityName, CoverageStatus, Disposition, EffectFuture, OperationId, RestartCount,
};

use sw_compute::{Action, Allocation, InstanceId, LifecycleAction, MachineState, Resource, Spec};
use sw_compute::{
    AllocationReceipt, AllocationRequest, Allocator, CaptureReceipt, CaptureRequest, Captures,
    CoverageScope, Executor, InventoryPage, InventoryQuery, Lifecycle, LookupContext,
    OperationContext, RestoreInto, TransitionRequest, capture_of, resource_of,
};
use sw_compute::{Clock, Deps, ManualClock};
use sw_compute::{Factory, Instance, InstanceConfig, InstanceRegistry};
use sw_compute::{Fault, FaultKind};
use sw_compute::{ProviderError, reason};
use sw_compute::{RunOutput, RunReply, RunRequest};

/// The lines, in the order [`run`] runs them. Resource leaks runs last, so it counts what
/// every other line made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Line {
    InventoryIdentity,
    UnsupportedActions,
    Timeout,
    Cancellation,
    DuplicateIntent,
    AmbiguousRemoteOutcome,
    ExactTargetDeletion,
    PartialObservation,
    LookupAfterRestart,
    CaptureAndRestore,
    RunCommand,
    BrokerChannel,
    Readiness,
    KilledMidCall,
    CredentialsExpired,
    LargeBinaryStdin,
    PostDeleteVisibility,
    PreviewAccess,
    MetadataAndAttemptLookup,
    PostDeleteTombstoneStability,
    ServerTtlCeiling,
    AccountScopePrivacy,
    FileTransfer,
    ResourceLeaks,
}

impl Line {
    pub const ALL: [Line; 24] = [
        Line::InventoryIdentity,
        Line::UnsupportedActions,
        Line::Timeout,
        Line::Cancellation,
        Line::DuplicateIntent,
        Line::AmbiguousRemoteOutcome,
        Line::ExactTargetDeletion,
        Line::PartialObservation,
        Line::LookupAfterRestart,
        Line::CaptureAndRestore,
        Line::RunCommand,
        Line::BrokerChannel,
        Line::Readiness,
        Line::KilledMidCall,
        Line::CredentialsExpired,
        Line::LargeBinaryStdin,
        Line::PostDeleteVisibility,
        Line::PreviewAccess,
        Line::MetadataAndAttemptLookup,
        Line::PostDeleteTombstoneStability,
        Line::ServerTtlCeiling,
        Line::AccountScopePrivacy,
        Line::FileTransfer,
        Line::ResourceLeaks,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Line::InventoryIdentity => "inventory_identity",
            Line::UnsupportedActions => "unsupported_actions",
            Line::Timeout => "timeout",
            Line::Cancellation => "cancellation",
            Line::DuplicateIntent => "duplicate_intent",
            Line::AmbiguousRemoteOutcome => "ambiguous_remote_outcome",
            Line::ExactTargetDeletion => "exact_target_deletion",
            Line::PartialObservation => "partial_observation",
            Line::LookupAfterRestart => "lookup_after_restart",
            Line::CaptureAndRestore => "capture_and_restore",
            Line::RunCommand => "run_command",
            Line::BrokerChannel => "broker_channel",
            Line::Readiness => "readiness",
            Line::KilledMidCall => "killed_mid_call",
            Line::CredentialsExpired => "credentials_expired",
            Line::LargeBinaryStdin => "large_binary_stdin",
            Line::PostDeleteVisibility => "post_delete_visibility",
            Line::PreviewAccess => "preview_access",
            Line::MetadataAndAttemptLookup => "metadata_and_attempt_lookup",
            Line::PostDeleteTombstoneStability => "post_delete_tombstone_stability",
            Line::ServerTtlCeiling => "server_ttl_ceiling",
            Line::AccountScopePrivacy => "account_scope_privacy",
            Line::FileTransfer => "file_transfer",
            Line::ResourceLeaks => "resource_leaks",
        }
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How one part of a line ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Failed(String),
    Skipped(String),
    /// The kind does not declare what the part needs: a verb it leaves out, or a credential
    /// it does not name. Counted apart from a skip, so an omitted verb is never a pass.
    NotDeclared(String),
}

/// One line's parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineReport {
    pub line: Line,
    pub parts: Vec<(&'static str, Outcome)>,
}

impl LineReport {
    /// Failed when any part failed; not declared when every part was; skipped when every
    /// part was skipped or not declared; passed otherwise.
    pub fn outcome(&self) -> Outcome {
        if let Some((part, Outcome::Failed(why))) = self
            .parts
            .iter()
            .find(|(_, o)| matches!(o, Outcome::Failed(_)))
        {
            return Outcome::Failed(format!("{part}: {why}"));
        }
        let reasons = |undeclared: bool| -> Vec<String> {
            self.parts
                .iter()
                .filter_map(|(part, o)| match o {
                    Outcome::Skipped(why) if !undeclared => Some(format!("{part}: {why}")),
                    Outcome::NotDeclared(why) => Some(format!("{part}: {why}")),
                    _ => None,
                })
                .collect()
        };
        let undeclared = reasons(true);
        let unrun = reasons(false);
        if self.parts.is_empty() {
            Outcome::Passed
        } else if undeclared.len() == self.parts.len() {
            Outcome::NotDeclared(undeclared.join("; "))
        } else if unrun.len() == self.parts.len() {
            Outcome::Skipped(unrun.join("; "))
        } else {
            Outcome::Passed
        }
    }
}

/// Every line's outcome over one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub instance: InstanceId,
    pub lines: Vec<LineReport>,
    /// What a part noted beside its outcome, by `<line>/<part>`: the kill points a
    /// killed-mid-call part took.
    pub notes: BTreeMap<String, String>,
}

impl Report {
    pub fn line(&self, line: Line) -> Option<&LineReport> {
        self.lines.iter().find(|l| l.line == line)
    }

    /// The lines that failed.
    pub fn failed(&self) -> Vec<Line> {
        self.lines
            .iter()
            .filter(|l| matches!(l.outcome(), Outcome::Failed(_)))
            .map(|l| l.line)
            .collect()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.lines {
            match line.outcome() {
                Outcome::Passed => writeln!(f, "{}: {}: pass", self.instance, line.line)?,
                Outcome::Failed(why) => {
                    writeln!(f, "{}: {}: FAIL: {why}", self.instance, line.line)?;
                }
                Outcome::Skipped(why) => {
                    writeln!(f, "{}: {}: skip: {why}", self.instance, line.line)?;
                }
                Outcome::NotDeclared(why) => {
                    writeln!(f, "{}: {}: not declared: {why}", self.instance, line.line)?;
                }
            }
        }
        Ok(())
    }
}

/// Why the suite could not start.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error(transparent)]
    Registry(#[from] sw_compute::RegistryError),
    #[error("{0}")]
    Capability(String),
}

/// Kills the process that serves an instance and starts it again, for a kind served by one:
/// the lookup-after-restart line's second instance then asks a process with no memory.
#[derive(Clone)]
pub struct Restart(pub Arc<dyn Fn() -> Result<(), String> + Send + Sync>);

impl fmt::Debug for Restart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Restart")
    }
}

/// What the suite may do with an instance.
#[derive(Debug, Clone)]
pub struct Harness {
    pub id: InstanceId,
    pub configuration: Value,
    /// A resource the instance lists before the suite runs, which the read-only parts read
    /// and refuse to delete.
    pub seeded: Option<String>,
    /// Why the suite may not create, transition or delete resources here, when it may not.
    pub no_effects: Option<String>,
    /// Why one resource's read cannot fail alone, when it cannot.
    pub no_partial: Option<String>,
    /// What the suite creates.
    pub spec: Spec,
    /// The clock the instance reads, which the suite moves while a call waits.
    pub clock: Arc<ManualClock>,
    /// The dependencies the instance is built with; their clock must be `clock`.
    pub deps: Deps,
    /// The deadline the suite gives a call that hangs.
    pub timeout: SignedDuration,
    /// Two host directories that exist, which the broker channel line gives machines as
    /// their channels (track D's D2). None skips the parts that need them.
    pub channels: Option<[String; 2]>,
    /// The readiness steps the kind's manifest names, in order, which the instance's
    /// checklist must list (K3). None takes the instance's own.
    pub ready: Option<Vec<String>>,
    /// Whether the kind names a credential, so the credentials-expired line runs (K3).
    pub credentials: bool,
    /// How the lookup-after-restart line restarts a kind served by a process.
    pub restart: Option<Restart>,
    /// True only for synthetic in-memory test fixtures whose executor cannot run real guest
    /// transfer scripts, allowing `FileTransfer::round_trip_and_integrity` to skip explicitly.
    pub synthetic_executor: bool,
}

impl Harness {
    /// A harness over `clock` with nothing seeded and every effect allowed.
    pub fn new(id: InstanceId, clock: Arc<ManualClock>) -> Self {
        let deps = Deps::clock(clock.clone());
        Self {
            id,
            configuration: Value::Object(Default::default()),
            seeded: None,
            no_effects: None,
            no_partial: None,
            spec: Spec::default(),
            clock,
            deps,
            timeout: SignedDuration::from_mins(1),
            channels: None,
            ready: None,
            credentials: false,
            restart: None,
            synthetic_executor: false,
        }
    }
}

type Part = Result<(), Outcome>;

fn fail(why: impl Into<String>) -> Outcome {
    Outcome::Failed(why.into())
}

fn skip(why: impl Into<String>) -> Outcome {
    Outcome::Skipped(why.into())
}

fn undeclared(why: impl Into<String>) -> Outcome {
    Outcome::NotDeclared(why.into())
}

/// Configures the instance through a registry holding `factory` and runs every line.
pub fn run(factory: Factory, harness: Harness) -> Result<Report, SetupError> {
    let mut registry = InstanceRegistry::new();
    let kind = factory.kind.clone();
    // Kept to build the second instance the lookup-after-restart line asks.
    let built_by = factory.clone();
    registry.register(factory)?;
    let config = InstanceConfig {
        id: harness.id.clone(),
        kind,
        configuration: harness.configuration.clone(),
    };
    let instance = registry.configure(&config, &harness.deps)?.clone();
    // ast-grep-ignore: no-capability-literal-rust -- home(names): the conformance suite's own Operation, which no registry row gives
    let capability = CapabilityName::new("conformance.call.v1")
        .map_err(|e| SetupError::Capability(e.to_string()))?;
    let mut suite = Suite {
        h: harness,
        factory: built_by,
        config,
        instance,
        capability,
        contexts: BTreeMap::new(),
        created: Vec::new(),
        next: 0,
        notes: BTreeMap::new(),
    };
    let mut lines = Vec::new();
    for line in Line::ALL {
        let parts: Vec<(&'static str, Outcome)> = match line {
            Line::InventoryIdentity => vec![
                ("stable_across_reads", outcome(suite.stable_across_reads())),
                ("recreated_is_a_new_generation", outcome(suite.recreated())),
            ],
            Line::UnsupportedActions => vec![
                ("transition", outcome(suite.unsupported_transition())),
                (
                    "create_outside_the_constraints",
                    outcome(suite.unsupported_create()),
                ),
                ("named_lifecycle_actions", outcome(suite.named_actions())),
                ("state_refusals", outcome(suite.state_refusals())),
            ],
            Line::Timeout => vec![
                ("hang_before", outcome(suite.timeout(FaultKind::HangBefore))),
                ("hang_after", outcome(suite.timeout(FaultKind::HangAfter))),
                (
                    "transition_hang_before",
                    outcome(suite.transition_timeout(FaultKind::HangBefore)),
                ),
                (
                    "transition_hang_after",
                    outcome(suite.transition_timeout(FaultKind::HangAfter)),
                ),
            ],
            Line::Cancellation => vec![
                ("hang_before", outcome(suite.cancel(FaultKind::HangBefore))),
                ("hang_after", outcome(suite.cancel(FaultKind::HangAfter))),
                (
                    "transition_hang_before",
                    outcome(suite.transition_cancel(FaultKind::HangBefore)),
                ),
                (
                    "transition_hang_after",
                    outcome(suite.transition_cancel(FaultKind::HangAfter)),
                ),
            ],
            Line::DuplicateIntent => vec![
                ("once", outcome(suite.duplicate())),
                ("transition_once", outcome(suite.transition_once())),
            ],
            Line::AmbiguousRemoteOutcome => vec![
                ("lost", outcome(suite.ambiguous())),
                ("transition_lost", outcome(suite.transition_lost())),
            ],
            Line::ExactTargetDeletion => vec![
                ("refusals", outcome(suite.exact_refusals())),
                ("only_the_named_resource", outcome(suite.exact_only())),
            ],
            Line::PartialObservation => vec![
                ("whole_listing", outcome(suite.partial_whole())),
                ("one_resource", outcome(suite.partial_one())),
            ],
            Line::LookupAfterRestart => vec![
                ("create", outcome(suite.restarted_create())),
                ("delete", outcome(suite.restarted_delete())),
                ("start", outcome(suite.restarted_start())),
                ("stop", outcome(suite.restarted_stop())),
                ("capture", outcome(suite.restarted_capture())),
            ],
            Line::CaptureAndRestore => vec![
                ("running_refused", outcome(suite.capture_running())),
                ("once", outcome(suite.capture_once())),
                ("lost", outcome(suite.capture_lost())),
                ("new_machine", outcome(suite.restore_new())),
                ("foreign_refused", outcome(suite.restore_foreign())),
                ("restore_in_place", outcome(suite.restore_in_place())),
                (
                    "post_in_place_fork_isolated",
                    outcome(suite.post_in_place_fork_isolated()),
                ),
                ("retire", outcome(suite.retire())),
            ],
            Line::RunCommand => suite.run_command_parts(),
            Line::BrokerChannel => vec![
                ("created_with_it", outcome(suite.channel_created())),
                (
                    "restore_in_place_keeps_it",
                    outcome(suite.channel_in_place()),
                ),
                (
                    "new_machine_takes_its_own",
                    outcome(suite.channel_new_machine()),
                ),
            ],
            Line::Readiness => vec![
                ("steps_named", outcome(suite.ready_steps())),
                ("each_answers", outcome(suite.ready_answers())),
                ("unknown_step_refused", outcome(suite.ready_unknown())),
            ],
            Line::KilledMidCall => Write::ALL
                .into_iter()
                .map(|w| (w.name(), outcome(suite.killed(w))))
                .collect(),
            Line::CredentialsExpired => vec![
                ("read", outcome(suite.expired_read())),
                ("write", outcome(suite.expired_write())),
            ],
            Line::LargeBinaryStdin => suite.large_binary_stdin_parts(),
            Line::PostDeleteVisibility => suite.post_delete_visibility_parts(),
            Line::PreviewAccess => suite.preview_access_parts(),
            Line::MetadataAndAttemptLookup => suite.metadata_lookup_parts(),
            Line::PostDeleteTombstoneStability => suite.tombstone_stability_parts(),
            Line::ServerTtlCeiling => suite.ttl_ceiling_parts(),
            Line::AccountScopePrivacy => suite.account_scope_parts(),
            Line::FileTransfer => suite.file_transfer_parts(),
            Line::ResourceLeaks => vec![("none_left", outcome(suite.leaks()))],
        };
        lines.push(LineReport { line, parts });
    }
    Ok(Report {
        instance: suite.instance.id.clone(),
        lines,
        notes: suite.notes,
    })
}

fn outcome(part: Part) -> Outcome {
    match part {
        Ok(()) => Outcome::Passed,
        Err(outcome) => outcome,
    }
}

struct Suite {
    h: Harness,
    /// The factory and configuration the instance was built from.
    factory: Factory,
    config: InstanceConfig,
    instance: Instance,
    capability: CapabilityName,
    /// The attempt each key the suite uses stands for.
    contexts: BTreeMap<String, OperationContext>,
    created: Vec<String>,
    next: u128,
    notes: BTreeMap<String, String>,
}

/// The machine a run-command part runs in, and how the suite puts it back afterwards.
enum RunIn {
    /// A machine the suite made, which it deletes.
    Made(Arc<dyn Allocator>),
    /// The seeded machine, which the suite stops.
    Seeded,
}

/// What a run-command part acts with: the executor, the lifecycle that starts and stops the
/// machine, the machine's name and how the suite put it there.
struct RunVerbs {
    executor: Arc<dyn Executor>,
    lifecycle: Arc<dyn Lifecycle>,
    machine: String,
    made: RunIn,
}

/// How a run went: its whole output, or the state of a machine that is not running.
#[derive(Debug)]
enum Ran {
    Output(RunOutput),
    NotRunning(MachineState),
}

/// What the capture-and-restore parts act with: the allocator that makes the machines and the
/// capture verbs that capture and restore them.
struct CaptureVerbs {
    allocator: Maker,
    captures: Arc<dyn Captures>,
}

/// What the broker channel parts act with: they make machines with channels, so they need
/// the allocator.
struct ChannelVerbs {
    allocator: Arc<dyn Allocator>,
    captures: Arc<dyn Captures>,
}

/// What makes the machines the capture parts capture: the allocator, or, for a kind that
/// allocates nothing, the seeded machine every part captures.
enum Maker {
    Allocator(Arc<dyn Allocator>),
    Seeded(String),
}

impl Maker {
    /// The machine a part captures: the one it names, or the seeded one.
    fn name(&self, n: String) -> String {
        match self {
            Maker::Allocator(_) => n,
            Maker::Seeded(seeded) => seeded.clone(),
        }
    }
}

fn name(line: Line, part: &str) -> String {
    format!("conformance-{}-{part}", line.as_str().replace('_', "-"))
}

fn refused_with(
    what: &str,
    result: Result<impl fmt::Debug, ProviderError>,
    want: &sw_kernel_types::Reason,
) -> Result<sw_compute::ProviderRefusal, Outcome> {
    match result {
        Err(ProviderError::Refused(refusal)) if &refusal.reason == want => Ok(*refusal),
        other => Err(fail(format!(
            "{what}: want a {want} refusal, got {other:?}"
        ))),
    }
}

impl Suite {
    /// The attempt `key` stands for: the same key is the same attempt.
    fn context(&mut self, key: &str) -> OperationContext {
        if let Some(op) = self.contexts.get(key) {
            return op.clone();
        }
        self.next += 1;
        let now = self.h.clock.now();
        let operation = OperationId::from_parts(now, self.next);
        let op = OperationContext::new(
            sw_kernel_types::faults::attempt(operation, RestartCount::ZERO, 1),
            // One daemon runs every call of a conformance run.
            sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                jiff::Timestamp::UNIX_EPOCH,
                1,
            )),
            self.capability.clone(),
            now.checked_add(self.h.timeout).ok(),
        );
        self.contexts.insert(key.to_owned(), op.clone());
        op
    }

    /// The lookup of `key`'s attempt. It carries no deadline, so the provider bounds it by
    /// its own read timeout and never by the effect's deadline, which has often passed by
    /// the time the effect is looked up (finding F146).
    fn lookup(&mut self, key: &str) -> LookupContext {
        self.context(key).lookup()
    }

    /// A second instance built from the same factory and configuration as the first. It
    /// shares the first's dependencies, so it reaches the same provider, and none of its
    /// memory.
    fn restarted(&self) -> Result<Instance, Outcome> {
        if let Some(Restart(restart)) = &self.h.restart {
            restart().map_err(|e| fail(format!("restarting {}: {e}", self.config.id)))?;
        }
        let mut registry = InstanceRegistry::new();
        registry
            .register(self.factory.clone())
            .and_then(|()| registry.configure(&self.config, &self.h.deps).cloned())
            .map_err(|e| fail(format!("building {} again: {e}", self.config.id)))
    }

    fn step(&self) -> SignedDuration {
        self.h.timeout / 5
    }

    fn settle<T>(&self, future: EffectFuture<'_, T>, what: &str) -> Result<T, Outcome> {
        drive(future, &self.h.clock, self.step(), 50)
            .ok_or_else(|| fail(format!("{what} never answered, even past its deadline")))
    }

    fn read(&self) -> Result<InventoryPage, Outcome> {
        let inventory = self
            .instance
            .inventory
            .as_ref()
            .ok_or_else(|| fail(format!("{} serves no inventory", self.instance.id)))?;
        self.settle(inventory.observe(InventoryQuery::default()), "a listing")?
            .map_err(|e| fail(format!("listing {}: {e}", self.instance.id)))
    }

    /// The allocator, when the suite may make effects with it.
    fn allocator(&self) -> Result<Arc<dyn Allocator>, Outcome> {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        match &self.instance.allocator {
            Some(a) if self.instance.constraints.allocation == Allocation::Allocate => {
                Ok(a.clone())
            }
            _ => Err(undeclared(format!(
                "{} allocates nothing",
                self.instance.id
            ))),
        }
    }

    fn inject(&self, fault: Fault) -> Result<(), Outcome> {
        match &self.instance.faults {
            Some(faults) => {
                faults.inject(fault);
                Ok(())
            }
            None => Err(skip(format!(
                "{} takes no fault points, so {} on {} cannot be provoked here",
                self.instance.id, fault.kind, fault.action
            ))),
        }
    }

    fn effects(&self, action: &Action) -> Option<usize> {
        self.instance.faults.as_ref()?.effects(action)
    }

    fn apply(
        &mut self,
        a: &Arc<dyn Allocator>,
        key: &str,
        request: AllocationRequest,
    ) -> Result<Result<AllocationReceipt, ProviderError>, Outcome> {
        let op = self.context(key);
        let plan = match a.plan(request) {
            Ok(plan) => plan,
            Err(refused) => return Ok(Err(refused)),
        };
        self.settle(a.apply(&op, plan), "an allocation")
    }

    fn create_request(&self, n: &str) -> AllocationRequest {
        AllocationRequest::Create {
            name: Some(n.to_owned()),
            spec: self.h.spec.clone(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        }
    }

    fn create(&mut self, a: &Arc<dyn Allocator>, key: &str, n: &str) -> Result<Resource, Outcome> {
        self.track(n);
        let request = self.create_request(n);
        let receipt = self
            .apply(a, key, request)?
            .map_err(|e| fail(format!("create {n}: {e}")))?;
        let r = receipt.resource;
        if r.name != n || r.id.0.is_empty() {
            return Err(fail(format!("create {n} answered {r:?}")));
        }
        Ok(r)
    }

    fn track(&mut self, n: &str) {
        if !self.created.iter().any(|c| c == n) {
            self.created.push(n.to_owned());
        }
    }

    /// Deletes what the inventory lists under `n`, at its current Generation. A kind deletes a
    /// stopped machine only, so a running one is stopped first, as the machines family does.
    fn remove(&mut self, a: &Arc<dyn Allocator>, key: &str, n: &str) -> Part {
        let Some(mut r) = self.read()?.find(n).cloned() else {
            return Ok(());
        };
        if r.state == MachineState::Running
            && let Some(l) = self.instance.lifecycle.clone()
        {
            let op = self.context(&format!("{key}-stop"));
            self.settle(
                l.transition(&op, Self::transition(n, LifecycleAction::Stop)),
                "a stop",
            )?
            .map_err(|e| fail(format!("stop {n}: {e}")))?;
            let Some(stopped) = self.read()?.find(n).cloned() else {
                return Ok(());
            };
            r = stopped;
        }
        self.apply(
            a,
            key,
            AllocationRequest::Delete {
                id: r.id,
                generation: r.generation,
            },
        )?
        .map(|_| ())
        .map_err(|e| fail(format!("delete {n}: {e}")))
    }

    fn reconcile(
        &self,
        a: &Arc<dyn Allocator>,
        at: &LookupContext,
        request: &AllocationRequest,
    ) -> Result<Disposition, Outcome> {
        self.settle(a.reconcile(at, request), "a reconcile read")?
            .map_err(|e| fail(format!("the reconcile read: {e}")))
    }

    fn reconcile_transition(
        &self,
        l: &Arc<dyn Lifecycle>,
        at: &LookupContext,
        request: &TransitionRequest,
    ) -> Result<Disposition, Outcome> {
        self.settle(l.reconcile(at, request), "a reconcile read")?
            .map_err(|e| fail(format!("the reconcile read: {e}")))
    }

    /// The reconcile read of `key`'s create of `n` and the inventory agree with what the
    /// call stated: nothing done before the effect began, the resource listed after it.
    fn settles(&mut self, a: &Arc<dyn Allocator>, key: &str, n: &str, begun: bool) -> Part {
        let at = self.lookup(key);
        let disposition = self.reconcile(a, &at, &self.create_request(n))?;
        let listed = self.read()?.find(n).cloned();
        match (begun, disposition, listed) {
            (false, Disposition::Absent { .. }, None) => Ok(()),
            (true, Disposition::Completed { outcome, .. }, Some(listed)) => {
                match resource_of(&outcome) {
                    Some(r) if r.id == listed.id && r.generation == listed.generation => Ok(()),
                    other => Err(fail(format!(
                        "the reconcile read found {other:?}; the inventory lists {listed:?}"
                    ))),
                }
            }
            (begun, disposition, listed) => Err(fail(format!(
                "begun {begun}: the reconcile read answered {disposition:?} and the inventory lists {listed:?}"
            ))),
        }
    }

    fn stable_across_reads(&mut self) -> Part {
        let mut seeded = None;
        if self.h.seeded.is_none() {
            let a = self.allocator()?;
            let n = name(Line::InventoryIdentity, "listed");
            self.create(&a, "identity-listed", &n)?;
            seeded = Some((a, n));
        }
        let (first, second) = (self.read()?, self.read()?);
        let mut checked = Ok(());
        if first.resources.is_empty() {
            checked = Err(fail("the read lists nothing to compare"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for r in &first.resources {
            let again = second.find(&r.name);
            if again.is_none_or(|a| a.id != r.id || a.generation != r.generation) {
                checked = Err(fail(format!("{} read {r:?}, then {again:?}", r.name)));
            } else if !ids.insert(r.id.clone()) {
                checked = Err(fail(format!("two resources read ID {}", r.id)));
            }
        }
        if let Some((a, n)) = seeded {
            self.remove(&a, "identity-listed-delete", &n)?;
        }
        checked
    }

    fn recreated(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::InventoryIdentity, "recreated");
        let first = self.create(&a, "identity-create-1", &n)?;
        self.apply(
            &a,
            "identity-delete-1",
            AllocationRequest::Delete {
                id: first.id.clone(),
                generation: first.generation,
            },
        )?
        .map_err(|e| fail(format!("delete {n}: {e}")))?;
        let second = self.create(&a, "identity-create-2", &n)?;
        let listed = self.read()?.find(&n).cloned();
        self.remove(&a, "identity-delete-2", &n)?;
        if second.generation <= first.generation {
            return Err(fail(format!(
                "{n} recreated reads Generation {} after {}",
                second.generation, first.generation
            )));
        }
        match listed {
            Some(l) if l.generation == second.generation => Ok(()),
            other => Err(fail(format!(
                "the inventory lists {other:?}, not the new Generation {}",
                second.generation
            ))),
        }
    }

    /// A start or a stop a listed resource leaves out of its set is refused before any
    /// effect, naming the action and the constraint that rules it out. A transition is typed
    /// as a start or a stop, so the only action an instance can be asked and not serve is one
    /// a resource's set leaves out.
    fn unsupported_transition(&mut self) -> Part {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let listed = self.read()?.resources;
        let Some((r, action)) = listed.iter().find_map(|r| {
            LifecycleAction::ALL
                .into_iter()
                .find(|a| !r.actions.contains(a))
                .map(|a| (r.clone(), a))
        }) else {
            return Err(undeclared(format!(
                "every resource {} lists takes both a start and a stop, so none leaves an action out to refuse",
                self.instance.id
            )));
        };
        let what = format!("a {action} of {}, which leaves it out", r.name);
        let before = self.effects(&action.action());
        let op = self.context("unsupported-left-out");
        let answer = self.settle(l.transition(&op, Self::transition(&r.name, action)), &what)?;
        let refusal = refused_with(&what, answer, &reason::SW_PROVIDER_ACTION_UNSUPPORTED)?;
        if refusal.action.as_ref() != Some(&action.action()) || refusal.constraint.is_none() {
            return Err(fail(format!(
                "{what}: the refusal names {:?} under {:?}",
                refusal.action, refusal.constraint
            )));
        }
        if self.effects(&action.action()) != before {
            return Err(fail(format!("{what}: refused after an effect")));
        }
        Ok(())
    }

    /// Each listed resource takes every lifecycle action it names and refuses, as
    /// unsupported, every one it leaves out. A taken action that changed the resource is
    /// undone with the other, so the listing ends as it began.
    fn named_actions(&mut self) -> Part {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let listed = self.read()?.resources;
        if listed.is_empty() {
            return Err(skip(format!(
                "{} lists nothing to start or stop",
                self.instance.id
            )));
        }
        for r in listed {
            for action in LifecycleAction::ALL {
                let key = format!("named-{}-{action}", r.name);
                let what = format!("{action} of {} (it names {:?})", r.name, r.actions);
                let op = self.context(&key);
                let answer =
                    self.settle(l.transition(&op, Self::transition(&r.name, action)), &what)?;
                if !r.actions.contains(&action) {
                    let refusal =
                        refused_with(&what, answer, &reason::SW_PROVIDER_ACTION_UNSUPPORTED)?;
                    if refusal.action.as_ref() != Some(&action.action()) {
                        return Err(fail(format!(
                            "{what}: the refusal names {:?}",
                            refusal.action
                        )));
                    }
                    continue;
                }
                let receipt = answer.map_err(|e| fail(format!("{what}: {e}")))?;
                if receipt.changed {
                    let undo = action.undo();
                    let op = self.context(&format!("{key}-undo"));
                    self.settle(
                        l.transition(&op, Self::transition(&r.name, undo)),
                        "an undo",
                    )?
                    .map_err(|e| fail(format!("{what}: its {undo} answered {e}")))?;
                }
            }
        }
        Ok(())
    }

    /// A verb refuses a state it does not start from before any effect, naming the state
    /// ([`Verb::admits`](sw_compute::Verb::admits)): a delete of a running machine, and a start of
    /// a paused one. Each half runs where the instance serves it, and the part skips only
    /// when it serves neither.
    fn state_refusals(&mut self) -> Part {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let running = self.running_delete_refused();
        let paused = self.paused_start_refused();
        match (running, paused) {
            (Err(Outcome::Skipped(one)), Err(Outcome::Skipped(two))) => {
                Err(skip(format!("{one}; {two}")))
            }
            (Err(failed @ Outcome::Failed(_)), _) | (_, Err(failed @ Outcome::Failed(_))) => {
                Err(failed)
            }
            _ => Ok(()),
        }
    }

    /// The refusal `answer` must be: `SW_PROVIDER_ACTION_UNSUPPORTED` for `action`, naming
    /// `state`, with no effect of `action` since `before`.
    fn refused_naming(
        &self,
        what: &str,
        answer: Result<impl fmt::Debug, ProviderError>,
        action: &Action,
        state: &MachineState,
        before: Option<usize>,
    ) -> Part {
        let refusal = refused_with(what, answer, &reason::SW_PROVIDER_ACTION_UNSUPPORTED)?;
        if refusal.action.as_ref() != Some(action) {
            return Err(fail(format!(
                "{what}: the refusal names {:?}",
                refusal.action
            )));
        }
        if !refusal.message.contains(state.word()) {
            return Err(fail(format!(
                "{what}: the refusal does not name the state {state}: {}",
                refusal.message
            )));
        }
        if self.effects(action) != before {
            return Err(fail(format!("{what}: refused after an effect")));
        }
        Ok(())
    }

    /// A machine the suite makes and starts is refused a delete, then stopped and deleted.
    fn running_delete_refused(&mut self) -> Part {
        let a = self.allocator()?;
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let n = name(Line::UnsupportedActions, "running");
        self.create(&a, "state-running-create", &n)?;
        let op = self.context("state-running-start");
        let started = self
            .settle(
                l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
                "a start",
            )?
            .map_err(|e| fail(format!("start {n}: {e}")));
        let checked = started.and_then(|_| {
            let r = self
                .read()?
                .find(&n)
                .cloned()
                .ok_or_else(|| fail(format!("{n} is not listed after its start")))?;
            if r.state != MachineState::Running {
                return Err(fail(format!("{n} reads {} after its start", r.state)));
            }
            let what = format!("a delete of {n}, which is running");
            let before = self.effects(&Action::DELETE);
            let answer = self.apply(
                &a,
                "state-running-delete",
                AllocationRequest::Delete {
                    id: r.id.clone(),
                    generation: r.generation,
                },
            )?;
            self.refused_naming(&what, answer, &Action::DELETE, &r.state, before)?;
            if self.read()?.find(&n).is_none() {
                return Err(fail(format!("{what}: refused, and {n} is gone")));
            }
            Ok(())
        });
        let op = self.context("state-running-stop");
        self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Stop)),
            "a stop",
        )?
        .map_err(|e| fail(format!("stop {n}: {e}")))?;
        self.remove(&a, "state-running-remove", &n)?;
        checked
    }

    /// A paused machine the instance lists is refused a start.
    fn paused_start_refused(&mut self) -> Part {
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let Some(r) = self
            .read()?
            .resources
            .into_iter()
            .find(|r| matches!(r.state, MachineState::Paused { .. }))
        else {
            return Err(skip(format!(
                "{} lists no paused machine",
                self.instance.id
            )));
        };
        let what = format!("a start of {}, which is {}", r.name, r.state);
        let before = self.effects(&Action::START);
        let op = self.context("state-paused-start");
        let answer = self.settle(
            l.transition(&op, Self::transition(&r.name, LifecycleAction::Start)),
            &what,
        )?;
        self.refused_naming(&what, answer, &Action::START, &r.state, before)
    }

    fn unsupported_create(&mut self) -> Part {
        let Some(a) = self.instance.allocator.clone() else {
            return Err(undeclared(format!(
                "{} allocates nothing",
                self.instance.id
            )));
        };
        let constraints = self.instance.constraints.clone();
        let n = name(Line::UnsupportedActions, "outside");
        let spec = if constraints.allocation == Allocation::Enroll {
            self.h.spec.clone()
        } else {
            Spec {
                arch: Some("riscv64".into()),
                ..Spec::default()
            }
        };
        let request = AllocationRequest::create(Some(n.clone()), spec, None);
        let answer = self.apply(&a, "unsupported-create", request)?;
        let refusal = refused_with(
            "a create outside the constraints",
            answer,
            &reason::SW_PROVIDER_ACTION_UNSUPPORTED,
        )?;
        if refusal.constraint.is_none() {
            return Err(fail("the refusal names no constraint"));
        }
        if let (Some(max), Allocation::Allocate) =
            (constraints.max_memory_mib, constraints.allocation)
        {
            let request = AllocationRequest::create(
                Some(n.clone()),
                Spec {
                    memory_mib: Some(max.saturating_add(1)),
                    ..Spec::default()
                },
                None,
            );
            let answer = self.apply(&a, "unsupported-memory", request)?;
            let refusal = refused_with(
                "a create past the memory limit",
                answer,
                &reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            )?;
            if !refusal.constraint.is_some_and(|c| c.contains("memory")) {
                return Err(fail("the memory refusal names another constraint"));
            }
        }
        if self.read()?.find(&n).is_some() {
            return Err(fail("a refused create left a resource"));
        }
        Ok(())
    }

    fn timeout(&mut self, kind: FaultKind) -> Part {
        let a = self.allocator()?;
        let begun = kind == FaultKind::HangAfter;
        let n = name(Line::Timeout, &kind.to_string());
        let key = format!("timeout-{kind}");
        self.inject(Fault::once(kind.clone(), Action::CREATE).on(n.clone()))?;
        self.track(&n);
        let answer = self.apply(&a, &key, self.create_request(&n))?;
        let op = self.context(&key);
        let stated = match (&answer, begun) {
            (Err(ProviderError::Refused(r)), false) if r.reason == reason::SW_PROVIDER_TIMEOUT => {
                Ok(())
            }
            // A create reached over a socket cannot tell a request held before its effect from
            // one held after it, as a transition cannot: either may answer an unknown outcome,
            // and the reconcile read below must state which it was.
            (Err(ProviderError::OutcomeUnknown { operation, .. }), _)
                if *operation == op.attempt.operation =>
            {
                Ok(())
            }
            _ => Err(fail(format!(
                "a create past its deadline (begun {begun}) ended {answer:?}"
            ))),
        };
        let settled = self.settles(&a, &key, &n, begun);
        self.remove(&a, &format!("{key}-delete"), &n)?;
        stated.and(settled)
    }

    fn cancel(&mut self, kind: FaultKind) -> Part {
        let a = self.allocator()?;
        let begun = kind == FaultKind::HangAfter;
        let n = name(Line::Cancellation, &kind.to_string());
        let key = format!("cancel-{kind}");
        self.inject(Fault::once(kind.clone(), Action::CREATE).on(n.clone()))?;
        self.track(&n);
        let op = self.context(&key);
        let plan = a
            .plan(self.create_request(&n))
            .map_err(|e| fail(format!("plan {n}: {e}")))?;
        {
            let mut future = a.apply(&op, plan);
            if let Some(answer) = poll_once(&mut future) {
                return Err(fail(format!(
                    "a create held by {kind} answered at once: {answer:?}"
                )));
            }
            // Dropped mid-call: the cancellation.
        }
        let settled = self.settles(&a, &key, &n, begun);
        self.remove(&a, &format!("{key}-delete"), &n)?;
        settled
    }

    fn duplicate(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::DuplicateIntent, "once");
        let before = self.effects(&Action::CREATE);
        let first = self.create(&a, "duplicate-create", &n)?;
        let again = self.apply(&a, "duplicate-create", self.create_request(&n))?;
        let mut checked = match &again {
            Ok(r)
                if r.resource.id == first.id
                    && r.resource.generation == first.generation
                    && r.repeated =>
            {
                Ok(())
            }
            other => Err(fail(format!("the repeated create answered {other:?}"))),
        };
        if let (Some(before), Some(after)) = (before, self.effects(&Action::CREATE))
            && after != before + 1
        {
            checked = checked.and(Err(fail(format!(
                "two creates under one attempt performed {}",
                after - before
            ))));
        }
        let listed = self
            .read()?
            .resources
            .iter()
            .filter(|r| r.name == n)
            .count();
        if listed != 1 {
            checked = checked.and(Err(fail(format!("the inventory lists {n} {listed} times"))));
        }
        let other =
            AllocationRequest::create(Some(format!("{n}-other")), self.h.spec.clone(), None);
        let conflict = self.apply(&a, "duplicate-create", other)?;
        checked = checked.and(
            refused_with(
                "the same attempt for another request",
                conflict,
                &reason::SW_PROVIDER_KEY_CONFLICT,
            )
            .map(|_| ()),
        );
        if let Some(l) = self.instance.lifecycle.clone() {
            let op = self.context("duplicate-start");
            let start = || Self::transition(&n, LifecycleAction::Start);
            let one = self.settle(l.transition(&op, start()), "a start")?;
            let two = self.settle(l.transition(&op, start()), "a repeated start")?;
            match (one, two) {
                (Ok(one), Ok(two)) if two.repeated && two.resource.state == one.resource.state => {}
                other => {
                    checked =
                        checked.and(Err(fail(format!("the repeated start answered {other:?}"))));
                }
            }
        }
        self.remove(&a, "duplicate-delete", &n)?;
        checked
    }

    fn ambiguous(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::AmbiguousRemoteOutcome, "lost");
        let key = "ambiguous-create";
        self.inject(Fault::once(FaultKind::LoseAnswer, Action::CREATE).on(n.clone()))?;
        self.track(&n);
        let op = self.context(key);
        let answer = self.apply(&a, key, self.create_request(&n))?;
        let mut checked = match &answer {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if *operation == op.attempt.operation =>
            {
                Ok(())
            }
            other => Err(fail(format!(
                "a lost answer: want an unknown outcome naming {}, got {other:?}",
                op.attempt.operation
            ))),
        };
        checked = checked.and(self.settles(&a, key, &n, true));
        let again = self.apply(&a, key, self.create_request(&n))?;
        if !matches!(&again, Ok(r) if r.repeated) {
            checked = checked.and(Err(fail(format!(
                "resubmitting the attempt after the lost answer answered {again:?}"
            ))));
        }
        self.remove(&a, "ambiguous-delete", &n)?;
        checked
    }

    fn exact_refusals(&mut self) -> Part {
        let Some(any) = self.instance.allocator.clone() else {
            return Err(undeclared(format!("{} deletes nothing", self.instance.id)));
        };
        let mut made = None;
        let target = match self.h.seeded.clone() {
            Some(seeded) => seeded,
            None => {
                let a = self.allocator()?;
                let n = name(Line::ExactTargetDeletion, "target");
                self.create(&a, "exact-target", &n)?;
                made = Some(a);
                n
            }
        };
        let r = self
            .read()?
            .find(&target)
            .cloned()
            .ok_or_else(|| fail(format!("{target} is not listed")))?;
        let changed = self.apply(
            &any,
            "exact-changed",
            AllocationRequest::Delete {
                id: r.id.clone(),
                generation: sw_compute::ResourceGeneration(r.generation.0.wrapping_add(1000)),
            },
        )?;
        let mut checked = refused_with(
            "a delete at another Generation",
            changed,
            &reason::SW_PROVIDER_TARGET_CHANGED,
        )
        .and_then(|refusal| match refusal.action {
            Some(action) if action == Action::DELETE => Ok(()),
            other => Err(fail(format!("the refusal names {other:?}"))),
        });
        let absent = self.apply(
            &any,
            "exact-absent",
            AllocationRequest::Delete {
                id: sw_compute::ResourceId("res_conformance_absent".into()),
                generation: r.generation,
            },
        )?;
        checked = checked.and(
            refused_with(
                "a delete of an absent resource",
                absent,
                &reason::SW_PROVIDER_TARGET_ABSENT,
            )
            .map(|_| ()),
        );
        let again = self.read()?.find(&target).cloned();
        if again.as_ref() != Some(&r) {
            checked = checked.and(Err(fail(format!(
                "a refused delete changed {target}: {again:?}"
            ))));
        }
        if let Some(a) = made {
            self.remove(&a, "exact-target-delete", &target)?;
        }
        checked
    }

    fn exact_only(&mut self) -> Part {
        let a = self.allocator()?;
        let (one, two) = (
            name(Line::ExactTargetDeletion, "one"),
            name(Line::ExactTargetDeletion, "two"),
        );
        let first = self.create(&a, "exact-create-one", &one)?;
        self.create(&a, "exact-create-two", &two)?;
        let delete = |r: &Resource| AllocationRequest::Delete {
            id: r.id.clone(),
            generation: r.generation,
        };
        self.apply(&a, "exact-delete-one", delete(&first))?
            .map_err(|e| fail(format!("delete {one}: {e}")))?;
        let page = self.read()?;
        let mut checked = Ok(());
        if page.find(&one).is_some() {
            checked = Err(fail(format!("{one} is still listed")));
        }
        if page.find(&two).is_none() {
            checked = checked.and(Err(fail(format!("deleting {one} removed {two}"))));
        }
        let recreated = self.create(&a, "exact-create-one-again", &one)?;
        let stale = self.apply(&a, "exact-delete-stale", delete(&first))?;
        let want = if recreated.id == first.id {
            reason::SW_PROVIDER_TARGET_CHANGED
        } else {
            reason::SW_PROVIDER_TARGET_ABSENT
        };
        checked = checked
            .and(refused_with("a delete of the earlier Generation", stale, &want).map(|_| ()));
        if self.read()?.find(&one).is_none() {
            checked = checked.and(Err(fail(
                "a refused delete of the earlier Generation removed the recreated resource",
            )));
        }
        self.remove(&a, "exact-delete-two", &two)?;
        self.remove(&a, "exact-delete-one-again", &one)?;
        checked
    }

    fn partial_whole(&mut self) -> Part {
        self.inject(Fault::once(FaultKind::FailRead, Action::INVENTORY))?;
        let inventory = self
            .instance
            .inventory
            .clone()
            .ok_or_else(|| fail(format!("{} serves no inventory", self.instance.id)))?;
        match self.settle(
            inventory.observe(InventoryQuery::default()),
            "a failing listing",
        )? {
            Err(_) => Ok(()),
            Ok(page) if !page.complete() && !page.coverage.is_empty() => Ok(()),
            Ok(page) => Err(fail(format!("a failed listing read as {page:?}"))),
        }
    }

    fn partial_one(&mut self) -> Part {
        let a = self.allocator()?;
        let (one, two) = (
            name(Line::PartialObservation, "one"),
            name(Line::PartialObservation, "two"),
        );
        self.create(&a, "partial-create-one", &one)?;
        self.create(&a, "partial-create-two", &two)?;
        let checked = self.partial_page(&one, &two);
        self.remove(&a, "partial-delete-one", &one)?;
        self.remove(&a, "partial-delete-two", &two)?;
        checked
    }

    fn partial_page(&mut self, one: &str, two: &str) -> Part {
        self.inject(Fault::once(FaultKind::FailRead, Action::INVENTORY).on(one))?;
        let inventory = self
            .instance
            .inventory
            .clone()
            .ok_or_else(|| fail(format!("{} serves no inventory", self.instance.id)))?;
        let answer = self.settle(
            inventory.observe(InventoryQuery::default()),
            "a partial listing",
        )?;
        // Where one resource cannot fail alone, as when one request lists every machine, the
        // whole read must fail: an error, or a page whose coverage says it is not complete.
        let whole = self.h.no_partial.is_some()
            || self
                .instance
                .faults
                .as_ref()
                .is_some_and(|f| f.whole_read());
        if whole {
            return match answer {
                Err(_) => Ok(()),
                Ok(page) if !page.complete() && !page.coverage.is_empty() => Ok(()),
                Ok(page) => Err(fail(format!(
                    "one resource cannot fail alone here, and the failed read answered a complete page {page:?}"
                ))),
            };
        }
        let page =
            answer.map_err(|e| fail(format!("one failing resource failed the listing: {e}")))?;
        if page.complete() {
            return Err(fail("a listing with a failed resource reads complete"));
        }
        if page.find(two).is_none() {
            return Err(fail(format!("the listing dropped {two} too")));
        }
        let named = page.coverage.iter().any(|c| {
            c.scope == CoverageScope::Resource(one.to_owned())
                && c.status != CoverageStatus::Checked
        });
        if !named {
            return Err(fail(format!(
                "the coverage does not name {one}: {:?}",
                page.coverage
            )));
        }
        Ok(())
    }

    /// The lifecycle and the seeded resource the transition parts start and stop, when the
    /// suite may make effects here.
    fn transitions(&self) -> Result<(Arc<dyn Lifecycle>, String), Outcome> {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let Some(seeded) = self.h.seeded.clone() else {
            return Err(skip("nothing is seeded to start and stop"));
        };
        Ok((l, seeded))
    }

    fn transition(n: &str, action: LifecycleAction) -> TransitionRequest {
        TransitionRequest {
            resource: n.to_owned(),
            action,
            generation: None,
            force: false,
        }
    }

    /// Puts the seeded resource back at rest under a fresh attempt.
    fn rest(&mut self, l: &Arc<dyn Lifecycle>, key: &str, n: &str) -> Part {
        if let Some(faults) = &self.instance.faults {
            faults.clear();
        }
        let op = self.context(key);
        self.settle(
            l.transition(&op, Self::transition(n, LifecycleAction::Stop)),
            "a stop",
        )?
        .map(|_| ())
        .map_err(|e| fail(format!("stop {n}: {e}")))
    }

    /// The reconcile read of `key`'s start and the inventory agree with what happened:
    /// nothing before the effect began, the resource started after it.
    fn transition_settles(
        &mut self,
        l: &Arc<dyn Lifecycle>,
        key: &str,
        n: &str,
        begun: bool,
    ) -> Part {
        let at = self.lookup(key);
        let disposition =
            self.reconcile_transition(l, &at, &Self::transition(n, LifecycleAction::Start))?;
        let listed = self.read()?.find(n).cloned();
        let state = listed.as_ref().map(|r| &r.state);
        match (begun, &disposition, state) {
            (false, Disposition::Absent { .. }, Some(state)) if *state != MachineState::Running => {
                Ok(())
            }
            (true, Disposition::Completed { outcome, .. }, Some(MachineState::Running)) => {
                match resource_of(outcome) {
                    Some(r) if r.name == n => Ok(()),
                    other => Err(fail(format!("the reconcile read found {other:?}"))),
                }
            }
            _ => Err(fail(format!(
                "begun {begun}: the reconcile read answered {disposition:?} and the inventory lists {listed:?}"
            ))),
        }
    }

    fn transition_timeout(&mut self, kind: FaultKind) -> Part {
        let (l, n) = self.transitions()?;
        let begun = kind == FaultKind::HangAfter;
        self.inject(Fault::once(kind.clone(), Action::START).on(n.clone()))?;
        let key = format!("transition-timeout-{kind}");
        let op = self.context(&key);
        let answer = self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "a held start",
        )?;
        let stated = match &answer {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if *operation == op.attempt.operation =>
            {
                Ok(())
            }
            Err(ProviderError::Refused(r)) if !begun && r.reason == reason::SW_PROVIDER_TIMEOUT => {
                Ok(())
            }
            _ => Err(fail(format!(
                "a start past its deadline (begun {begun}) ended {answer:?}"
            ))),
        };
        let settled = self.transition_settles(&l, &key, &n, begun);
        self.rest(&l, &format!("{key}-rest"), &n)?;
        stated.and(settled)
    }

    fn transition_cancel(&mut self, kind: FaultKind) -> Part {
        let (l, n) = self.transitions()?;
        let begun = kind == FaultKind::HangAfter;
        self.inject(Fault::once(kind.clone(), Action::START).on(n.clone()))?;
        let key = format!("transition-cancel-{kind}");
        let op = self.context(&key);
        {
            let mut future = l.transition(&op, Self::transition(&n, LifecycleAction::Start));
            if let Some(answer) = poll_once(&mut future) {
                return Err(fail(format!(
                    "a start held by {kind} answered at once: {answer:?}"
                )));
            }
            // Dropped mid-call: the cancellation.
        }
        let settled = self.transition_settles(&l, &key, &n, begun);
        self.rest(&l, &format!("{key}-rest"), &n)?;
        settled
    }

    fn transition_once(&mut self) -> Part {
        let (l, n) = self.transitions()?;
        let before = self.effects(&Action::START);
        let op = self.context("transition-once");
        let one = self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "a start",
        )?;
        let two = self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "a repeated start",
        )?;
        let mut checked = match (&one, &two) {
            (Ok(one), Ok(two))
                if one.changed && two.repeated && two.resource.state == one.resource.state =>
            {
                Ok(())
            }
            _ => Err(fail(format!(
                "a start answered {one:?}, then under the same attempt {two:?}"
            ))),
        };
        if let (Some(before), Some(after)) = (before, self.effects(&Action::START))
            && after != before + 1
        {
            checked = checked.and(Err(fail(format!(
                "two starts under one attempt performed {}",
                after - before
            ))));
        }
        self.rest(&l, "transition-once-rest", &n)?;
        checked
    }

    fn transition_lost(&mut self) -> Part {
        let (l, n) = self.transitions()?;
        self.inject(Fault::once(FaultKind::LoseAnswer, Action::START).on(n.clone()))?;
        let key = "transition-lost";
        let op = self.context(key);
        let answer = self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "a start whose answer is lost",
        )?;
        let mut checked = match &answer {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if *operation == op.attempt.operation =>
            {
                Ok(())
            }
            other => Err(fail(format!(
                "a lost answer: want an unknown outcome naming {}, got {other:?}",
                op.attempt.operation
            ))),
        };
        checked = checked.and(self.transition_settles(&l, key, &n, true));
        let again = self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "the start asked again",
        )?;
        if !matches!(&again, Ok(r) if r.repeated) {
            checked = checked.and(Err(fail(format!(
                "asking the attempt again after the lost answer answered {again:?}"
            ))));
        }
        self.rest(&l, "transition-lost-rest", &n)?;
        checked
    }

    /// The second instance's allocator, when the first may make effects with its own.
    fn restarted_allocator(&self) -> Result<Arc<dyn Allocator>, Outcome> {
        self.restarted()?.allocator.ok_or_else(|| {
            fail(format!(
                "{} built again serves no allocator",
                self.instance.id
            ))
        })
    }

    /// The second instance's lifecycle.
    fn restarted_lifecycle(&self) -> Result<Arc<dyn Lifecycle>, Outcome> {
        self.restarted()?.lifecycle.ok_or_else(|| {
            fail(format!(
                "{} built again serves no transitions",
                self.instance.id
            ))
        })
    }

    /// `what`'s lookup read absent, with the proof every absence carries.
    fn absent(what: &str, disposition: Disposition) -> Part {
        match disposition {
            Disposition::Absent { .. } => Ok(()),
            other => Err(fail(format!(
                "{what}: want absent with its proof, got {other:?}"
            ))),
        }
    }

    /// `what`'s lookup read completed with a receipt naming `wanted`.
    fn completed(what: &str, disposition: Disposition, wanted: impl Fn(&Resource) -> bool) -> Part {
        match disposition {
            Disposition::Completed { outcome, .. } => match resource_of(&outcome) {
                Some(r) if wanted(&r) => Ok(()),
                other => Err(fail(format!("{what}: completed with {other:?}"))),
            },
            other => Err(fail(format!("{what}: want completed, got {other:?}"))),
        }
    }

    /// A second instance finds the first's create completed, and a create no attempt made
    /// absent.
    fn restarted_create(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::LookupAfterRestart, "create");
        let never = name(Line::LookupAfterRestart, "create-never");
        let made = self.create(&a, "restart-create", &n)?;
        let checked = self.restarted_allocator().and_then(|second| {
            let at = self.lookup("restart-create");
            let found = self.reconcile(&second, &at, &self.create_request(&n))?;
            let at = self.lookup("restart-create-never");
            let missing = self.reconcile(&second, &at, &self.create_request(&never))?;
            Self::completed("the first instance's create", found, |r| {
                r.id == made.id && r.generation == made.generation
            })
            .and(Self::absent("a create no attempt made", missing))
        });
        self.remove(&a, "restart-create-delete", &n)?;
        checked
    }

    /// A second instance finds the first's delete absent while the resource stands at the
    /// Generation it names, and completed once the first has deleted it.
    fn restarted_delete(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::LookupAfterRestart, "delete");
        let made = self.create(&a, "restart-delete-create", &n)?;
        let request = AllocationRequest::Delete {
            id: made.id.clone(),
            generation: made.generation,
        };
        let before = self.restarted_allocator().and_then(|second| {
            let at = self.lookup("restart-delete");
            let read = self.reconcile(&second, &at, &request)?;
            Self::absent("a delete not yet run", read)
        });
        let deleted = self
            .apply(&a, "restart-delete", request.clone())?
            .map_err(|e| fail(format!("delete {n}: {e}")));
        if deleted.is_err() {
            self.remove(&a, "restart-delete-cleanup", &n)?;
        }
        deleted?;
        let after = self.restarted_allocator().and_then(|second| {
            let at = self.lookup("restart-delete");
            let read = self.reconcile(&second, &at, &request)?;
            Self::completed("the first instance's delete", read, |r| r.id == made.id)
        });
        before.and(after)
    }

    /// A second instance finds the first's start absent before it runs and completed after.
    fn restarted_start(&mut self) -> Part {
        let (l, n) = self.transitions()?;
        let start = Self::transition(&n, LifecycleAction::Start);
        let before = self.restarted_lifecycle().and_then(|second| {
            let at = self.lookup("restart-start");
            let read = self.reconcile_transition(&second, &at, &start)?;
            Self::absent("a start not yet run", read)
        });
        let op = self.context("restart-start");
        let started = self
            .settle(l.transition(&op, start.clone()), "a start")?
            .map(|_| ())
            .map_err(|e| fail(format!("start {n}: {e}")));
        let after = started.and_then(|()| {
            let second = self.restarted_lifecycle()?;
            let at = self.lookup("restart-start");
            let read = self.reconcile_transition(&second, &at, &start)?;
            Self::completed("the first instance's start", read, |r| r.name == n)
        });
        self.rest(&l, "restart-start-rest", &n)?;
        before.and(after)
    }

    /// A second instance finds the first's stop absent while the resource runs and completed
    /// once the first has stopped it.
    fn restarted_stop(&mut self) -> Part {
        let (l, n) = self.transitions()?;
        let stop = Self::transition(&n, LifecycleAction::Stop);
        let op = self.context("restart-stop-start");
        self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
            "a start",
        )?
        .map_err(|e| fail(format!("start {n}: {e}")))?;
        let before = self.restarted_lifecycle().and_then(|second| {
            let at = self.lookup("restart-stop");
            let read = self.reconcile_transition(&second, &at, &stop)?;
            Self::absent("a stop not yet run", read)
        });
        let op = self.context("restart-stop");
        let stopped = self
            .settle(l.transition(&op, stop.clone()), "a stop")?
            .map(|_| ())
            .map_err(|e| fail(format!("stop {n}: {e}")));
        let after = stopped.and_then(|()| {
            let second = self.restarted_lifecycle()?;
            let at = self.lookup("restart-stop");
            let read = self.reconcile_transition(&second, &at, &stop)?;
            Self::completed("the first instance's stop", read, |r| r.name == n)
        });
        self.rest(&l, "restart-stop-rest", &n)?;
        before.and(after)
    }

    /// The capture verbs and the allocator that makes the machines they capture, when the
    /// suite may make effects with them.
    ///
    /// A kind that allocates nothing captures the seeded machine instead, which must stand
    /// stopped: each part captures it under its own key, and a machine a restore makes stays
    /// behind, since nothing here deletes it.
    fn capturing(&self) -> Result<CaptureVerbs, Outcome> {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(captures) = self.instance.captures.clone() else {
            return Err(undeclared(format!(
                "{} serves no capture or restore",
                self.instance.id
            )));
        };
        let allocator = match (self.allocator(), &self.h.seeded) {
            (Ok(a), _) => Maker::Allocator(a),
            (Err(_), Some(seeded)) => Maker::Seeded(seeded.clone()),
            (Err(why), None) => return Err(why),
        };
        Ok(CaptureVerbs {
            allocator,
            captures,
        })
    }

    /// Makes the stopped machine `n` with the allocator; the seeded machine stands already.
    fn make(&mut self, a: &Maker, key: &str, n: &str) -> Result<(), Outcome> {
        match a {
            Maker::Allocator(a) => self.create(a, key, n).map(|_| ()),
            Maker::Seeded(_) => Ok(()),
        }
    }

    /// Tracks `n`, made by a restore, for the leak line, which the allocator deletes. On a
    /// kind that allocates nothing it stays behind, and the report's notes name it.
    fn made(&mut self, a: &Maker, n: &str) {
        match a {
            Maker::Allocator(_) => self.track(n),
            Maker::Seeded(_) => {
                self.notes.insert(
                    format!("left {n}"),
                    "made by a restore on a kind that allocates nothing, so nothing deletes it"
                        .into(),
                );
            }
        }
    }

    /// Deletes `n` with the allocator; the seeded machine is only stopped if it runs.
    fn unmake(&mut self, a: &Maker, key: &str, n: &str) -> Part {
        match a {
            Maker::Allocator(a) => self.remove(a, key, n),
            Maker::Seeded(_) => {
                let running = self
                    .read()?
                    .find(n)
                    .is_some_and(|r| r.state == MachineState::Running);
                if running && let Some(l) = self.instance.lifecycle.clone() {
                    let op = self.context(&format!("{key}-stop"));
                    self.settle(
                        l.transition(&op, Self::transition(n, LifecycleAction::Stop)),
                        "a stop",
                    )?
                    .map_err(|e| fail(format!("stop {n}: {e}")))?;
                }
                Ok(())
            }
        }
    }

    fn capture_request(n: &str) -> CaptureRequest {
        CaptureRequest::Capture {
            resource: n.to_owned(),
            generation: None,
        }
    }

    fn capture(
        &mut self,
        c: &Arc<dyn Captures>,
        key: &str,
        request: CaptureRequest,
    ) -> Result<Result<CaptureReceipt, ProviderError>, Outcome> {
        if let Err(refused) = c.plan(&request) {
            return Ok(Err(refused));
        }
        let op = self.context(key);
        self.settle(c.apply(&op, request), "a capture or a restore")
    }

    fn reconcile_capture(
        &self,
        c: &Arc<dyn Captures>,
        at: &LookupContext,
        request: &CaptureRequest,
    ) -> Result<Disposition, Outcome> {
        self.settle(c.reconcile(at, request), "a reconcile read")?
            .map_err(|e| fail(format!("the reconcile read: {e}")))
    }

    /// The two channel directories the harness gives, or the part skipped.
    fn channels(&self) -> Result<[String; 2], Outcome> {
        self.h
            .channels
            .clone()
            .ok_or_else(|| skip("the harness gives no channel directories"))
    }

    /// The suite's spec with `channel` as its broker channel.
    fn with_channel(&self, channel: &str) -> Spec {
        Spec {
            channel: Some(channel.to_owned()),
            ..self.h.spec.clone()
        }
    }

    /// Makes `n` with the broker channel `channel`, and answers the machine as listed.
    fn create_with_channel(
        &mut self,
        a: &Arc<dyn Allocator>,
        key: &str,
        n: &str,
        channel: &str,
    ) -> Result<Resource, Outcome> {
        self.track(n);
        let request =
            AllocationRequest::create(Some(n.to_owned()), self.with_channel(channel), None);
        self.apply(a, key, request)?
            .map_err(|e| fail(format!("create {n} with a channel: {e}")))?;
        self.read()?
            .find(n)
            .cloned()
            .ok_or_else(|| fail(format!("the inventory does not list {n} after its create")))
    }

    /// A kind that takes a channel lists the machine with the directory it was given. One
    /// that takes none refuses a create with a channel before any effect, naming the
    /// constraint.
    fn channel_created(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::BrokerChannel, "created");
        if !self.instance.constraints.channel {
            let before = self.effects(&Action::CREATE);
            let request = AllocationRequest::create(
                Some(n.clone()),
                self.with_channel("/nonexistent/forge-channel"),
                None,
            );
            let answer = self.apply(&a, "channel-refused", request)?;
            let refusal = refused_with(
                "a create with a channel on a kind that takes none",
                answer,
                &reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            )?;
            if !refusal
                .constraint
                .as_deref()
                .is_some_and(|c| c.starts_with("channel"))
            {
                return Err(fail(format!(
                    "the refusal names {:?}, not the channel",
                    refusal.constraint
                )));
            }
            if self.effects(&Action::CREATE) != before {
                return Err(fail("a create with a channel was refused after its effect"));
            }
            return Ok(());
        }
        let [first, _] = self.channels()?;
        let listed = self.create_with_channel(&a, "channel-create", &n, &first)?;
        let checked = if listed.channel.as_deref() == Some(first.as_str()) {
            Ok(())
        } else {
            Err(fail(format!(
                "{n} was made with the channel {first} and is listed with {:?}",
                listed.channel
            )))
        };
        self.remove(&a, "channel-create-delete", &n)?;
        checked
    }

    /// The capture verbs of a kind that takes a channel and allocates, or the part skipped.
    fn channel_captures(&self) -> Result<ChannelVerbs, Outcome> {
        if !self.instance.constraints.channel {
            return Err(undeclared(format!(
                "{} takes no broker channel",
                self.instance.id
            )));
        }
        let verbs = self.capturing()?;
        Ok(ChannelVerbs {
            allocator: self.allocator()?,
            captures: verbs.captures,
        })
    }

    /// A restore in place keeps the machine's channel: the machine is the same resource, so
    /// its grants stand and only its next start opens a new socket.
    fn channel_in_place(&mut self) -> Part {
        let ChannelVerbs {
            allocator: a,
            captures: c,
        } = self.channel_captures()?;
        let [first, _] = self.channels()?;
        let n = name(Line::BrokerChannel, "in-place");
        let made = self.create_with_channel(&a, "channel-in-place-create", &n, &first)?;
        let captured = self
            .capture(&c, "channel-in-place-capture", Self::capture_request(&n))?
            .map_err(|e| fail(format!("capture {n}: {e}")))?;
        let at = self.read()?.find(&n).cloned().unwrap_or(made);
        let answer = self.capture(
            &c,
            "channel-in-place-restore",
            Self::in_place_request(&captured, &n, &at),
        )?;
        let listed = self.read()?.find(&n).cloned();
        let checked = match (&answer, &listed) {
            (Ok(_), Some(l)) if l.channel.as_deref() == Some(first.as_str()) => Ok(()),
            _ => Err(fail(format!(
                "a restore in place of {n} answered {answer:?} and the inventory lists {listed:?}, not the channel {first}"
            ))),
        };
        self.remove(&a, "channel-in-place-delete", &n)?;
        checked
    }

    /// A machine made from a capture of a machine with a channel takes the channel its own
    /// create names, never the source's: a capture holds no channel.
    fn channel_new_machine(&mut self) -> Part {
        let ChannelVerbs {
            allocator: a,
            captures: c,
        } = self.channel_captures()?;
        let [first, second] = self.channels()?;
        let source = name(Line::BrokerChannel, "source");
        let copy = name(Line::BrokerChannel, "copy");
        self.create_with_channel(&a, "channel-source-create", &source, &first)?;
        let captured = self
            .capture(&c, "channel-source-capture", Self::capture_request(&source))?
            .map_err(|e| fail(format!("capture {source}: {e}")))?;
        self.track(&copy);
        let request = CaptureRequest::Restore {
            capture: captured.capture.clone(),
            into: RestoreInto::new_machine(copy.clone(), self.with_channel(&second)),
        };
        let answer = self.capture(&c, "channel-copy-restore", request)?;
        let listed = self.read()?.find(&copy).cloned();
        let checked = match (&answer, &listed) {
            (Ok(_), Some(l)) if l.channel.as_deref() == Some(second.as_str()) => Ok(()),
            _ => Err(fail(format!(
                "a restore of {source}'s capture into {copy} with the channel {second} answered {answer:?} and the inventory lists {listed:?}"
            ))),
        };
        self.remove(&a, "channel-copy-delete", &copy)?;
        self.remove(&a, "channel-source-delete", &source)?;
        checked
    }

    /// Makes the stopped machine `n` and captures it under `key`.
    fn captured(
        &mut self,
        a: &Maker,
        c: &Arc<dyn Captures>,
        key: &str,
        n: &str,
    ) -> Result<CaptureReceipt, Outcome> {
        self.make(a, &format!("{key}-create"), n)?;
        self.capture(c, key, Self::capture_request(n))?
            .map_err(|e| fail(format!("capture {n}: {e}")))
    }

    /// A running machine is refused a capture before any effect, naming the constraint.
    fn capture_running(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let n = a.name(name(Line::CaptureAndRestore, "running"));
        self.make(&a, "capture-running-create", &n)?;
        let op = self.context("capture-running-start");
        let started = self
            .settle(
                l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
                "a start",
            )?
            .map_err(|e| fail(format!("start {n}: {e}")));
        let checked = started.and_then(|_| {
            let before = self.effects(&Action::CHECKPOINT);
            let answer = self.capture(&c, "capture-running", Self::capture_request(&n))?;
            let refusal = refused_with(
                "a capture of a running machine",
                answer,
                &reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            )?;
            if refusal.constraint.is_none() {
                return Err(fail("the refusal names no constraint"));
            }
            if self.effects(&Action::CHECKPOINT) != before {
                return Err(fail("a running machine was refused after a capture"));
            }
            Ok(())
        });
        let op = self.context("capture-running-stop");
        self.settle(
            l.transition(&op, Self::transition(&n, LifecycleAction::Stop)),
            "a stop",
        )?
        .map_err(|e| fail(format!("stop {n}: {e}")))?;
        self.unmake(&a, "capture-running-delete", &n)?;
        checked
    }

    /// A capture asked twice under one key makes one capture and answers it again.
    fn capture_once(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let n = a.name(name(Line::CaptureAndRestore, "once"));
        let before = self.effects(&Action::CHECKPOINT);
        let one = self.captured(&a, &c, "capture-once", &n)?;
        let two = self.capture(&c, "capture-once", Self::capture_request(&n))?;
        let mut checked = match &two {
            Ok(two) if !one.repeated && two.repeated && two.capture == one.capture => Ok(()),
            other => Err(fail(format!(
                "a capture answered {one:?}, then under the same key {other:?}"
            ))),
        };
        if let Some(sealed) = c.sealed(&one.native) {
            if sealed != one.capture {
                checked = checked.and(Err(fail(format!(
                    "sealed(native) returned {sealed:?}, want {:?}; checkpoint read/fork/revert/retire require manifest sealed pointers to extract capture from native",
                    one.capture
                ))));
            }
        } else {
            checked = checked.and(Err(fail(format!(
                "sealed(native) returned None for capture {:?}; manifest sealed pointers must extract capture from native",
                one.capture
            ))));
        }
        if let (Some(before), Some(after)) = (before, self.effects(&Action::CHECKPOINT))
            && after != before + 1
        {
            checked = checked.and(Err(fail(format!(
                "two captures under one key performed {}",
                after - before
            ))));
        }
        self.unmake(&a, "capture-once-delete", &n)?;
        checked
    }

    /// A capture whose answer is lost is found by its lookup, and asked again it answers the
    /// capture it made.
    fn capture_lost(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let n = a.name(name(Line::CaptureAndRestore, "lost"));
        // The fault is armed first: an instance that takes none skips the part before it
        // makes anything to leave behind.
        self.inject(Fault::once(FaultKind::LoseAnswer, Action::CHECKPOINT).on(n.clone()))?;
        self.make(&a, "capture-lost-create", &n)?;
        let key = "capture-lost";
        let op = self.context(key);
        let answer = self.capture(&c, key, Self::capture_request(&n))?;
        let mut checked = match &answer {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if *operation == op.attempt.operation =>
            {
                Ok(())
            }
            other => Err(fail(format!(
                "a lost answer: want an unknown outcome naming {}, got {other:?}",
                op.attempt.operation
            ))),
        };
        let at = self.lookup(key);
        let found = match self.reconcile_capture(&c, &at, &Self::capture_request(&n))? {
            Disposition::Completed { outcome, .. } => capture_of(&outcome),
            other => {
                checked = checked.and(Err(fail(format!(
                    "the lost capture's lookup answered {other:?}"
                ))));
                None
            }
        };
        let again = self.capture(&c, key, Self::capture_request(&n))?;
        match (&again, &found) {
            (Ok(r), Some(found)) if r.repeated && r.capture == *found => {}
            (again, found) => {
                checked = checked.and(Err(fail(format!(
                    "asked again after the lost answer it answered {again:?}; the lookup found {found:?}"
                ))));
            }
        }
        self.unmake(&a, "capture-lost-delete", &n)?;
        checked
    }

    /// A new machine comes from a capture after the machine it was taken from is deleted, and
    /// the instance lists it stopped.
    fn restore_new(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let source = a.name(name(Line::CaptureAndRestore, "source"));
        let restored = name(Line::CaptureAndRestore, "restored");
        let made = self.captured(&a, &c, "restore-capture", &source)?;
        self.unmake(&a, "restore-source-delete", &source)?;
        self.made(&a, &restored);
        let request = CaptureRequest::Restore {
            capture: made.capture.clone(),
            into: RestoreInto::new_machine(restored.clone(), self.h.spec.clone()),
        };
        let answer = self.capture(&c, "restore-new", request)?;
        let listed = self.read()?.find(&restored).cloned();
        let checked = match (&answer, &listed) {
            (Ok(r), Some(l))
                if r.resource.id == l.id
                    && r.capture == made.capture
                    && l.state == MachineState::Stopped =>
            {
                Ok(())
            }
            _ => Err(fail(format!(
                "a restore from {} answered {answer:?} and the inventory lists {listed:?}",
                made.capture
            ))),
        };
        self.unmake(&a, "restore-new-delete", &restored)?;
        checked
    }

    /// Another instance of the same kind refuses to restore this one's capture before any
    /// effect, as a capture the instance does not hold.
    fn restore_foreign(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let n = a.name(name(Line::CaptureAndRestore, "foreign"));
        let refused_name = name(Line::CaptureAndRestore, "foreign-restored");
        let made = self.captured(&a, &c, "foreign-capture", &n)?;
        let checked = self.foreign().and_then(|other| {
            let request = CaptureRequest::Restore {
                capture: made.capture.clone(),
                into: RestoreInto::new_machine(refused_name.clone(), self.h.spec.clone()),
            };
            let answer = self.capture(&other, "foreign-restore", request)?;
            refused_with(
                "a restore of another instance's capture",
                answer,
                &reason::SW_PROVIDER_TARGET_ABSENT,
            )?;
            Ok(())
        });
        let checked = checked.and_then(|()| match self.read()?.find(&refused_name) {
            Some(r) => Err(fail(format!("a refused restore left {r:?}"))),
            None => Ok(()),
        });
        self.unmake(&a, "foreign-delete", &n)?;
        checked
    }

    /// A stopped machine is put back to its capture in place: a running one is refused before
    /// any effect, the attempt reads absent before it runs, a lost answer is found completed
    /// by its lookup and by a second instance's, and asked again under the same key it answers
    /// the same restore. The machine keeps its name and resource ID, is stopped, and its
    /// Generation moved.
    fn restore_in_place(&mut self) -> Part {
        let verbs = self.capturing()?;
        let n = verbs
            .allocator
            .name(name(Line::CaptureAndRestore, "in-place"));
        let made = self.captured(&verbs.allocator, &verbs.captures, "in-place-capture", &n)?;
        let checked = self.in_place(&verbs.captures, &n, &made);
        self.unmake(&verbs.allocator, "in-place-delete", &n)?;
        checked
    }

    fn in_place_request(capture: &CaptureReceipt, n: &str, at: &Resource) -> CaptureRequest {
        CaptureRequest::Restore {
            capture: capture.capture.clone(),
            into: RestoreInto::InPlace {
                resource: n.to_owned(),
                generation: at.generation,
            },
        }
    }

    fn in_place(&mut self, c: &Arc<dyn Captures>, n: &str, made: &CaptureReceipt) -> Part {
        let listed = |suite: &Self| -> Result<Resource, Outcome> {
            suite
                .read()?
                .find(n)
                .cloned()
                .ok_or_else(|| fail(format!("the inventory does not list {n}")))
        };
        if let Some(l) = self.instance.lifecycle.clone() {
            let op = self.context("in-place-start");
            self.settle(
                l.transition(&op, Self::transition(n, LifecycleAction::Start)),
                "a start",
            )?
            .map_err(|e| fail(format!("start {n}: {e}")))?;
            let running = listed(self)?;
            let before = self.effects(&Action::RESTORE);
            let answer = self.capture(
                c,
                "in-place-running",
                Self::in_place_request(made, n, &running),
            )?;
            let refused = refused_with(
                "a restore in place of a running machine",
                answer,
                &reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            );
            let op = self.context("in-place-stop");
            self.settle(
                l.transition(&op, Self::transition(n, LifecycleAction::Stop)),
                "a stop",
            )?
            .map_err(|e| fail(format!("stop {n}: {e}")))?;
            if refused?.constraint.is_none() {
                return Err(fail("the refusal of a running machine names no constraint"));
            }
            if self.effects(&Action::RESTORE) != before {
                return Err(fail("a running machine was refused after a restore"));
            }
        }
        let stopped = listed(self)?;
        self.in_place_bad_capture_refused(c, n, made, &stopped)?;
        let request = Self::in_place_request(made, n, &stopped);
        let key = "in-place";
        let at = self.lookup(key);
        Self::absent(
            "a restore in place not yet run",
            self.reconcile_capture(c, &at, &request)?,
        )?;
        let before = self.effects(&Action::RESTORE);
        self.inject(Fault::once(FaultKind::LoseAnswer, Action::RESTORE).on(n.to_owned()))?;
        let op = self.context(key);
        match self.capture(c, key, request.clone())? {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if operation == op.attempt.operation => {}
            other => {
                return Err(fail(format!(
                    "a lost answer: want an unknown outcome naming {}, got {other:?}",
                    op.attempt.operation
                )));
            }
        }
        let found = |d: Disposition| match d {
            Disposition::Completed { outcome, .. } => resource_of(&outcome),
            _ => None,
        };
        let looked = found(self.reconcile_capture(c, &at, &request)?);
        let second = self.restarted_captures()?;
        let again_looked = found(self.reconcile_capture(&second, &at, &request)?);
        let again = self.capture(c, key, request)?;
        let after = listed(self)?;
        match (&looked, &again_looked, &again) {
            (Some(l), Some(s), Ok(r))
                if l.id == stopped.id
                    && s.id == stopped.id
                    && r.repeated
                    && r.capture == made.capture
                    && r.resource.id == stopped.id => {}
            _ => {
                return Err(fail(format!(
                    "after a lost answer the lookup found {looked:?}, a second instance's {again_looked:?}, and asked again it answered {again:?}"
                )));
            }
        }
        if after.id != stopped.id
            || after.state != MachineState::Stopped
            || after.generation == stopped.generation
        {
            return Err(fail(format!(
                "a restore in place left {after:?}, where {stopped:?} stood"
            )));
        }
        if let (Some(before), Some(now)) = (before, self.effects(&Action::RESTORE))
            && now != before + 1
        {
            return Err(fail(format!(
                "a restore in place under one key performed {}",
                now - before
            )));
        }
        Ok(())
    }

    /// A capture is retired once: the attempt reads absent before it runs, a lost answer is
    /// found completed by its lookup, asked again it answers, another instance refuses it,
    /// and nothing restores from it after.
    fn retire(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let n = a.name(name(Line::CaptureAndRestore, "retire"));
        let restored = name(Line::CaptureAndRestore, "retired-restored");
        let made = self.captured(&a, &c, "retire-capture", &n)?;
        let checked = self.retired(&c, &n, &restored, &made);
        self.unmake(&a, "retire-delete", &n)?;
        self.unmake(&a, "retire-restored-delete", &restored)?;
        checked
    }

    fn retired(
        &mut self,
        c: &Arc<dyn Captures>,
        n: &str,
        restored: &str,
        made: &CaptureReceipt,
    ) -> Part {
        let request = CaptureRequest::Retire {
            capture: made.capture.clone(),
            resource: n.to_owned(),
        };
        let other = self.foreign()?;
        let answer = self.capture(&other, "retire-foreign", request.clone())?;
        refused_with(
            "a retire of another instance's capture",
            answer,
            &reason::SW_PROVIDER_TARGET_ABSENT,
        )?;
        let key = "retire";
        let at = self.lookup(key);
        Self::absent(
            "a retire not yet run",
            self.reconcile_capture(c, &at, &request)?,
        )?;
        self.inject(Fault::once(FaultKind::LoseAnswer, Action::RETIRE))?;
        let op = self.context(key);
        match self.capture(c, key, request.clone())? {
            Err(ProviderError::OutcomeUnknown { operation, .. })
                if operation == op.attempt.operation => {}
            other => {
                return Err(fail(format!(
                    "a lost answer: want an unknown outcome naming {}, got {other:?}",
                    op.attempt.operation
                )));
            }
        }
        match self.reconcile_capture(c, &at, &request)? {
            Disposition::Completed { outcome, .. }
                if capture_of(&outcome).as_ref() == Some(&made.capture) => {}
            other => {
                return Err(fail(format!("the lost retire's lookup answered {other:?}")));
            }
        }
        match self.capture(c, key, request)? {
            Ok(r) if r.capture == made.capture => {}
            other => {
                return Err(fail(format!(
                    "a retire asked again under its key answered {other:?}"
                )));
            }
        }
        self.track(restored);
        let restore = CaptureRequest::Restore {
            capture: made.capture.clone(),
            into: RestoreInto::new_machine(restored.to_owned(), self.h.spec.clone()),
        };
        let answer = self.capture(c, "retired-restore", restore)?;
        refused_with(
            "a restore from a retired capture",
            answer,
            &reason::SW_PROVIDER_TARGET_ABSENT,
        )?;
        match self.read()?.find(restored) {
            Some(r) => Err(fail(format!("a refused restore left {r:?}"))),
            None => Ok(()),
        }
    }

    /// The capture verbs of an instance of the same kind and configuration under another ID.
    fn foreign(&self) -> Result<Arc<dyn Captures>, Outcome> {
        let id = InstanceId::new(format!("{}-foreign", self.config.id))
            .map_err(|e| fail(format!("naming another instance: {e}")))?;
        let config = InstanceConfig {
            id,
            ..self.config.clone()
        };
        let mut registry = InstanceRegistry::new();
        registry
            .register(self.factory.clone())
            .and_then(|()| registry.configure(&config, &self.h.deps).cloned())
            .map_err(|e| fail(format!("building {}: {e}", config.id)))?
            .captures
            .ok_or_else(|| fail(format!("{} serves no capture", config.id)))
    }

    /// The second instance's capture verbs.
    fn restarted_captures(&self) -> Result<Arc<dyn Captures>, Outcome> {
        self.restarted()?.captures.ok_or_else(|| {
            fail(format!(
                "{} built again serves no capture",
                self.instance.id
            ))
        })
    }

    /// A second instance finds the first's capture absent before it runs, with the machine
    /// stopped, and completed with the same capture after.
    fn restarted_capture(&mut self) -> Part {
        let CaptureVerbs {
            allocator: a,
            captures: c,
        } = self.capturing()?;
        let n = a.name(name(Line::LookupAfterRestart, "capture"));
        self.make(&a, "restart-capture-create", &n)?;
        let request = Self::capture_request(&n);
        let before = self.restarted_captures().and_then(|second| {
            let at = self.lookup("restart-capture");
            let read = self.reconcile_capture(&second, &at, &request)?;
            Self::absent("a capture not yet run", read)
        });
        let made = self
            .capture(&c, "restart-capture", request.clone())?
            .map_err(|e| fail(format!("capture {n}: {e}")));
        let after = made.and_then(|made| {
            let second = self.restarted_captures()?;
            let at = self.lookup("restart-capture");
            match self.reconcile_capture(&second, &at, &request)? {
                Disposition::Completed { outcome, .. }
                    if capture_of(&outcome).as_ref() == Some(&made.capture) =>
                {
                    Ok(())
                }
                other => Err(fail(format!(
                    "the first instance's capture {}: got {other:?}",
                    made.capture
                ))),
            }
        });
        self.unmake(&a, "restart-capture-delete", &n)?;
        before.and(after)
    }

    /// The executor and a stopped machine to run in: one the suite makes, or the seeded one,
    /// when the suite may make effects here.
    fn run_verbs(&mut self, part: &str) -> Result<RunVerbs, Outcome> {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(executor) = self.instance.executor.clone() else {
            return Err(undeclared(format!("{} runs no command", self.instance.id)));
        };
        let Some(lifecycle) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions, so no machine can be run",
                self.instance.id
            )));
        };
        if let Ok(a) = self.allocator() {
            let machine = name(Line::RunCommand, part);
            self.create(&a, &format!("run-{part}-create"), &machine)?;
            return Ok(RunVerbs {
                executor,
                lifecycle,
                machine,
                made: RunIn::Made(a),
            });
        }
        let Some(machine) = self.h.seeded.clone() else {
            return Err(skip(format!(
                "{} allocates nothing and nothing is seeded to run in",
                self.instance.id
            )));
        };
        let at_rest = self
            .read()?
            .find(&machine)
            .is_some_and(|r| r.state == MachineState::Stopped);
        if !at_rest {
            self.rest(&lifecycle, &format!("run-{part}-rest-first"), &machine)?;
        }
        Ok(RunVerbs {
            executor,
            lifecycle,
            machine,
            made: RunIn::Seeded,
        })
    }

    /// Starts the part's machine.
    fn run_start(&mut self, verbs: &RunVerbs, key: &str) -> Part {
        let op = self.context(key);
        self.settle(
            verbs.lifecycle.transition(
                &op,
                Self::transition(&verbs.machine, LifecycleAction::Start),
            ),
            "a start",
        )?
        .map(|_| ())
        .map_err(|e| fail(format!("start {}: {e}", verbs.machine)))
    }

    /// Puts the part's machine back: deleted when the suite made it, stopped when seeded.
    fn run_done(&mut self, verbs: &RunVerbs, part: &str) -> Part {
        match &verbs.made {
            RunIn::Made(a) => self.remove(a, &format!("run-{part}-remove"), &verbs.machine),
            RunIn::Seeded => self.rest(
                &verbs.lifecycle,
                &format!("run-{part}-rest"),
                &verbs.machine,
            ),
        }
    }

    /// Runs `request` under `key` and reads its whole output, or the machine's state.
    fn run(
        &mut self,
        e: &Arc<dyn Executor>,
        key: &str,
        request: RunRequest,
    ) -> Result<Result<Ran, ProviderError>, Outcome> {
        let op = self.context(key);
        let what = format!("{:?} in {}", request.argv, request.machine);
        let reply = self.settle(e.run(&op, request), &what)?;
        Ok(match reply {
            Ok(RunReply::Ran(session)) => self
                .settle(Box::pin(session.output()), &format!("the output of {what}"))?
                .map(Ran::Output),
            Ok(RunReply::NotRunning { state }) => Ok(Ran::NotRunning(state)),
            Err(e) => Err(e),
        })
    }

    /// A command that exits non-zero in a running machine is an answer with its status.
    fn exit_is_an_answer(&mut self) -> Part {
        let verbs = self.run_verbs("exit")?;
        let checked = self.run_start(&verbs, "run-exit-start").and_then(|()| {
            let request = Self::run_request(&verbs.machine, "exit 3");
            match self.run(&verbs.executor, "run-exit", request)? {
                Ok(Ran::Output(output)) if output.status == 3 => Ok(()),
                other => Err(fail(format!(
                    "sh -c 'exit 3' in a running machine: want an answer with status 3, got {other:?}"
                ))),
            }
        });
        self.run_done(&verbs, "exit")?;
        checked
    }

    /// A command for a machine at rest answers that it is not running, in its state, and
    /// neither runs nor starts anything.
    fn not_running_starts_nothing(&mut self) -> Part {
        let verbs = self.run_verbs("at-rest")?;
        let starts = self.effects(&Action::START);
        let runs = self.effects(&Action::EXEC);
        let request = Self::run_request(&verbs.machine, "exit 0");
        let answered = self.run(&verbs.executor, "run-at-rest", request);
        let checked = answered.and_then(|answer| {
            match answer {
                Ok(Ran::NotRunning(state)) if state != MachineState::Running => {}
                other => {
                    return Err(fail(format!(
                        "a command for a stopped machine: want not running, got {other:?}"
                    )));
                }
            }
            let listed = self.read()?.find(&verbs.machine).cloned();
            if listed
                .as_ref()
                .is_none_or(|r| r.state == MachineState::Running)
            {
                return Err(fail(format!(
                    "after a command for a stopped machine the inventory lists {listed:?}"
                )));
            }
            if self.effects(&Action::START) != starts || self.effects(&Action::EXEC) != runs {
                return Err(fail(format!(
                    "a command for a stopped machine made an effect: starts {starts:?} then {:?}, runs {runs:?} then {:?}",
                    self.effects(&Action::START),
                    self.effects(&Action::EXEC)
                )));
            }
            Ok(())
        });
        self.run_done(&verbs, "at-rest")?;
        checked
    }

    /// The lookup of a run that ran is unknown, or completed from a record of runs by key,
    /// and never absent: a command leaves nothing in the machine's state to prove it did not
    /// run. A run no attempt made is never completed. A second instance answers alike, and no
    /// lookup runs the command again.
    fn lookup_is_honest(&mut self) -> Part {
        let verbs = self.run_verbs("lookup")?;
        let request = Self::run_request(&verbs.machine, "exit 0");
        let checked = self.run_start(&verbs, "run-lookup-start").and_then(|()| {
            match self.run(&verbs.executor, "run-lookup", request.clone())? {
                Ok(Ran::Output(_)) => {}
                other => {
                    return Err(fail(format!(
                        "sh -c 'exit 0' in a running machine: want an answer, got {other:?}"
                    )));
                }
            }
            let runs = self.effects(&Action::EXEC);
            let second = self.restarted()?.executor.ok_or_else(|| {
                fail(format!("{} built again runs no command", self.instance.id))
            })?;
            for (who, e) in [
                ("the instance", &verbs.executor),
                ("a second instance", &second),
            ] {
                let ran = self.lookup("run-lookup");
                match self.reconcile_run(e, &ran, &request)? {
                    Disposition::Unknown { .. } | Disposition::Completed { .. } => {}
                    absent => {
                        return Err(fail(format!(
                            "{who}'s lookup of a run that ran: want unknown, or completed from a record of runs, got {absent:?}"
                        )));
                    }
                }
                let never = self.lookup("run-lookup-never");
                if let completed @ Disposition::Completed { .. } =
                    self.reconcile_run(e, &never, &request)?
                {
                    return Err(fail(format!(
                        "{who}'s lookup of a run no attempt made: {completed:?}"
                    )));
                }
            }
            if self.effects(&Action::EXEC) != runs {
                return Err(fail(format!(
                    "a lookup ran the command again: runs {runs:?} then {:?}",
                    self.effects(&Action::EXEC)
                )));
            }
            Ok(())
        });
        self.run_done(&verbs, "lookup")?;
        checked
    }

    fn reconcile_run(
        &self,
        e: &Arc<dyn Executor>,
        at: &LookupContext,
        request: &RunRequest,
    ) -> Result<Disposition, Outcome> {
        self.settle(e.reconcile(at, request), "a run's lookup")?
            .map_err(|e| fail(format!("a run's lookup: {e}")))
    }

    /// The instance's readiness steps are the manifest's, in order, when the harness names
    /// them, and it lists at least one.
    fn ready_steps(&mut self) -> Part {
        let Some(ready) = self.instance.ready.clone() else {
            return Err(undeclared(format!(
                "{} names no readiness step",
                self.instance.id
            )));
        };
        let steps = ready.steps();
        if steps.is_empty() {
            return Err(fail("the checklist lists no step"));
        }
        match &self.h.ready {
            Some(want) if *want != steps => Err(fail(format!(
                "the checklist lists {steps:?}, and the manifest {want:?}"
            ))),
            _ => Ok(()),
        }
    }

    /// Each step answers a reading within the read deadline.
    fn ready_answers(&mut self) -> Part {
        let Some(ready) = self.instance.ready.clone() else {
            return Err(undeclared(format!(
                "{} names no readiness step",
                self.instance.id
            )));
        };
        for step in ready.steps() {
            self.settle(ready.check(&step), &format!("the step {step}"))?
                .map_err(|e| fail(format!("the step {step}: {e}")))?;
        }
        Ok(())
    }

    /// A step the checklist does not name is refused, or reads as not holding: it never
    /// reads as a step that holds.
    fn ready_unknown(&mut self) -> Part {
        let Some(ready) = self.instance.ready.clone() else {
            return Err(undeclared(format!(
                "{} names no readiness step",
                self.instance.id
            )));
        };
        match self.settle(
            ready.check("conformance-no-such-step"),
            "a step nobody named",
        )? {
            Err(ProviderError::Refused(_)) => Ok(()),
            Ok(reading) if !reading.holds => Ok(()),
            other => Err(fail(format!(
                "a step the checklist does not name answered {other:?}"
            ))),
        }
    }

    /// The verbs a killed write needs, or why the kind does not declare them.
    fn kill_verbs(&self, w: Write) -> Part {
        self.allocator()?;
        let lifecycle =
            || {
                self.instance.lifecycle.as_ref().map(|_| ()).ok_or_else(|| {
                    undeclared(format!("{} serves no transitions", self.instance.id))
                })
            };
        match w {
            Write::Allocate | Write::Delete => Ok(()),
            Write::Start | Write::Stop => lifecycle(),
            Write::Capture | Write::Restore | Write::Retire => self.capturing().map(|_| ()),
            Write::Run => {
                lifecycle()?;
                self.instance
                    .executor
                    .as_ref()
                    .map(|_| ())
                    .ok_or_else(|| undeclared(format!("{} runs no command", self.instance.id)))
            }
        }
    }

    /// One write killed at each of its kill points (K3): the suite runs it once and counts
    /// its exchanges, then for each point kills the process there and asks the lookup, which
    /// must answer completed, or absent with proof, after which the write asked again under
    /// the same attempt leaves one result. A run's lookup answers unknown or completed, never
    /// absent, and a run is never asked again.
    fn killed(&mut self, w: Write) -> Part {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        self.kill_verbs(w)?;
        let Some(faults) = self.instance.faults.clone() else {
            return Err(skip(format!("{} takes no fault points", self.instance.id)));
        };
        if faults.exchanges().is_none() {
            return Err(skip(format!(
                "{} takes no kill points: no process serves it",
                self.instance.id
            )));
        }
        let counted = self.kill_target(w, "count")?;
        let before = faults.exchanges().unwrap_or_default();
        let first = self.kill_write(w, &format!("killed-{}-count", w.name()), &counted)?;
        let n = faults.exchanges().unwrap_or(before).saturating_sub(before);
        self.kill_cleanup(w, &counted)?;
        first.map_err(|e| fail(format!("{} with no kill: {e}", w.name())))?;
        let points = kill_points(n);
        for &after in &points {
            let t = self.kill_target(w, &format!("k{after}"))?;
            let key = format!("killed-{}-{after}", w.name());
            let mut fault = Fault::once(FaultKind::KillProcess { after }, w.action());
            fault.resource = Some(t.fault_resource(w));
            self.inject(fault)?;
            let _ = self.kill_write(w, &key, &t)?;
            let checked = self.kill_check(w, &key, &t);
            self.kill_cleanup(w, &t)?;
            checked.map_err(|o| match o {
                Outcome::Failed(why) => {
                    fail(format!("killed after {after} of {n} exchanges: {why}"))
                }
                other => other,
            })?;
        }
        let list: Vec<String> = points.iter().map(u32::to_string).collect();
        self.notes.insert(
            format!("{}/{}", Line::KilledMidCall, w.name()),
            format!("kills after {} of {n} exchanges", list.join(", ")),
        );
        Ok(())
    }

    /// The machine, and what else a kill point of \`w\` acts on, made ready.
    fn kill_target(&mut self, w: Write, tag: &str) -> Result<KillTarget, Outcome> {
        let a = self.allocator()?;
        let machine = name(Line::KilledMidCall, &format!("{}-{tag}", w.name()));
        let mut t = KillTarget {
            machine: machine.clone(),
            resource: None,
            capture: None,
            restored: None,
        };
        if w == Write::Allocate {
            self.track(&machine);
            return Ok(t);
        }
        let made = self.create(&a, &format!("killed-{}-{tag}-create", w.name()), &machine)?;
        t.resource = Some(made);
        if matches!(w, Write::Stop | Write::Run)
            && let Some(l) = self.instance.lifecycle.clone()
        {
            let op = self.context(&format!("killed-{}-{tag}-start", w.name()));
            self.settle(
                l.transition(&op, Self::transition(&machine, LifecycleAction::Start)),
                "a start",
            )?
            .map_err(|e| fail(format!("start {machine}: {e}")))?;
        }
        if matches!(w, Write::Restore | Write::Retire)
            && let Some(c) = self.instance.captures.clone()
        {
            let made = self
                .capture(
                    &c,
                    &format!("killed-{}-{tag}-capture", w.name()),
                    Self::capture_request(&machine),
                )?
                .map_err(|e| fail(format!("capture {machine}: {e}")))?;
            t.capture = Some(made);
        }
        if w == Write::Restore {
            let restored = name(Line::KilledMidCall, &format!("{}-{tag}-copy", w.name()));
            self.track(&restored);
            t.restored = Some(restored);
        }
        Ok(t)
    }

    /// The request a kill point of \`w\` makes.
    fn kill_request(&self, w: Write, t: &KillTarget) -> Result<KillRequest, Outcome> {
        let capture = || {
            t.capture
                .as_ref()
                .map(|c| c.capture.clone())
                .ok_or_else(|| fail("no capture was made to act on"))
        };
        Ok(match w {
            Write::Allocate => KillRequest::Allocation(self.create_request(&t.machine)),
            Write::Delete => {
                let r = t
                    .resource
                    .clone()
                    .ok_or_else(|| fail("no machine was made to delete"))?;
                KillRequest::Allocation(AllocationRequest::Delete {
                    id: r.id,
                    generation: r.generation,
                })
            }
            Write::Start => {
                KillRequest::Transition(Self::transition(&t.machine, LifecycleAction::Start))
            }
            Write::Stop => {
                KillRequest::Transition(Self::transition(&t.machine, LifecycleAction::Stop))
            }
            Write::Capture => KillRequest::Capture(Self::capture_request(&t.machine)),
            Write::Restore => KillRequest::Capture(CaptureRequest::Restore {
                capture: capture()?,
                into: RestoreInto::new_machine(
                    t.restored.clone().unwrap_or_default(),
                    self.h.spec.clone(),
                ),
            }),
            Write::Retire => KillRequest::Capture(CaptureRequest::Retire {
                capture: capture()?,
                resource: t.machine.clone(),
            }),
            Write::Run => KillRequest::Run(Self::run_request(&t.machine, "exit 0")),
        })
    }

    /// Runs a kill point's write under \`key\`: its answer, whatever it is.
    fn kill_write(
        &mut self,
        w: Write,
        key: &str,
        t: &KillTarget,
    ) -> Result<Result<(), ProviderError>, Outcome> {
        Ok(match self.kill_request(w, t)? {
            KillRequest::Allocation(request) => {
                let a = self.allocator()?;
                self.apply(&a, key, request)?.map(|_| ())
            }
            KillRequest::Transition(request) => {
                let Some(l) = self.instance.lifecycle.clone() else {
                    return Err(undeclared(format!(
                        "{} serves no transitions",
                        self.instance.id
                    )));
                };
                let op = self.context(key);
                self.settle(l.transition(&op, request), "a transition")?
                    .map(|_| ())
            }
            KillRequest::Capture(request) => {
                let c = self.capturing()?.captures;
                self.capture(&c, key, request)?.map(|_| ())
            }
            KillRequest::Run(request) => {
                let Some(e) = self.instance.executor.clone() else {
                    return Err(undeclared(format!("{} runs no command", self.instance.id)));
                };
                self.run(&e, key, request)?.map(|_| ())
            }
        })
    }

    /// The lookup after a kill: completed, or absent with proof and then one result when
    /// asked again; a run's, unknown or completed.
    fn kill_check(&mut self, w: Write, key: &str, t: &KillTarget) -> Part {
        let at = self.lookup(key);
        let disposition = match self.kill_request(w, t)? {
            KillRequest::Allocation(request) => {
                let a = self.allocator()?;
                self.reconcile(&a, &at, &request)?
            }
            KillRequest::Transition(request) => {
                let Some(l) = self.instance.lifecycle.clone() else {
                    return Err(undeclared(format!(
                        "{} serves no transitions",
                        self.instance.id
                    )));
                };
                self.reconcile_transition(&l, &at, &request)?
            }
            KillRequest::Capture(request) => {
                let c = self.capturing()?.captures;
                self.reconcile_capture(&c, &at, &request)?
            }
            KillRequest::Run(request) => {
                let Some(e) = self.instance.executor.clone() else {
                    return Err(undeclared(format!("{} runs no command", self.instance.id)));
                };
                return match self.reconcile_run(&e, &at, &request)? {
                    Disposition::Unknown { .. } | Disposition::Completed { .. } => Ok(()),
                    other => Err(fail(format!(
                        "a run's lookup after a kill answered {other:?}"
                    ))),
                };
            }
        };
        match disposition {
            Disposition::Completed { .. } => {}
            Disposition::Absent { .. } => {
                self.kill_write(w, key, t)?
                    .map_err(|e| fail(format!("asked again after an absent lookup: {e}")))?;
            }
            other => {
                return Err(fail(format!(
                    "the lookup after a kill answered {other:?}, not completed or absent with proof"
                )));
            }
        }
        self.kill_state(w, t)
    }

    /// What one completed write leaves.
    fn kill_state(&mut self, w: Write, t: &KillTarget) -> Part {
        let page = self.read()?;
        let count = |n: &str| page.resources.iter().filter(|r| r.name == n).count();
        let state = |n: &str| page.find(n).map(|r| r.state.clone());
        match w {
            Write::Allocate if count(&t.machine) != 1 => Err(fail(format!(
                "the inventory lists {} {} times",
                t.machine,
                count(&t.machine)
            ))),
            Write::Delete if count(&t.machine) != 0 => {
                Err(fail(format!("{} is still listed", t.machine)))
            }
            Write::Start if state(&t.machine) != Some(MachineState::Running) => {
                Err(fail(format!("{} reads {:?}", t.machine, state(&t.machine))))
            }
            Write::Stop if state(&t.machine) != Some(MachineState::Stopped) => {
                Err(fail(format!("{} reads {:?}", t.machine, state(&t.machine))))
            }
            Write::Restore => {
                let restored = t.restored.clone().unwrap_or_default();
                match count(&restored) {
                    1 => Ok(()),
                    n => Err(fail(format!("the inventory lists {restored} {n} times"))),
                }
            }
            _ => Ok(()),
        }
    }

    /// Puts a kill point's machines back: each deleted, and its capture retired.
    fn kill_cleanup(&mut self, w: Write, t: &KillTarget) -> Part {
        let a = self.allocator()?;
        if let (Some(c), Some(made)) = (self.instance.captures.clone(), &t.capture)
            && w != Write::Retire
        {
            let key = format!("killed-{}-cleanup-retire", t.machine);
            let _ = self.capture(
                &c,
                &key,
                CaptureRequest::Retire {
                    capture: made.capture.clone(),
                    resource: t.machine.clone(),
                },
            )?;
        }
        if let Some(restored) = &t.restored {
            self.remove(&a, &format!("killed-{restored}-cleanup"), restored)?;
        }
        self.remove(&a, &format!("killed-{}-cleanup", t.machine), &t.machine)
    }

    /// With the credentials expired, a listing refuses SW_PROVIDER_CREDENTIALS_EXPIRED.
    fn expired_read(&mut self) -> Part {
        if !self.h.credentials {
            return Err(undeclared(format!(
                "{} names no credential",
                self.instance.id
            )));
        }
        let inventory = self
            .instance
            .inventory
            .clone()
            .ok_or_else(|| fail(format!("{} serves no inventory", self.instance.id)))?;
        self.inject(Fault::once(
            FaultKind::ExpireCredentials {
                error: "the credential expired".into(),
            },
            Action::INVENTORY,
        ))?;
        let answer = self.settle(
            inventory.observe(InventoryQuery::default()),
            "a listing with expired credentials",
        );
        if let Some(faults) = &self.instance.faults {
            faults.clear();
        }
        refused_with(
            "a listing with expired credentials",
            answer?,
            &reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
        )
        .map(|_| ())
    }

    /// With the credentials expired, a create refuses SW_PROVIDER_CREDENTIALS_EXPIRED and
    /// does nothing: its lookup, once they are renewed, answers absent.
    fn expired_write(&mut self) -> Part {
        if !self.h.credentials {
            return Err(undeclared(format!(
                "{} names no credential",
                self.instance.id
            )));
        }
        let a = self.allocator()?;
        let n = name(Line::CredentialsExpired, "write");
        self.track(&n);
        self.inject(Fault::once(
            FaultKind::ExpireCredentials {
                error: "the credential expired".into(),
            },
            Action::CREATE,
        ))?;
        let answer = self.apply(&a, "expired-create", self.create_request(&n));
        if let Some(faults) = &self.instance.faults {
            faults.clear();
        }
        let refused = refused_with(
            "a create with expired credentials",
            answer?,
            &reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
        )
        .map(|_| ());
        let at = self.lookup("expired-create");
        let looked = self.reconcile(&a, &at, &self.create_request(&n));
        self.remove(&a, "expired-delete", &n)?;
        refused?;
        match looked? {
            Disposition::Absent { .. } => Ok(()),
            other => Err(fail(format!(
                "a create refused with expired credentials is looked up as {other:?}"
            ))),
        }
    }

    fn leaks(&mut self) -> Part {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        if let Some(faults) = &self.instance.faults {
            faults.clear();
        }
        let page = self.read()?;
        if !page.complete() {
            return Err(fail(format!(
                "the final listing is incomplete, so a leak cannot be ruled out: {:?}",
                page.coverage
            )));
        }
        if self.created.is_empty() {
            return Err(skip("the suite created nothing on this instance"));
        }
        let leaked: Vec<&Resource> = self.created.iter().filter_map(|n| page.find(n)).collect();
        if leaked.is_empty() {
            Ok(())
        } else {
            Err(fail(format!("leaked: {leaked:?}")))
        }
    }
}

/// A write the killed-mid-call line kills its process in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    Allocate,
    Delete,
    Start,
    Stop,
    Capture,
    Restore,
    Retire,
    Run,
}

impl Write {
    const ALL: [Write; 8] = [
        Write::Allocate,
        Write::Delete,
        Write::Start,
        Write::Stop,
        Write::Capture,
        Write::Restore,
        Write::Retire,
        Write::Run,
    ];

    fn name(self) -> &'static str {
        match self {
            Write::Allocate => "allocate",
            Write::Delete => "delete",
            Write::Start => "start",
            Write::Stop => "stop",
            Write::Capture => "capture",
            Write::Restore => "restore",
            Write::Retire => "retire",
            Write::Run => "run",
        }
    }

    fn action(self) -> Action {
        match self {
            Write::Allocate => Action::CREATE,
            Write::Delete => Action::DELETE,
            Write::Start => Action::START,
            Write::Stop => Action::STOP,
            Write::Capture => Action::CHECKPOINT,
            Write::Restore => Action::RESTORE,
            Write::Retire => Action::RETIRE,
            Write::Run => Action::EXEC,
        }
    }
}

/// What one kill point acts on.
#[derive(Debug, Clone)]
struct KillTarget {
    machine: String,
    resource: Option<Resource>,
    capture: Option<CaptureReceipt>,
    restored: Option<String>,
}

impl KillTarget {
    /// What the kill's fault names: the call's resource, as the fault layer reads it.
    fn fault_resource(&self, w: Write) -> String {
        match (w, &self.resource, &self.restored) {
            (Write::Delete, Some(r), _) => r.id.0.clone(),
            (Write::Restore, _, Some(restored)) => restored.clone(),
            _ => self.machine.clone(),
        }
    }
}

/// A kill point's request.
enum KillRequest {
    Allocation(AllocationRequest),
    Transition(TransitionRequest),
    Capture(CaptureRequest),
    Run(RunRequest),
}
