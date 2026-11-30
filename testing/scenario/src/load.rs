//! The strict loader (rust-workspace.md, "Strict loading"). Every struct refuses a member
//! it does not name, the parser refuses duplicate keys, a second document and unsupported
//! tags, and closed sets are enums, so a typo is a load error and never a silently ignored
//! step.
//!
//! The loader names the whole vocabulary of the [fixtures README] ("Scenario file
//! vocabulary"). What the Rust runner executes is typed member by member. A member it does
//! not execute yet is named, so a misspelt one still fails to load, but its body is kept
//! as a value, which [`Scenario::lacks`] reports by name; each gains its type with the code
//! that runs it.
//!
//! [fixtures README]: ../../docs/proposals/forge/core-platform/fixtures/README.md

use std::fmt;
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use sw_kernel::policy::LayerName;
use sw_kernel::{EffectClass, EntryKind, ResourceKind};

use crate::install::typed;
use crate::pass::PassCheck;
use crate::run::{StepReport, StepStatus};

/// Why a file did not load.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {message}")]
    Parse { path: PathBuf, message: String },
}

/// One scenario file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub scenario: String,
    pub noun: OneOrMany<Noun>,
    pub gate: Vec<Gate>,
    pub setup: Setup,
    pub steps: Vec<Step>,
    pub invariants: Vec<InvariantSpec>,
    pub pass: Vec<PassCheck>,
    /// The folder the file was read from: `setup.policy` is relative to its parent.
    #[serde(skip)]
    pub base: PathBuf,
}

/// One value or a list of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

/// The kernel's six nouns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Noun {
    Operation,
    Intent,
    Generation,
    Lease,
    Decision,
    View,
}

/// A delivery gate a scenario proves: `P0` to `P7`, `O4` to `O6`, a milestone such as `M6`
/// for a package that is not an ownership one (S17, the checkpoint package), or `slice-<n>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate(String);

impl<'de> Deserialize<'de> for Gate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let numbered = |prefix: &str| {
            text.strip_prefix(prefix)
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        if numbered("P") || numbered("O") || numbered("M") || numbered("slice-") {
            Ok(Gate(text))
        } else {
            Err(serde::de::Error::custom(format!(
                "gate {text:?} is not P<n>, O<n>, M<n> or slice-<n>"
            )))
        }
    }
}

/// A span of time such as `8d`, `30m` or `1h30m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(pub SignedDuration);

impl Span {
    pub fn parse(text: &str) -> Result<Span, String> {
        let mut total = SignedDuration::ZERO;
        let mut digits = String::new();
        let mut parts = 0;
        for c in text.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
                continue;
            }
            let n: i64 = digits
                .parse()
                .map_err(|_| format!("span {text:?} needs a number before {c}"))?;
            let secs = match c {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                _ => return Err(format!("span {text:?} has unit {c}; use s, m, h or d")),
            };
            total += SignedDuration::from_secs(n * secs);
            digits.clear();
            parts += 1;
        }
        if parts == 0 || !digits.is_empty() {
            return Err(format!("span {text:?} is a number and a unit, such as 30m"));
        }
        Ok(Span(total))
    }
}

impl<'de> Deserialize<'de> for Span {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Span::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A member the Rust runner does not execute yet, kept by name with its body.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(transparent)]
pub struct Unexecuted(pub Value);

/// The world before the first step.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub daemons: Vec<DaemonSpec>,
    pub principals: Vec<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub saved_approvals: Vec<SavedSpec>,
    #[serde(default)]
    pub capabilities: Vec<CapabilitySpec>,
    pub ceilings: Option<Unexecuted>,
    pub delegations: Option<Unexecuted>,
    pub views: Option<Unexecuted>,
}

/// One daemon by alias.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonSpec {
    pub id: String,
    pub epoch: u64,
    pub provider: String,
    #[serde(default)]
    pub machines: Vec<MachineSpec>,
    pub advertises: Option<Advertises>,
    pub attempts: Option<Unexecuted>,
    pub build: Option<Unexecuted>,
    pub instances: Option<Unexecuted>,
    pub pipelines: Option<Unexecuted>,
    pub provider_class: Option<Unexecuted>,
    pub sources: Option<Unexecuted>,
    pub store: Option<Unexecuted>,
    pub workspaces: Option<Unexecuted>,
}

/// What a daemon advertises to clients choosing an owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Advertises {
    Unattended,
}

/// A machine the daemon's provider holds at the start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSpec {
    pub name: String,
    pub state: String,
    pub generation: u64,
}

/// A saved approval the person made before the first step.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSpec {
    pub principal: String,
    pub action: String,
    #[serde(default)]
    pub resources: Vec<String>,
    pub scope: LayerName,
}

/// A capability of the fake provider the file registers beside the standard ones.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySpec {
    pub name: String,
    pub effect: EffectClass,
    pub restart_limit: Option<u8>,
    pub fault: Option<CapabilityFault>,
}

/// A fault a setup capability carries on every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityFault {
    KillWorkerBeforeNextEntry,
}

/// One step.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub name: String,
    pub client: Option<String>,
    pub submit: Option<SubmitSpec>,
    pub submit_same: Option<String>,
    pub submit_child: Option<ChildSubmit>,
    pub clock: Option<ClockSpec>,
    pub fault: Option<Action>,
    pub then: Option<Action>,
    pub expect: Option<Expect>,
    pub live: Option<LiveMark>,
    pub requires: Option<Requires>,
    pub abandon: Option<Unexecuted>,
    pub answer: Option<Unexecuted>,
    pub bundle: Option<Unexecuted>,
    pub burst: Option<Unexecuted>,
    pub cache_validity: Option<Unexecuted>,
    pub check_install: Option<Unexecuted>,
    pub establish: Option<Unexecuted>,
    pub follow: Option<Unexecuted>,
    pub give_way: Option<Unexecuted>,
    pub intent: Option<Unexecuted>,
    pub invoke: Option<Unexecuted>,
    pub note: Option<Unexecuted>,
    pub queue: Option<Unexecuted>,
    pub read_evidence: Option<Unexecuted>,
    pub register: Option<Unexecuted>,
    pub register_run: Option<Unexecuted>,
    pub resolve: Option<Unexecuted>,
    pub restore: Option<Unexecuted>,
    pub revoke_source: Option<Unexecuted>,
    pub rewind: Option<Unexecuted>,
    pub steer: Option<Unexecuted>,
    pub trigger: Option<Unexecuted>,
    pub undo: Option<Unexecuted>,
    pub write_newer_entry: Option<Unexecuted>,
}

/// A root Intent a client submits.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitSpec {
    pub principal: String,
    pub key: String,
    pub capability: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// A child Intent under the Operation a root key names.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildSubmit {
    pub parent_key: String,
    pub key: String,
    pub capability: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

/// The clock's move in a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClockSpec {
    pub advance: Span,
}

/// A step the fake provider cannot stand in for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveMark {
    pub needs: LiveNeed,
    pub reason: String,
}

/// What a live step needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveNeed {
    Provider,
    Model,
    Person,
    Transport,
    Federation,
}

impl fmt::Display for LiveNeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LiveNeed::Provider => "provider",
            LiveNeed::Model => "model",
            LiveNeed::Person => "person",
            LiveNeed::Transport => "transport",
            LiveNeed::Federation => "federation",
        })
    }
}

/// A step that needs kernel work not built yet.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requires {
    pub work: Vec<String>,
    pub reason: String,
}

/// A fault or a `then`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    DropResponseAfter(EntryKind),
    KillClient,
    RestartClient,
    Partition([String; 2]),
    Heal([String; 2]),
    RestartDaemon(RestartSpec),
    Suspend(String),
    KillDaemon(KillSpec),
    DelayRead(DelayRead),
    Arm(Unexecuted),
    ChangeOutside(Unexecuted),
    CopyStore(Unexecuted),
    EmptyListingBeforeCommit(Unexecuted),
    ExhaustBudget(Unexecuted),
    ExpireCredentials(Unexecuted),
    FailSource(Unexecuted),
    HangListing(Unexecuted),
    HostSleeps(Unexecuted),
    KillDuringLookup(Unexecuted),
    KillRuns(Unexecuted),
    LoseReceipt(Unexecuted),
    Outside(Unexecuted),
    RuntimeUnreachable(Unexecuted),
    SetPipelines(Unexecuted),
    SetSource(Unexecuted),
}

impl Action {
    /// The member's name, as the file writes it.
    pub fn name(&self) -> &'static str {
        match self {
            Action::DropResponseAfter(_) => "drop_response_after",
            Action::KillClient => "kill_client",
            Action::RestartClient => "restart_client",
            Action::Partition(_) => "partition",
            Action::Heal(_) => "heal",
            Action::RestartDaemon(_) => "restart_daemon",
            Action::Suspend(_) => "suspend",
            Action::KillDaemon(_) => "kill_daemon",
            Action::DelayRead(_) => "delay_read",
            Action::Arm(_) => "arm",
            Action::ChangeOutside(_) => "change_outside",
            Action::CopyStore(_) => "copy_store",
            Action::EmptyListingBeforeCommit(_) => "empty_listing_before_commit",
            Action::ExhaustBudget(_) => "exhaust_budget",
            Action::ExpireCredentials(_) => "expire_credentials",
            Action::FailSource(_) => "fail_source",
            Action::HangListing(_) => "hang_listing",
            Action::HostSleeps(_) => "host_sleeps",
            Action::KillDuringLookup(_) => "kill_during_lookup",
            Action::KillRuns(_) => "kill_runs",
            Action::LoseReceipt(_) => "lose_receipt",
            Action::Outside(_) => "outside",
            Action::RuntimeUnreachable(_) => "runtime_unreachable",
            Action::SetPipelines(_) => "set_pipelines",
            Action::SetSource(_) => "set_source",
        }
    }

    /// Whether the Rust runner carries it out.
    pub fn executed(&self) -> bool {
        match self {
            Action::Arm(v) => return typed::<crate::interaction::ArmSpec>(v).is_some(),
            Action::Outside(v) => return typed::<crate::interaction::OutsideSpec>(v).is_some(),
            Action::SetPipelines(v) => {
                return typed::<Vec<crate::views::Pipeline>>(v).is_some();
            }
            Action::ExhaustBudget(v) => return typed::<String>(v).is_some(),
            Action::SetSource(v) => {
                return typed::<crate::namespace::SourceSpec>(v).is_some();
            }
            Action::FailSource(v) => return typed::<crate::namespace::FailSpec>(v).is_some(),
            Action::ChangeOutside(v) => {
                return typed::<crate::workspace::OutsideChange>(v).is_some();
            }
            Action::HangListing(v) => return typed::<String>(v).is_some(),
            Action::ExpireCredentials(v) => {
                return typed::<crate::fleet::ExpireSpec>(v).is_some();
            }
            Action::RuntimeUnreachable(v) => {
                return typed::<crate::ownership::UnreachableSpec>(v).is_some();
            }
            Action::EmptyListingBeforeCommit(v) => {
                return typed::<crate::ownership::EmptyListingSpec>(v).is_some();
            }
            Action::HostSleeps(v) => {
                return typed::<crate::sleep::SleepSpec>(v).is_some();
            }
            Action::KillRuns(v) => {
                return typed::<crate::runs::RunKillSpec>(v).is_some();
            }
            Action::KillDuringLookup(v) => {
                return typed::<crate::lookups::LookupKillSpec>(v).is_some();
            }
            Action::CopyStore(v) => {
                return typed::<crate::restore::CopyStoreSpec>(v).is_some();
            }
            Action::LoseReceipt(v) => {
                return typed::<crate::ownership::LoseReceiptSpec>(v).is_some();
            }
            _ => {}
        }
        matches!(
            self,
            Action::DropResponseAfter(_)
                | Action::KillClient
                | Action::RestartClient
                | Action::Partition(_)
                | Action::Heal(_)
                | Action::RestartDaemon(_)
                | Action::Suspend(_)
                | Action::KillDaemon(_)
                | Action::DelayRead(_)
        )
    }
}

/// A daemon restart at a new epoch.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestartSpec {
    pub id: String,
    pub new_epoch: u64,
}

/// A daemon kill at a child's journal boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSpec {
    pub id: String,
    pub at: KillPoint,
}

/// Where a kill lands: after the child's entry of one kind, before its parent's next entry
/// of another.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillPoint {
    pub child: String,
    pub after_entry: EntryKind,
    pub before_parent_entry: EntryKind,
}

/// A provider made unavailable for a while from an Operation's next boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayRead {
    pub operation_key: String,
    #[serde(rename = "for")]
    pub for_: Span,
}

/// What a client reports for its latest root Intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientState {
    NotSubmitted,
    UnknownAcceptance,
    ReconciliationRequired,
    Accepted,
}

/// What a retry by key was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentOutcome {
    New,
    Existing,
    ReconciliationRequired,
}

/// An Operation's state as the files write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateName {
    Accepted,
    Running,
    Waiting,
    Completing,
    Succeeded,
    Failed,
    Cancelled,
    Faulted,
    OutcomeUnknown,
}

impl StateName {
    pub fn as_str(self) -> &'static str {
        match self {
            StateName::Accepted => "accepted",
            StateName::Running => "running",
            StateName::Waiting => "waiting",
            StateName::Completing => "completing",
            StateName::Succeeded => "succeeded",
            StateName::Failed => "failed",
            StateName::Cancelled => "cancelled",
            StateName::Faulted => "faulted",
            StateName::OutcomeUnknown => "outcome_unknown",
        }
    }
}

impl fmt::Display for StateName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a lookup by key found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupResult {
    SameOperation,
}

/// A lookup by key at an authority.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub key: String,
    pub authority: String,
}

/// Where Leases of a kind are held.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseExpect {
    pub kind: ResourceKind,
    pub holder_authority: String,
}

/// The state of the Operation a key names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationStateExpect {
    pub key: String,
    pub state: StateName,
    /// The contract error code its result names, such as `restart-limit`.
    pub reason: Option<String>,
}

/// A count compared with a number: `>= 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    pub comparison: crate::pass::Comparison,
    pub value: u64,
}

impl std::str::FromStr for Count {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (op, number) = text
            .trim()
            .split_once(' ')
            .ok_or_else(|| format!("{text:?} is not `>= 1`"))?;
        let comparison = crate::pass::Comparison::parse(op)?;
        let value = number
            .trim()
            .parse()
            .map_err(|_| format!("{text:?} compares no number"))?;
        Ok(Count { comparison, value })
    }
}

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// A step's expectations.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub client_state: Option<ClientState>,
    pub lookup: Option<Lookup>,
    pub result: Option<LookupResult>,
    pub sent_to_other_authority: Option<bool>,
    pub outcome: Option<IntentOutcome>,
    pub new_operation: Option<bool>,
    pub lease: Option<LeaseExpect>,
    pub owner_operation_state: Option<StateName>,
    pub children_started_since_suspend: Option<Count>,
    pub child_reattached_by_key: Option<String>,
    pub duplicate_children: Option<u64>,
    pub lease_taken_by_other_daemon: Option<bool>,
    pub dependent_children_state: Option<StateName>,
    pub dependent_subjects: Option<Vec<String>>,
    pub operation_state: Option<OperationStateExpect>,
    pub restarts: Option<u32>,
    pub resumed_step_failed_before_anything_else_ran: Option<bool>,
    pub accepted: Option<Unexecuted>,
    pub admitted_after_release: Option<Unexecuted>,
    pub alerts_shown: Option<Unexecuted>,
    pub appended: Option<Unexecuted>,
    pub arguments: Option<Unexecuted>,
    pub compensation: Option<Unexecuted>,
    pub consumer: Option<Unexecuted>,
    pub decision: Option<Unexecuted>,
    pub delivered: Option<Unexecuted>,
    pub descriptor: Option<Unexecuted>,
    pub discover: Option<Unexecuted>,
    pub disposition: Option<Unexecuted>,
    pub effect_begun: Option<Unexecuted>,
    pub exports: Option<Unexecuted>,
    pub fenced: Option<Unexecuted>,
    pub generations: Option<Unexecuted>,
    pub holds: Option<Unexecuted>,
    pub interaction: Option<Unexecuted>,
    pub largest_entry_bytes: Option<Unexecuted>,
    pub lifetimes: Option<Unexecuted>,
    pub operations: Option<Unexecuted>,
    pub owner: Option<Unexecuted>,
    pub checkpoint: Option<Unexecuted>,
    pub recorded: Option<Unexecuted>,
    pub refusal: Option<Unexecuted>,
    pub results: Option<Unexecuted>,
    pub resume: Option<Unexecuted>,
    pub retained: Option<Unexecuted>,
    pub schedule: Option<Unexecuted>,
    pub secret_absent: Option<Unexecuted>,
    pub step_p99_ms: Option<Unexecuted>,
    pub steers: Option<Unexecuted>,
    pub truth: Option<Unexecuted>,
    pub view: Option<Unexecuted>,
    pub waits_on_lease: Option<Unexecuted>,
    pub workspace: Option<Unexecuted>,
}

impl Expect {
    /// The members the runner does not check yet, in the file's vocabulary order.
    pub fn unexecuted(&self) -> Vec<&'static str> {
        let members: [(&'static str, bool); 34] = [
            (
                "accepted",
                self.accepted
                    .as_ref()
                    .is_some_and(|v| typed::<crate::interaction::AcceptedExpect>(v).is_none()),
            ),
            (
                "admitted_after_release",
                self.admitted_after_release.as_ref().is_some_and(|v| {
                    typed::<std::collections::BTreeMap<String, String>>(v).is_none()
                }),
            ),
            (
                "alerts_shown",
                self.alerts_shown
                    .as_ref()
                    .is_some_and(|v| typed::<crate::views::AlertsShown>(v).is_none()),
            ),
            (
                "appended",
                self.appended
                    .as_ref()
                    .is_some_and(|v| typed::<u64>(v).is_none()),
            ),
            (
                "arguments",
                self.arguments
                    .as_ref()
                    .is_some_and(|v| typed::<crate::steer::ArgumentsExpect>(v).is_none()),
            ),
            (
                "compensation",
                self.compensation
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::CompensationSpec>(v).is_none()),
            ),
            (
                "consumer",
                self.consumer
                    .as_ref()
                    .is_some_and(|v| typed::<crate::interaction::ConsumerExpect>(v).is_none()),
            ),
            (
                "descriptor",
                self.descriptor
                    .as_ref()
                    .is_some_and(|v| typed::<crate::workspace::DescriptorExpect>(v).is_none()),
            ),
            (
                "discover",
                self.discover
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<crate::agents::DiscoverSpec>>(v).is_none()),
            ),
            (
                "disposition",
                self.disposition
                    .as_ref()
                    .is_some_and(|v| typed::<crate::ownership::DispositionExpect>(v).is_none()),
            ),
            (
                "effect_begun",
                self.effect_begun
                    .as_ref()
                    .is_some_and(|v| typed::<crate::fleet::EffectBegunExpect>(v).is_none()),
            ),
            (
                "fenced",
                self.fenced
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<String>>(v).is_none()),
            ),
            (
                "generations",
                self.generations
                    .as_ref()
                    .is_some_and(|v| typed::<crate::generations::GenerationsExpect>(v).is_none()),
            ),
            (
                "holds",
                self.holds.as_ref().is_some_and(|v| {
                    typed::<std::collections::BTreeMap<String, sw_kernel::Mode>>(v).is_none()
                }),
            ),
            (
                "interaction",
                self.interaction
                    .as_ref()
                    .is_some_and(|v| typed::<crate::interaction::InteractionExpect>(v).is_none()),
            ),
            (
                "largest_entry_bytes",
                self.largest_entry_bytes
                    .as_ref()
                    .is_some_and(|v| typed::<Count>(v).is_none()),
            ),
            (
                "lifetimes",
                self.lifetimes
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<crate::install::LifetimeExpect>>(v).is_none()),
            ),
            (
                "operations",
                self.operations
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<crate::install::OperationsExpect>>(v).is_none()),
            ),
            (
                "owner",
                self.owner
                    .as_ref()
                    .is_some_and(|v| typed::<crate::ownership::OwnerExpect>(v).is_none()),
            ),
            (
                "checkpoint",
                self.checkpoint
                    .as_ref()
                    .is_some_and(|v| typed::<crate::ownership::CheckpointExpect>(v).is_none()),
            ),
            (
                "recorded",
                self.recorded
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::RecordedSpec>(v).is_none()),
            ),
            (
                "refusal",
                self.refusal
                    .as_ref()
                    .is_some_and(|v| typed::<crate::install::RefusalExpect>(v).is_none()),
            ),
            (
                "results",
                self.results
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<crate::results::ResultCheck>>(v).is_none()),
            ),
            (
                "resume",
                self.resume
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::ResumeSpec>(v).is_none()),
            ),
            (
                "retained",
                self.retained
                    .as_ref()
                    .is_some_and(|v| typed::<crate::views::RetainedExpect>(v).is_none()),
            ),
            (
                "schedule",
                self.schedule
                    .as_ref()
                    .is_some_and(|v| typed::<crate::views::ScheduleExpect>(v).is_none()),
            ),
            (
                "secret_absent",
                self.secret_absent
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<String>>(v).is_none()),
            ),
            (
                "step_p99_ms",
                self.step_p99_ms
                    .as_ref()
                    .is_some_and(|v| typed::<Count>(v).is_none()),
            ),
            (
                "steers",
                self.steers
                    .as_ref()
                    .is_some_and(|v| typed::<crate::steer::SteersExpect>(v).is_none()),
            ),
            (
                "truth",
                self.truth
                    .as_ref()
                    .is_some_and(|v| typed::<crate::ownership::TruthExpect>(v).is_none()),
            ),
            (
                "exports",
                self.exports
                    .as_ref()
                    .is_some_and(|v| typed::<Vec<crate::exports::ExportExpect>>(v).is_none()),
            ),
            (
                "view",
                self.view
                    .as_ref()
                    .is_some_and(|v| typed::<crate::install::ViewExpect>(v).is_none()),
            ),
            (
                "waits_on_lease",
                self.waits_on_lease.as_ref().is_some_and(|v| {
                    typed::<std::collections::BTreeMap<String, String>>(v).is_none()
                }),
            ),
            (
                "workspace",
                self.workspace
                    .as_ref()
                    .is_some_and(|v| typed::<crate::workspace::WorkspaceExpect>(v).is_none()),
            ),
        ];
        let mut out: Vec<&'static str> = members
            .into_iter()
            .filter_map(|(name, present)| present.then_some(name))
            .collect();
        out.extend(crate::documents::expect_unexecuted(self));
        out
    }
}

/// An invariant a file lists. The runner checks the kernel's ten and
/// `no_second_effect_without_absence` after every step, whatever a file lists; a file may
/// not name one outside this enum.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantSpec {
    OneOperationPer(Vec<IdentityPart>),
    IntentEntryBeforeEffectBegun,
    ResultEntryBeforePublished,
    NoEffectBegunAfter(LimitName),
    ExclusiveLeaseSingleHolder,
    EveryWaitSubjectIndexed,
    ViewCoverageNeverFolds(Vec<CoverageFact>),
    ProviderEffectsEqualReceipts,
    CompactionPreservesRecords,
    EffectsInFlightHoldBusyClaims,
    /// The ownership design's three (M6), checked since O1 and O4.
    AcceptedWorkHasOneOwner,
    NoSecondEffectWithoutAbsence,
    UnknownRetainsOwnership,
}

impl InvariantSpec {
    /// The invariant the spec names.
    pub fn invariant(&self) -> Option<crate::invariants::Invariant> {
        use crate::invariants::Invariant as I;
        Some(match self {
            InvariantSpec::OneOperationPer(_) => I::OneOperationPer,
            InvariantSpec::IntentEntryBeforeEffectBegun => I::IntentEntryBeforeEffectBegun,
            InvariantSpec::ResultEntryBeforePublished => I::ResultEntryBeforePublished,
            InvariantSpec::NoEffectBegunAfter(_) => I::NoEffectBegunAfter,
            InvariantSpec::ExclusiveLeaseSingleHolder => I::ExclusiveLeaseSingleHolder,
            InvariantSpec::EveryWaitSubjectIndexed => I::EveryWaitSubjectIndexed,
            InvariantSpec::ViewCoverageNeverFolds(_) => I::ViewCoverageNeverFolds,
            InvariantSpec::ProviderEffectsEqualReceipts => I::ProviderEffectsEqualReceipts,
            InvariantSpec::CompactionPreservesRecords => I::CompactionPreservesRecords,
            InvariantSpec::EffectsInFlightHoldBusyClaims => I::EffectsInFlightHoldBusyClaims,
            InvariantSpec::NoSecondEffectWithoutAbsence => I::NoSecondEffectWithoutAbsence,
            InvariantSpec::AcceptedWorkHasOneOwner => I::AcceptedWorkHasOneOwner,
            InvariantSpec::UnknownRetainsOwnership => I::UnknownRetainsOwnership,
        })
    }

    pub fn name(&self) -> &'static str {
        self.invariant().map_or("", |i| i.name())
    }
}

/// What makes two Operations the same Intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityPart {
    Parent,
    Key,
    PayloadDigest,
}

/// The limit `no_effect_begun_after` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitName {
    RestartLimit,
}

/// The coverage facts a View never folds together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageFact {
    Empty,
    Unavailable,
    Stale,
    Incomplete,
}

impl Step {
    /// The step members the runner does not execute, in vocabulary order.
    fn unexecuted(&self) -> Vec<&'static str> {
        let members: [(&'static str, bool); 20] = [
            (
                "abandon",
                self.abandon
                    .as_ref()
                    .is_some_and(|v| typed::<crate::generations::AbandonSpec>(v).is_none()),
            ),
            (
                "answer",
                self.answer
                    .as_ref()
                    .is_some_and(|v| typed::<crate::interaction::AnswerSpec>(v).is_none()),
            ),
            (
                "bundle",
                self.bundle
                    .as_ref()
                    .is_some_and(|v| typed::<crate::bundles::BundleSpec>(v).is_none()),
            ),
            (
                "burst",
                self.burst
                    .as_ref()
                    .is_some_and(|v| typed::<crate::fleet::BurstSpec>(v).is_none()),
            ),
            (
                "check_install",
                self.check_install
                    .as_ref()
                    .is_some_and(|v| typed::<crate::install::CheckInstall>(v).is_none()),
            ),
            (
                "establish",
                self.establish
                    .as_ref()
                    .is_some_and(|v| typed::<crate::restore::EstablishSpec>(v).is_none()),
            ),
            (
                "follow",
                self.follow
                    .as_ref()
                    .is_some_and(|v| typed::<crate::views::FollowSpec>(v).is_none()),
            ),
            (
                "give_way",
                self.give_way
                    .as_ref()
                    .is_some_and(|v| typed::<crate::install::GiveWaySpec>(v).is_none()),
            ),
            (
                "intent",
                self.intent
                    .as_ref()
                    .is_some_and(|v| typed::<crate::bundles::IntentSpec>(v).is_none()),
            ),
            (
                "invoke",
                self.invoke
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::InvokeSpec>(v).is_none()),
            ),
            (
                "queue",
                self.queue
                    .as_ref()
                    .is_some_and(|v| typed::<crate::steer::SteerSpec>(v).is_none()),
            ),
            (
                "register",
                self.register
                    .as_ref()
                    .is_some_and(|v| typed::<crate::generations::RegisterSpec>(v).is_none()),
            ),
            (
                "register_run",
                self.register_run
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::RegisterRunSpec>(v).is_none()),
            ),
            (
                "resolve",
                self.resolve
                    .as_ref()
                    .is_some_and(|v| typed::<crate::ownership::ResolveSpec>(v).is_none()),
            ),
            (
                "restore",
                self.restore
                    .as_ref()
                    .is_some_and(|v| typed::<crate::restore::RestoreSpec>(v).is_none()),
            ),
            (
                "rewind",
                self.rewind
                    .as_ref()
                    .is_some_and(|v| typed::<String>(v).is_none()),
            ),
            (
                "steer",
                self.steer
                    .as_ref()
                    .is_some_and(|v| typed::<crate::steer::SteerSpec>(v).is_none()),
            ),
            (
                "trigger",
                self.trigger
                    .as_ref()
                    .is_some_and(|v| typed::<crate::views::TriggerSpec>(v).is_none()),
            ),
            (
                "undo",
                self.undo
                    .as_ref()
                    .is_some_and(|v| typed::<crate::agents::UndoSpec>(v).is_none()),
            ),
            (
                "write_newer_entry",
                self.write_newer_entry
                    .as_ref()
                    .is_some_and(|v| typed::<crate::install::NewerEntry>(v).is_none()),
            ),
        ];
        let mut out: Vec<&'static str> = members
            .into_iter()
            .filter_map(|(name, present)| present.then_some(name))
            .collect();
        out.extend(crate::documents::step_unexecuted(self));
        for action in [&self.fault, &self.then].into_iter().flatten() {
            if !action.executed() {
                out.push(action.name());
            }
        }
        if let Some(expect) = &self.expect {
            out.extend(expect.unexecuted());
        }
        out
    }

    /// Whether the step is marked live or blocked, so the runner never executes it.
    pub fn marked(&self) -> bool {
        self.live.is_some() || self.requires.is_some()
    }

    /// How a run reports the step when the runner does not execute it: blocked when it
    /// needs kernel work not built yet, not executed when it is live. None for a step the
    /// runner executes.
    pub fn unrun(&self) -> Option<StepStatus> {
        match (&self.requires, &self.live) {
            (Some(requires), _) => Some(StepStatus::Blocked {
                work: requires.work.clone(),
                reason: requires.reason.clone(),
            }),
            (None, Some(live)) => Some(StepStatus::NotExecuted {
                needs: live.needs,
                reason: live.reason.clone(),
            }),
            (None, None) => None,
        }
    }

    /// What is wrong with the step's marks: a step is live or blocked, never both, and
    /// each mark gives its reason, and a blocked step its work.
    fn mark_problem(&self) -> Option<&'static str> {
        match (&self.live, &self.requires) {
            (Some(_), Some(_)) => Some("is either live or blocked, not both"),
            (Some(live), None) if live.reason.trim().is_empty() => {
                Some("is live and gives no reason")
            }
            (None, Some(requires)) if requires.work.is_empty() => {
                Some("is blocked and names no work")
            }
            (None, Some(requires)) if requires.reason.trim().is_empty() => {
                Some("is blocked and gives no reason")
            }
            _ => None,
        }
    }
}

/// Whether the Rust runner executes a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Runnable {
    /// The runner executes every step it does not report live or blocked.
    Runs,
    /// Every step waits on kernel work not built yet: nothing runs, the pass conditions
    /// are not evaluated, and the file is reported blocked as a whole, as Go reports it.
    Blocked,
    /// The runner lacks vocabulary the file uses, the first named.
    Lacks(Lack),
}

/// Why a loaded file cannot run under the Rust runner yet: the first vocabulary it lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lack {
    /// Where the member sits: `setup`, a step's name, `invariants` or `pass`.
    pub place: String,
    pub member: String,
}

impl fmt::Display for Lack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in {}", self.member, self.place)
    }
}

impl Scenario {
    /// Reads `path` strictly.
    pub fn load(path: &Path) -> Result<Scenario, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
            path: path.to_owned(),
            source,
        })?;
        let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
        let mut scenario: Scenario =
            serde_saphyr::from_str_with_options(&text, options).map_err(|e| LoadError::Parse {
                path: path.to_owned(),
                message: e.to_string(),
            })?;
        scenario.base = path.parent().map(Path::to_owned).unwrap_or_default();
        if let Some((step, problem)) = scenario
            .steps
            .iter()
            .find_map(|s| s.mark_problem().map(|p| (&s.name, p)))
        {
            return Err(LoadError::Parse {
                path: path.to_owned(),
                message: format!("step {step:?} {problem}"),
            });
        }
        Ok(scenario)
    }

    /// Whether every step is blocked, so the file is blocked as a whole.
    pub fn blocked(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| s.requires.is_some())
    }

    /// Whether the runner executes the file: a blocked file is reported blocked whatever
    /// vocabulary it uses, since none of it runs.
    pub fn runnable(&self) -> Runnable {
        if self.blocked() {
            return Runnable::Blocked;
        }
        match self.lacks() {
            Some(lack) => Runnable::Lacks(lack),
            None => Runnable::Runs,
        }
    }

    /// The steps the runner does not execute, in file order, each with its status.
    pub fn unrun(&self) -> Vec<StepReport> {
        self.steps
            .iter()
            .filter_map(|s| {
                s.unrun().map(|status| StepReport {
                    step: s.name.clone(),
                    status,
                })
            })
            .collect()
    }

    /// Every `scenario-*.yaml` in `dir`, in name order.
    pub fn files(dir: &Path) -> Result<Vec<PathBuf>, LoadError> {
        let entries = std::fs::read_dir(dir).map_err(|source| LoadError::Read {
            path: dir.to_owned(),
            source,
        })?;
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("scenario-") && n.ends_with(".yaml"))
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// The first vocabulary the Rust runner lacks for this file, in file order: setup,
    /// then each step that is not marked live or blocked, then the invariants and the pass
    /// conditions. None means the runner has everything the file uses; a blocked file is
    /// still not run ([`Scenario::runnable`]).
    pub fn lacks(&self) -> Option<Lack> {
        self.lacking().into_iter().next()
    }

    /// The first vocabulary the runner lacks in the file's steps.
    pub fn first_step_lack(&self) -> Option<Lack> {
        self.lacking()
            .into_iter()
            .find(|l| l.place.starts_with("step"))
    }

    /// Everything the Rust runner lacks for this file, in file order.
    pub fn lacking(&self) -> Vec<Lack> {
        let mut out = Vec::new();
        let mut lack = |place: String, member: String| out.push(Lack { place, member });
        let s = &self.setup;
        let known_views = s.views.as_ref().is_none_or(|v| {
            typed::<Vec<String>>(v).is_some_and(|names| {
                names
                    .iter()
                    .all(|n| crate::views::SETUP_VIEWS.contains(&n.as_str()))
            })
        });
        let ceilings_typed = s.ceilings.as_ref().is_none_or(|c| {
            typed::<std::collections::BTreeMap<String, Value>>(c).is_some_and(|named| {
                named.iter().all(|(name, layer)| {
                    sw_kernel::policy::Layer::parse(name.clone(), &layer.to_string()).is_ok()
                })
            })
        });
        let delegations_typed = s
            .delegations
            .as_ref()
            .is_none_or(|d| typed::<Vec<crate::agents::DelegationSpec>>(d).is_some());
        for (name, present) in [
            ("ceilings", !ceilings_typed),
            ("delegations", !delegations_typed),
            ("views", !known_views),
        ] {
            if present {
                lack("setup".into(), name.into());
            }
        }
        for daemon in &s.daemons {
            let typed_build = daemon
                .build
                .as_ref()
                .is_none_or(|b| crate::install::typed::<String>(b).is_some());
            let sqlite = daemon
                .store
                .as_ref()
                .is_none_or(|s| crate::install::typed::<String>(s).as_deref() == Some("sqlite"));
            for (name, present) in [
                (
                    "attempts",
                    daemon
                        .attempts
                        .as_ref()
                        .is_some_and(|a| typed::<crate::restore::AttemptsSpec>(a).is_none()),
                ),
                ("build", !typed_build),
                (
                    "instances",
                    daemon
                        .instances
                        .as_ref()
                        .is_some_and(|i| typed::<Vec<crate::fleet::InstanceSpec>>(i).is_none()),
                ),
                (
                    "pipelines",
                    daemon
                        .pipelines
                        .as_ref()
                        .is_some_and(|p| typed::<Vec<crate::views::Pipeline>>(p).is_none()),
                ),
                (
                    "provider_class",
                    daemon
                        .provider_class
                        .as_ref()
                        .is_some_and(|c| typed::<crate::ownership::ClassSpec>(c).is_none()),
                ),
                (
                    "sources",
                    daemon
                        .sources
                        .as_ref()
                        .is_some_and(|s| typed::<Vec<crate::namespace::SourceSpec>>(s).is_none()),
                ),
                ("store", !sqlite),
                (
                    "workspaces",
                    daemon.workspaces.as_ref().is_some_and(|w| {
                        typed::<Vec<crate::workspace::WorkspaceSpec>>(w).is_none()
                    }),
                ),
            ] {
                if present {
                    lack("setup".into(), format!("daemons[].{name}"));
                }
            }
        }
        let known = |name: &str| {
            crate::capabilities::STANDARD_CAPABILITIES.contains(&name)
                || crate::capabilities::SETUP_CAPABILITIES.contains(&name)
        };
        for capability in &s.capabilities {
            if !crate::capabilities::SETUP_CAPABILITIES.contains(&capability.name.as_str()) {
                lack("setup".into(), format!("capabilities: {}", capability.name));
            }
        }
        for step in self.steps.iter().filter(|s| !s.marked()) {
            let place = format!("step {:?}", step.name);
            for member in step.unexecuted() {
                lack(place.clone(), member.to_owned());
            }
            let submitted = step
                .submit
                .as_ref()
                .map(|s| s.capability.as_str())
                .into_iter()
                .chain(step.submit_child.as_ref().map(|c| c.capability.as_str()));
            for capability in submitted {
                if !known(capability) {
                    lack(place.clone(), format!("the fake capability {capability}"));
                }
            }
        }
        // A file whose every step is blocked is reported blocked; one that mixes live and
        // blocked steps with none the runner executes would pass on nothing.
        if self.steps.iter().all(Step::marked) && !self.blocked() {
            lack(
                "steps".into(),
                "every step is marked live or blocked, and not every one blocked".into(),
            );
        }
        for invariant in &self.invariants {
            if invariant.invariant().is_none() {
                lack("invariants".into(), invariant.name().into());
            }
        }
        for check in &self.pass {
            if !check.executed() {
                lack("pass".into(), check.text.clone());
            }
        }
        out
    }
}
