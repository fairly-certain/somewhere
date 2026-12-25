//! The four consumer traits (core-and-federation.md, "Compute as instances of the nouns"):
//! there is no universal provider, and an instance serves the traits it implements. Every
//! call returns the kernel's boxed future, so the driver polls it on its runtime and the
//! scenario world on its manual clock, and a dropped future is a cancellation.
//!
//! A write takes an [`OperationContext`] with the kernel's attempt identity and its
//! [`AttemptKey`]: the same attempt asked again finds the work it already has. The reconcile
//! read of an attempt takes a [`LookupContext`], which has no deadline, and the request the
//! write took, and answers the kernel's typed [`Disposition`].

use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use sw_kernel_types::{
    Attempt, CapabilityName, CoverageStatus, DaemonIdentity, Disposition, EffectCall, EffectFuture,
    Receipt,
};

use crate::error::{ProviderError, ProviderRefusal, reason};
use crate::identity::{
    Action, InstanceId, LifecycleAction, MachineState, ReapAction, Resource, ResourceGeneration,
    ResourceId, Spec, Standing,
};
use crate::run::{RunReply, RunRequest};

/// The key a kind labels an attempt's work with: 32 lowercase hexadecimal digits of the
/// SHA-256 of the attempt's Operation and restart count. It is the same for every call of one
/// attempt and on every daemon. The fence is not part of it, because a fenced worker is the
/// same attempt. The contract derives it, so no kind invents its own, and a kind that moves
/// out of the daemon finds the work it labelled before.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptKey(String);

impl AttemptKey {
    /// The prefix the digest is taken under. It names no kind.
    const DOMAIN: &'static str = "forge-attempt";

    /// The key of `attempt`.
    pub fn of(attempt: &Attempt) -> Self {
        let digest = Sha256::digest(format!(
            "{}:{}:{}",
            Self::DOMAIN,
            attempt.operation,
            attempt.restart.get()
        ));
        Self(digest[..16].iter().map(|b| format!("{b:02x}")).collect())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AttemptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a write carries about the Operation it runs under: its attempt identity and key, the
/// daemon it runs for, the capability and the deadline. Never an HTTP or terminal object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationContext {
    pub attempt: Attempt,
    /// The attempt's key, which [`OperationContext::new`] derives from `attempt`.
    pub key: AttemptKey,
    /// The daemon the write runs for (F58). A kind that fences by owner labels what it makes
    /// with it and refuses a write to what another daemon owns.
    pub daemon: DaemonIdentity,
    /// For the kind's own logs only.
    pub capability: CapabilityName,
    /// When the driver gives up on the call. A provider that waits on something it does
    /// not control ends the call at this instant with its outcome stated.
    pub deadline: Option<Timestamp>,
}

impl OperationContext {
    /// The context of a write under `attempt`, with the attempt's key.
    pub fn new(
        attempt: Attempt,
        daemon: DaemonIdentity,
        capability: CapabilityName,
        deadline: Option<Timestamp>,
    ) -> Self {
        Self {
            key: AttemptKey::of(&attempt),
            attempt,
            daemon,
            capability,
            deadline,
        }
    }

    /// The context of the effect the kernel handed its driver.
    ///
    /// Keeps the caller's explicit deadline separate from the live driver [`AttemptBudget`] so
    /// host-sleep shifts (`ClockGap::Slept`) and driver-clock frames are never frozen into a
    /// stale timestamp.
    pub fn of(call: &EffectCall<'_>, deadline: Option<Timestamp>) -> Self {
        Self::new(
            *call.attempt,
            call.daemon.clone(),
            call.capability.clone(),
            deadline,
        )
    }

    /// The context of a read served outside any Operation, such as a stateless workspace
    /// read: `id` names the call for the kind's logs, and its fence is 0, which no Lease
    /// ever presents, so nothing can mistake it for a writer's attempt.
    pub fn unleased(
        id: sw_kernel_types::OperationId,
        daemon: DaemonIdentity,
        capability: CapabilityName,
        deadline: Option<Timestamp>,
    ) -> Self {
        let attempt = Attempt {
            operation: id,
            restart: sw_kernel_types::RestartCount::ZERO,
            fence: serde_json::from_value(Value::from(0_u64)).expect("a fence reads from a number"),
        };
        Self::new(attempt, daemon, capability, deadline)
    }

    /// The lookup of this write's attempt. It carries no deadline: the write's has often
    /// passed by the time its outcome is looked up (F146).
    pub fn lookup(&self) -> LookupContext {
        LookupContext {
            attempt: self.attempt,
            key: self.key.clone(),
            daemon: self.daemon.clone(),
            capability: self.capability.clone(),
        }
    }
}

/// What a lookup carries: the attempt it asks about, its key, the daemon and the capability,
/// and no deadline. A lookup is a new read after the effect, bounded by the kind's own read
/// timeout, so a lookup bounded by the effect's deadline (F146) cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupContext {
    pub attempt: Attempt,
    /// The attempt's key, which [`LookupContext::new`] derives from `attempt`.
    pub key: AttemptKey,
    pub daemon: DaemonIdentity,
    /// For the kind's own logs only.
    pub capability: CapabilityName,
}

impl LookupContext {
    /// The lookup of `attempt`, with the attempt's key.
    pub fn new(attempt: Attempt, daemon: DaemonIdentity, capability: CapabilityName) -> Self {
        Self {
            key: AttemptKey::of(&attempt),
            attempt,
            daemon,
            capability,
        }
    }

    /// The lookup of the effect the kernel asks its handler about.
    pub fn of(call: &EffectCall<'_>) -> Self {
        Self::new(*call.attempt, call.daemon.clone(), call.capability.clone())
    }
}

/// Which resources a read names; every resource when empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryQuery {
    pub names: Vec<String>,
    /// Optional entity tag from a previous [`InventoryPage::etag`] for conditional reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
}

/// What one coverage line of a read is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageScope {
    /// The whole listing.
    Inventory,
    /// One resource, by name.
    Resource(String),
}

/// One part of a read, in the kernel's coverage vocabulary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageCoverage {
    pub scope: CoverageScope,
    pub status: CoverageStatus,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One read of an inventory: the resources it got and its coverage. A read that failed for
/// one resource keeps the others and names the failure; neither a partial nor a failed read
/// is ever an empty, complete one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryPage {
    pub resources: Vec<Resource>,
    pub coverage: Vec<PageCoverage>,
    /// Optional entity tag representing this inventory snapshot for conditional reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// True when the provider confirmed nothing changed since `if_none_match` (304 Not Modified).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_modified: bool,
}

impl InventoryPage {
    /// Whether every part of the read was checked and finished. A page with no coverage is
    /// never complete.
    pub fn complete(&self) -> bool {
        !self.coverage.is_empty()
            && self
                .coverage
                .iter()
                .all(|c| c.status == CoverageStatus::Checked && c.complete)
    }

    pub fn find(&self, name: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.name == name)
    }

    /// Where `name` stands on the page: listed in its state, or unlisted. Only a complete
    /// page proves a machine unlisted, so a caller reads [`InventoryPage::complete`] first.
    pub fn standing(&self, name: &str) -> Standing {
        self.find(name)
            .map_or(Standing::Unlisted, |r| Standing::Listed(r.state.clone()))
    }
}

/// The eight verbs a provider kind serves (provider-kinds.md, "The eight verbs"). Each names
/// the states it may start from ([`Verb::admits`]), and anything else is refused before any
/// effect ([`Verb::admit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verb {
    Inventory,
    Allocate,
    Start,
    Stop,
    Run,
    Capture,
    Restore,
    Delete,
}

impl Verb {
    /// Whether the verb may start from `standing`.
    ///
    /// - Allocate and restore make a machine, so they start from an unlisted name. K1 serves
    ///   a restore into a new machine only: every kind refuses a restore in place.
    /// - Start and stop converge, so each also admits the state it leads to and changes
    ///   nothing there, as its lookup reads that state as done.
    /// - Capture starts from a stopped machine, and run from a running one.
    /// - Delete starts from a stopped or broken machine. A running one is the family's to
    ///   stop first, when the caller asked for force.
    /// - A paused or moving machine admits no write.
    pub fn admits(self, standing: &Standing) -> bool {
        use MachineState as S;
        matches!(
            (self, standing),
            (Verb::Inventory, _)
                | (Verb::Allocate | Verb::Restore, Standing::Unlisted)
                | (
                    Verb::Start | Verb::Stop,
                    Standing::Listed(S::Stopped | S::Running)
                )
                | (Verb::Capture, Standing::Listed(S::Stopped))
                | (Verb::Run, Standing::Listed(S::Running))
                | (
                    Verb::Delete,
                    Standing::Listed(S::Stopped | S::Broken { .. })
                )
        )
    }

    /// The action refusals and faults name for the verb.
    pub fn action(self) -> Action {
        match self {
            Verb::Inventory => Action::INVENTORY,
            Verb::Allocate => Action::CREATE,
            Verb::Start => Action::START,
            Verb::Stop => Action::STOP,
            Verb::Run => Action::EXEC,
            Verb::Capture => Action::CHECKPOINT,
            Verb::Restore => Action::RESTORE,
            Verb::Delete => Action::DELETE,
        }
    }

    /// The states the verb starts from, as a refusal's constraint names them.
    pub fn starts_from(self) -> &'static str {
        match self {
            Verb::Inventory => "inventory: any machine",
            Verb::Allocate => "create: a name the instance does not list",
            Verb::Restore => "restore: into a name the instance does not list",
            Verb::Start => "start: a stopped or running machine",
            Verb::Stop => "stop: a running or stopped machine",
            Verb::Capture => "capture: a stopped machine",
            Verb::Run => "run: a running machine",
            Verb::Delete => "delete: a stopped or broken machine",
        }
    }

    /// Admits `standing` for the machine `resource`, or refuses before any effect, naming its
    /// state: `SW_PROVIDER_TARGET_ABSENT` for a machine the verb needs and the instance
    /// does not list, `SW_PROVIDER_RESOURCE_EXISTS` for a name a create or a restore finds
    /// listed, and `SW_PROVIDER_ACTION_UNSUPPORTED` for a state the verb does not start
    /// from.
    pub fn admit(self, resource: &str, standing: &Standing) -> Result<(), ProviderRefusal> {
        if self.admits(standing) {
            return Ok(());
        }
        let (reason, message) = match (self, standing) {
            (_, Standing::Unlisted) => (
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("the instance lists no machine {resource}"),
            ),
            (Verb::Allocate | Verb::Restore, Standing::Listed(state)) => (
                reason::SW_PROVIDER_RESOURCE_EXISTS,
                format!("{resource} is already listed, {state}"),
            ),
            (_, Standing::Listed(state)) => (
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "{resource} is {state}, and a {} starts from {}",
                    self.action(),
                    self.starts_from()
                        .split_once(": ")
                        .map_or("", |(_, states)| states)
                ),
            ),
        };
        Err(ProviderRefusal::new(reason, message)
            .action(self.action())
            .resource(resource)
            .constraint(self.starts_from()))
    }
}

/// Lists an instance's resources with their identities. A repeatable read.
pub trait Inventory: Send + Sync {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>>;
}

/// What an allocation asks for: a resource to create, named or named by the provider, or
/// exactly one resource to delete at the Generation the caller read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllocationRequest {
    Create {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        spec: Spec,
        /// What the resource is for, such as the workspace a sandbox serves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
        /// Provider-opaque key-value metadata tags attached to the allocated resource.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: BTreeMap<String, String>,
        /// Optional server-side time-to-live in seconds for providers that enforce remote expiry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_seconds: Option<u64>,
        /// Action the provider takes when `ttl_seconds` or `lease_until` elapses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reap_action: Option<ReapAction>,
        /// Optional absolute wall-clock lease expiry instant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_until: Option<Timestamp>,
    },
    Delete {
        id: ResourceId,
        generation: ResourceGeneration,
    },
}

impl AllocationRequest {
    /// Builds a create request with default (empty/none) additive metadata and lease/TTL fields.
    pub fn create(name: Option<String>, spec: Spec, purpose: Option<String>) -> Self {
        AllocationRequest::Create {
            name,
            spec,
            purpose,
            metadata: BTreeMap::new(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        }
    }

    pub fn action(&self) -> Action {
        match self {
            AllocationRequest::Create { .. } => Action::CREATE,
            AllocationRequest::Delete { .. } => Action::DELETE,
        }
    }
}

/// An allocation the provider checked against its constraints without any effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationPlan {
    pub request: AllocationRequest,
    /// The provider's own reading of it, such as the name it will give.
    pub detail: Value,
}

/// A performed allocation's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocationReceipt {
    pub action: Action,
    /// The resource after a create, or as it was before a delete.
    pub resource: Resource,
    /// The provider found the attempt already performed and answered it again.
    pub repeated: bool,
    pub native: Value,
}

impl AllocationReceipt {
    /// The kernel's receipt for it: the resource under the `resource` output member and its
    /// Generation as the resource Generation.
    pub fn receipt(&self, instance: &InstanceId) -> Receipt {
        receipt(
            instance,
            &self.resource,
            &self.native,
            format!("{} {}", self.action, self.resource.name),
        )
    }
}

/// The kernel's receipt for a write of `resource`.
fn receipt(instance: &InstanceId, resource: &Resource, native: &Value, summary: String) -> Receipt {
    let mut output = Map::new();
    if let Ok(value) = serde_json::to_value(resource) {
        output.insert("resource".into(), value);
    }
    Receipt {
        provider: instance.to_string(),
        native: native.clone(),
        output,
        summary,
        resource_generation: Some(resource.generation.0),
    }
}

/// The resource a receipt from [`AllocationReceipt::receipt`] or
/// [`TransitionReceipt::receipt`] names.
pub fn resource_of(receipt: &Receipt) -> Option<Resource> {
    serde_json::from_value(receipt.output.get("resource")?.clone()).ok()
}

/// Creates and deletes resources. `plan` refuses what the instance cannot do, before any
/// effect. `apply` is a reconcilable write keyed by its attempt: the same attempt twice
/// performs once and answers the same receipt, and the same attempt for another plan is
/// refused. `reconcile` is the read of an earlier attempt of the same request (F147). The
/// request travels with the read, so a kind answers it from its provider and never from
/// memory: a create by the attempt's key under the request's name, and a delete by whether
/// the named resource still stands at the named Generation.
pub trait Allocator: Send + Sync {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError>;

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>>;

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>>;
}

/// A start or a stop of one resource by name. The action is typed, so a capture is not a
/// transition: it is its own verb, on [`Captures`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionRequest {
    pub resource: String,
    pub action: LifecycleAction,
    /// The Generation the caller read, when the transition must find it unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<ResourceGeneration>,
    /// When true on a stop, ask the provider to force-stop even if graceful shutdown or snapshotting fails.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force: bool,
}

/// A performed transition's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionReceipt {
    pub action: LifecycleAction,
    pub resource: Resource,
    /// The transition changed the resource's state.
    pub changed: bool,
    /// The provider found the attempt already performed and answered it again.
    pub repeated: bool,
    pub native: Value,
}

impl TransitionReceipt {
    /// The kernel's receipt for it, as [`AllocationReceipt::receipt`] writes one, with
    /// whether it changed the resource under `changed`.
    pub fn receipt(&self, instance: &InstanceId) -> Receipt {
        let mut receipt = receipt(
            instance,
            &self.resource,
            &self.native,
            format!("{} {}", self.action, self.resource.name),
        );
        receipt
            .output
            .insert("changed".into(), Value::Bool(self.changed));
        receipt
    }
}

/// Starts and stops resources. `transition` is a reconcilable write keyed by its attempt,
/// and `reconcile` the read of an earlier attempt of the same request. The request travels
/// with the read because a provider that keeps nothing in memory, such as a runtime reached
/// over a socket, answers about the resource the attempt named after a restart. An action a
/// resource does not take is a typed refusal before any effect.
pub trait Lifecycle: Send + Sync {
    /// Whether this lifecycle honours [`TransitionRequest::force`] on stop (for example,
    /// stopping a sandbox that cannot be snapshotted). Defaults to `false` so forced deletes
    /// never send a duplicate stop to providers that ignore `force`.
    fn supports_force_stop(&self) -> bool {
        false
    }

    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>>;

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>>;

    /// Makes `resource` the daemon's in `op`, as an adoption does after a person's approval
    /// (F58). A kind that fences by owner records the new owner, so the daemon that owned it
    /// before is refused from then on. A kind that does not fence by owner has nothing to
    /// move: the Firecracker and Apple kinds keep the default, since their runtimes' fence by
    /// owner is the runtime's own work (`durability/runtime-requests.md`).
    fn adopt<'a>(
        &'a self,
        op: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let _ = (op, resource);
        Box::pin(async { Ok(()) })
    }
}

/// Verb 5: runs a command in a running machine ([`crate::run`]). It never starts a machine:
/// one that is not running answers [`RunReply::NotRunning`] and nothing runs. A machine the
/// instance does not list is refused with `SW_PROVIDER_TARGET_ABSENT`.
///
/// A run is non-replayable unless the family declares its command a read or idempotent
/// (F147), so the kernel never runs a command again on a lookup's say-so. The lookup
/// answers unknown, unless the kind keeps a record of the commands it ran by key. It never
/// answers absent from the machine's state, since a command leaves nothing there to read.
pub trait Executor: Send + Sync {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>>;

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>>;
}

/// A capture's bytes written to a file: the format the instance wrote them in, which only an
/// instance of the same kind reads back. The caller, which names the file, measures and
/// digests it: the instance never reads the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCapture {
    pub format: String,
}

/// A capture loaded back into an instance: what a create's `from` names to make a machine
/// from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedCapture {
    pub from: String,
}

/// A capture as its kind names it: opaque to everything but the kind, as a [`ResourceId`] is.
/// It is what a create's `from` names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CaptureId(pub String);

impl fmt::Display for CaptureId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a capture write asks for: a capture of one stopped machine, or a restore from one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureRequest {
    Capture {
        resource: String,
        /// The Generation the caller read, when the capture must find it unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<ResourceGeneration>,
    },
    Restore {
        capture: CaptureId,
        into: RestoreInto,
    },
    /// The capture removed from the instance, so nothing restores from it again: track D's
    /// retire. `resource` names the machine it was of, which the receipt names, whether or
    /// not the instance still lists it.
    Retire {
        capture: CaptureId,
        resource: String,
    },
}

impl CaptureRequest {
    /// The action refusals and faults name.
    pub fn action(&self) -> Action {
        match self {
            CaptureRequest::Capture { .. } => Action::CHECKPOINT,
            CaptureRequest::Restore { .. } => Action::RESTORE,
            CaptureRequest::Retire { .. } => Action::RETIRE,
        }
    }
}

/// Where a restore puts a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreInto {
    /// A new machine from the capture: a restore to another destination, or a fork. It is
    /// left stopped, as a create leaves one.
    New {
        name: String,
        spec: Spec,
        /// Provider-opaque key-value metadata tags (such as `forge.context` / `lease_until`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: BTreeMap<String, String>,
        /// Action the provider takes when `lease_until` elapses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reap_action: Option<ReapAction>,
        /// Optional absolute wall-clock lease expiry instant.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lease_until: Option<Timestamp>,
    },
    /// The machine itself, back to the capture: track D's revert. A kind may refuse it. The
    /// machine keeps its name and resource ID, and its Generation moves.
    InPlace {
        resource: String,
        generation: ResourceGeneration,
    },
}

impl RestoreInto {
    /// Builds a `RestoreInto::New` with empty metadata and no lease/reap overrides.
    pub fn new_machine(name: String, spec: Spec) -> Self {
        RestoreInto::New {
            name,
            spec,
            metadata: BTreeMap::new(),
            reap_action: None,
            lease_until: None,
        }
    }
    /// The state a restore starts from: a new machine from a name the instance does not list
    /// ([`Verb::Restore`]), and a restore in place from a stopped machine. Anything else is
    /// refused before any effect, naming the state.
    pub fn admit(&self, standing: &Standing) -> Result<(), ProviderRefusal> {
        let resource = match self {
            RestoreInto::New { name, .. } => return Verb::Restore.admit(name, standing),
            RestoreInto::InPlace { resource, .. } => resource,
        };
        let constraint = "restore in place: a stopped machine";
        let (reason, message) = match standing {
            Standing::Listed(MachineState::Stopped) => return Ok(()),
            Standing::Unlisted => (
                reason::SW_PROVIDER_TARGET_ABSENT,
                format!("the instance lists no machine {resource}"),
            ),
            Standing::Listed(state) => (
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!(
                    "{resource} is {state}, and a restore in place starts from a stopped machine"
                ),
            ),
        };
        Err(ProviderRefusal::new(reason, message)
            .action(Action::RESTORE)
            .resource(resource)
            .constraint(constraint))
    }
}

/// A performed capture or restore's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureReceipt {
    pub action: Action,
    /// The capture made, or the capture restored from.
    pub capture: CaptureId,
    /// The machine captured, or the machine a restore made or put back.
    pub resource: Resource,
    /// The provider found the attempt already performed and answered it again.
    pub repeated: bool,
    /// The capture's identity as a seal keeps it, for a capture.
    pub native: Value,
}

impl CaptureReceipt {
    /// The kernel's receipt for it, as [`AllocationReceipt::receipt`] writes one, with the
    /// capture under `capture`.
    pub fn receipt(&self, instance: &InstanceId) -> Receipt {
        let mut receipt = receipt(
            instance,
            &self.resource,
            &self.native,
            format!("{} {}", self.action, self.resource.name),
        );
        receipt
            .output
            .insert("capture".into(), Value::String(self.capture.0.clone()));
        receipt
    }
}

/// The capture a receipt from [`CaptureReceipt::receipt`] names.
pub fn capture_of(receipt: &Receipt) -> Option<CaptureId> {
    receipt
        .output
        .get("capture")
        .and_then(Value::as_str)
        .map(|c| CaptureId(c.to_owned()))
}

/// Verbs 6 and 7, capture and restore, a capture's retirement, and a capture's bytes out of an
/// instance and back in.
///
/// `plan` refuses what the instance cannot do, before any effect. `apply` is a reconcilable
/// write keyed by its attempt: a capture labels what it makes with the attempt's key, so the
/// same attempt asked again answers the same capture. `reconcile` is the read of an earlier
/// attempt of the same request, from the provider and never from memory: a capture is
/// completed when a capture carries the key, and absent when none does and the machine is
/// stopped. A restore into a new machine is looked up as a create is. A restore in place is
/// completed when the machine carries the attempt's key, and absent while the machine stands
/// stopped without it. A retire is completed once the instance holds the capture no more,
/// and absent while it does: a retire converges.
///
/// [`Captures::sealed`] reads the capture a seal keeps, which only the kind can read: a
/// seal keeps the capture's identity as the kind answered it.
///
/// `export` and `import` are the first artifact and file-transfer seam, whose consumer is
/// checkpoint export. They reach the files only through the instance's
/// [`UnixHttp`](crate::UnixHttp)'s [`Transfer`](crate::Transfer), so a large capture streams
/// and never sits in memory.
pub trait Captures: Send + Sync {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError>;

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>>;

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>>;

    /// The capture a seal keeps, from the native identity a capture's receipt answered, or
    /// none when it names no capture of this kind. A revert, a fork and a retire name their
    /// capture through it.
    fn sealed(&self, capture: &Value) -> Option<CaptureId>;

    /// Writes the bytes of `capture`, as a seal keeps it, to `into`, a file that does not
    /// exist yet.
    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>>;

    /// Loads the bytes at `from`, which an export of the same kind wrote, and answers what a
    /// create's `from` names. Loading the same bytes twice answers the same.
    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>>;

    /// Whether a capture must stay unretired while any machine restored from it stands
    /// (for example Firecracker's thin-cloned disk generations).
    fn retains_capture_while_copied(&self) -> bool {
        false
    }
}

/// How one host check came out, as the readiness checklists show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckLevel {
    Ok,
    Warn,
    Fail,
}

/// One check of the host an instance runs on: a stable name, its level, and a message that
/// names the fix when it fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCheck {
    pub name: String,
    pub level: CheckLevel,
    pub message: String,
}

impl HostCheck {
    /// Whether the check holds: a warning holds, a failure does not.
    pub fn holds(&self) -> bool {
        self.level != CheckLevel::Fail
    }
}

/// The memory of the host an instance runs on, as its operating system reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapacity {
    pub total_mib: u64,
    /// What the host can hand out without swapping.
    pub available_mib: u64,
    /// Why waking more machines may hurt, when it may.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// What an instance reports about the host it runs on: its checks, in the kind's order, and
/// its capacity. Both are reads that change nothing; the readiness checklists and the
/// `providers` View read them.
pub trait HostReport: Send + Sync {
    fn checks(&self) -> EffectFuture<'_, Vec<HostCheck>>;

    fn capacity(&self) -> EffectFuture<'_, Result<HostCapacity, ProviderError>>;
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::{DaemonId, OperationId, RestartCount};

    use super::*;

    fn attempt(n: u128, restart: u32, fence: u64) -> Attempt {
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(Timestamp::UNIX_EPOCH, n),
            RestartCount::new(restart),
            fence,
        )
    }

    #[test]
    fn an_attempts_key_is_its_operation_and_restart_and_never_its_fence() {
        let key = AttemptKey::of(&attempt(7, 0, 1));
        assert_eq!(key.as_str().len(), 32);
        assert!(
            key.as_str()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{key}"
        );
        assert_eq!(
            AttemptKey::of(&attempt(7, 0, 9)),
            key,
            "a fenced worker is the same attempt"
        );
        assert_ne!(
            AttemptKey::of(&attempt(7, 1, 1)),
            key,
            "a restart is another"
        );
        assert_ne!(
            AttemptKey::of(&attempt(8, 0, 1)),
            key,
            "so is another Operation"
        );
    }

    /// The design's table of the states each verb starts from, with a start and a stop also
    /// admitting the state they converge on.
    #[test]
    fn each_verb_starts_only_from_its_named_states() {
        let native = || "x".to_owned();
        let standings = [
            Standing::Unlisted,
            Standing::Listed(MachineState::Stopped),
            Standing::Listed(MachineState::Running),
            Standing::Listed(MachineState::Paused { native: native() }),
            Standing::Listed(MachineState::Moving { native: native() }),
            Standing::Listed(MachineState::Broken { native: native() }),
        ];
        let admitted = |verb: Verb| -> Vec<&str> {
            standings
                .iter()
                .filter(|s| verb.admits(s))
                .map(|s| match s {
                    Standing::Unlisted => "unlisted",
                    Standing::Listed(MachineState::Stopped) => "stopped",
                    Standing::Listed(MachineState::Running) => "running",
                    Standing::Listed(MachineState::Paused { .. }) => "paused",
                    Standing::Listed(MachineState::Moving { .. }) => "moving",
                    Standing::Listed(MachineState::Broken { .. }) => "broken",
                })
                .collect()
        };
        assert_eq!(admitted(Verb::Inventory).len(), standings.len());
        assert_eq!(admitted(Verb::Allocate), ["unlisted"]);
        assert_eq!(admitted(Verb::Restore), ["unlisted"]);
        assert_eq!(admitted(Verb::Start), ["stopped", "running"]);
        assert_eq!(admitted(Verb::Stop), ["stopped", "running"]);
        assert_eq!(admitted(Verb::Capture), ["stopped"]);
        assert_eq!(admitted(Verb::Run), ["running"]);
        assert_eq!(admitted(Verb::Delete), ["stopped", "broken"]);
    }

    #[test]
    fn a_refused_state_is_named_before_any_effect() {
        let Err(running) = Verb::Delete.admit("m", &Standing::Listed(MachineState::Running)) else {
            panic!("a delete of a running machine was admitted");
        };
        assert_eq!(running.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
        assert_eq!(running.action, Some(Action::DELETE));
        assert_eq!(
            running.constraint.as_deref(),
            Some("delete: a stopped or broken machine")
        );
        assert_eq!(
            running.message,
            "m is running, and a delete starts from a stopped or broken machine"
        );
        let paused = Standing::Listed(MachineState::Paused {
            native: "suspended".into(),
        });
        let Err(start) = Verb::Start.admit("m", &paused) else {
            panic!("a start of a paused machine was admitted");
        };
        assert!(start.message.contains("suspended"), "{}", start.message);
        let Err(absent) = Verb::Delete.admit("m", &Standing::Unlisted) else {
            panic!("a delete of an unlisted machine was admitted");
        };
        assert_eq!(absent.reason, reason::SW_PROVIDER_TARGET_ABSENT);
        let Err(exists) = Verb::Allocate.admit("m", &Standing::Listed(MachineState::Stopped))
        else {
            panic!("a create over a listed machine was admitted");
        };
        assert_eq!(exists.reason, reason::SW_PROVIDER_RESOURCE_EXISTS);
        assert!(
            Verb::Delete
                .admit("m", &Standing::Listed(MachineState::Stopped))
                .is_ok()
        );
    }

    #[test]
    fn a_write_and_its_lookup_carry_the_same_key_and_the_lookup_no_deadline() {
        let daemon = DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1));
        let capability = CapabilityName::new("conformance.call.v1").expect("a name");
        let op = OperationContext::new(
            attempt(7, 0, 1),
            daemon.clone(),
            capability.clone(),
            Some(Timestamp::UNIX_EPOCH),
        );
        assert_eq!(op.key, AttemptKey::of(&op.attempt));
        let at = op.lookup();
        assert_eq!(at, LookupContext::new(op.attempt, daemon, capability));
        assert_eq!(at.key, op.key);
    }

    #[test]
    fn transition_request_force_omits_when_false_and_round_trips_when_true() {
        let normal = TransitionRequest {
            resource: "m1".into(),
            action: LifecycleAction::Stop,
            generation: None,
            force: false,
        };
        let normal_json = serde_json::to_value(&normal).expect("serialize normal");
        assert!(normal_json.get("force").is_none());
        let decoded: TransitionRequest = serde_json::from_value(normal_json).expect("deserialize");
        assert_eq!(decoded, normal);

        let forced = TransitionRequest {
            force: true,
            ..normal
        };
        let forced_json = serde_json::to_value(&forced).expect("serialize forced");
        assert_eq!(forced_json.get("force"), Some(&serde_json::json!(true)));
        let decoded_forced: TransitionRequest =
            serde_json::from_value(forced_json).expect("deserialize forced");
        assert_eq!(decoded_forced, forced);
    }
}
