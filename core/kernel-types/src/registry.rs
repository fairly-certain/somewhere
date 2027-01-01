//! Capability declaration types: data and handler declared together (rust-workspace.md,
//! "The mechanisms as modules").

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};

use crate::attempt::RestartLimit;
use crate::context::ContextId;
use crate::effect::Effect;
use crate::lease::{LeaseScope, Mode, ResourceKind};
use crate::principal::{CapabilityName, IntentKey};
use crate::schema::SchemaDoc;
use crate::state::{EffectClass, Retention, TerminalKind, WaitPolicy, WhenBusy};

/// What a declared Lease is held on, read from an Intent's arguments at Acquire.
#[derive(Clone)]
pub enum LeaseOn {
    /// One resource every Operation of the capability shares whatever its arguments: a
    /// workflow, as every change of the work VPN's rules holds `vpn-rules`.
    Fixed(String),
    /// The text member an RFC 6901 pointer names in the arguments. A member that names
    /// nothing takes no Lease, as an isolated test that names no shared database.
    Member(String),
    /// The machine the member at the pointer names, resolved through the `machines` View to
    /// the name its row carries, as a target is: `int-7961`, `local/int-7961` and
    /// `firecracker/int-7961` are one Lease.
    Machine(String),
    /// A resource the capability derives from its arguments, reading each machine they
    /// name through [`MachineNames`], as a workspace `ws:<machine>#<repositories>` is.
    /// `None` takes no Lease.
    Derived(DeriveLease),
}

/// A capability's derivation of a Lease's resource from its arguments.
pub type DeriveFn = dyn Fn(&Value, &dyn MachineNames) -> Option<String> + Send + Sync;

/// [`LeaseOn::Derived`]'s function.
#[derive(Clone)]
pub struct DeriveLease(pub Arc<DeriveFn>);

impl fmt::Debug for DeriveLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeriveLease")
    }
}

/// Resolve the machine selector once, after idempotence lookup and before policy.
/// None leaves the original arguments intact, including a workspace with no inventory.
pub type MachineBindingFn = dyn Fn(&Value, &dyn MachineNames) -> Result<Option<String>, crate::schedule::SourceRefused>
    + Send
    + Sync;

#[derive(Clone)]
pub struct MachineBinding(pub Arc<MachineBindingFn>);

impl fmt::Debug for MachineBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MachineBinding")
    }
}

/// A check of a capability's arguments that its schema cannot state, as one member agreeing
/// with another: admission runs it right after the schema check, and a preview runs it too,
/// before any policy is read, any Lease derived or any effect run, so a contradiction is
/// refused with the family's reason before anything acts on either reading.
pub type ArgumentsCheckFn =
    dyn Fn(&Value) -> Result<(), crate::schedule::SourceRefused> + Send + Sync;

/// [`CapabilityDecl::admits`]'s function.
#[derive(Clone)]
pub struct ArgumentsCheck(pub Arc<ArgumentsCheckFn>);

impl fmt::Debug for ArgumentsCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArgumentsCheck")
    }
}

/// Redacts sensitive members from a capability's arguments in place before admission
/// hashes, checks or persists them to the log or retained artifacts.
pub type ArgumentsRedactFn = dyn Fn(&mut Value) + Send + Sync;

/// [`CapabilityDecl::redact`]'s function.
#[derive(Clone)]
pub struct ArgumentsRedact(pub Arc<ArgumentsRedactFn>);

impl fmt::Debug for ArgumentsRedact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArgumentsRedact")
    }
}

/// Derives policy evaluation facts from a capability's validated arguments (e.g. share
/// audience scope or dev-path filter setting) so policy rules can differentiate safe vs.
/// high-risk argument profiles without duplicating argument parsing inside `sw-kernel`.
pub type ArgumentsFactsFn =
    dyn Fn(&Value) -> std::collections::BTreeMap<String, Value> + Send + Sync;

/// [`CapabilityDecl::policy_facts`]'s function.
#[derive(Clone)]
pub struct ArgumentsFacts(pub Arc<ArgumentsFactsFn>);

impl fmt::Debug for ArgumentsFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ArgumentsFacts")
    }
}

/// Where the resource a Decision is asked about is in a capability's arguments: the text
/// member at an RFC 6901 pointer, or a name derived from them, as a grant names
/// `access:<principal>/<destination>` from its machine and its destination (track D's D2).
#[derive(Clone)]
pub enum ResourceAt {
    Member(String),
    /// The call is routed by `/machine`. Its Decision names the instance
    /// resolved by the family, even when the caller supplied a kind alias.
    Machine(DeriveLease),
    Derived(DeriveLease),
}

impl ResourceAt {
    /// The member's pointer, for a resource the arguments name as one member.
    pub fn pointer(&self) -> Option<&str> {
        match self {
            ResourceAt::Member(pointer) => Some(pointer),
            ResourceAt::Machine(_) => Some("/machine"),
            ResourceAt::Derived(_) => None,
        }
    }

    /// The resource `arguments` name, with machines named as `machines` names them.
    pub fn find(&self, arguments: &Value, machines: &dyn MachineNames) -> Option<String> {
        match self {
            ResourceAt::Member(pointer) => arguments
                .pointer(pointer)
                .and_then(Value::as_str)
                .map(str::to_owned),
            ResourceAt::Machine(derive) | ResourceAt::Derived(derive) => {
                (derive.0)(arguments, machines).filter(|s| !s.is_empty())
            }
        }
    }
}

impl From<&str> for ResourceAt {
    fn from(pointer: &str) -> Self {
        ResourceAt::Member(pointer.to_owned())
    }
}

impl From<String> for ResourceAt {
    fn from(pointer: String) -> Self {
        ResourceAt::Member(pointer)
    }
}

impl fmt::Debug for ResourceAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResourceAt::Member(pointer) => write!(f, "Member({pointer:?})"),
            ResourceAt::Machine(_) => f.write_str("Machine"),
            ResourceAt::Derived(_) => f.write_str("Derived"),
        }
    }
}

impl fmt::Debug for LeaseOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeaseOn::Fixed(name) => write!(f, "Fixed({name:?})"),
            LeaseOn::Member(pointer) => write!(f, "Member({pointer:?})"),
            LeaseOn::Machine(pointer) => write!(f, "Machine({pointer:?})"),
            LeaseOn::Derived(_) => f.write_str("Derived"),
        }
    }
}

/// How the kernel names a machine an argument names: through the `machines` View, by the
/// row's own name, its key, `<instance>/<name>`, or a bare name one row alone has. A name
/// no row carries is kept as written.
pub trait MachineNames {
    fn machine(&self, name: &str) -> String;

    /// A selector used for execution must distinguish ambiguity from a missing row.
    fn unique_machine(&self, name: &str) -> Result<String, String> {
        Ok(self.machine(name))
    }
}

/// Names every machine as written: what a reader with no `machines` View reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct AsWritten;

impl MachineNames for AsWritten {
    fn machine(&self, name: &str) -> String {
        name.to_owned()
    }
}

/// One Lease a capability declares: what it is held on, how, for how long, what a
/// descriptor calls it, and whether a held resource makes the Operation wait on the
/// holder's release (`lease:<id>:released`) instead of being refused lease-held.
#[derive(Clone)]
pub struct LeaseDecl {
    pub kind: ResourceKind,
    pub mode: Mode,
    pub on: LeaseOn,
    pub ttl: SignedDuration,
    /// What the Lease is held on, as the registry row's `lease_declarations` name it.
    pub names: String,
    /// A held resource makes the Operation wait rather than be refused.
    pub waits: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// Takes this Lease under the resource's owner, creating the owner when the resource
    /// has none (ownership design, decision 1). The Operation holds a sub-Lease; the owner
    /// keeps the resource.
    pub owned: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// Whether this Lease's resource ID is host-wide (default) or scoped per Context.
    pub scope: LeaseScope,
}

impl fmt::Debug for LeaseDecl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("LeaseDecl");
        s.field("kind", &self.kind)
            .field("mode", &self.mode)
            .field("on", &self.on)
            .field("ttl", &self.ttl)
            .field("names", &self.names)
            .field("waits", &self.waits)
            .field("owned", &self.owned);
        if self.scope != LeaseScope::Host {
            s.field("scope", &self.scope);
        }
        s.finish()
    }
}

impl LeaseDecl {
    /// A Lease on the text member `pointer` names, refused while held.
    pub fn member(
        kind: ResourceKind,
        mode: Mode,
        pointer: impl Into<String>,
        ttl: SignedDuration,
    ) -> Self {
        Self::on(kind, mode, LeaseOn::Member(pointer.into()), ttl)
    }

    /// A Lease on one fixed workflow every Operation of the capability shares.
    pub fn fixed(
        kind: ResourceKind,
        mode: Mode,
        name: impl Into<String>,
        ttl: SignedDuration,
    ) -> Self {
        Self::on(kind, mode, LeaseOn::Fixed(name.into()), ttl)
    }

    /// A Lease on the machine the member at `pointer` names, resolved through the
    /// `machines` View.
    pub fn machine(mode: Mode, pointer: impl Into<String>, ttl: SignedDuration) -> Self {
        Self::on(
            ResourceKind::Resource,
            mode,
            LeaseOn::Machine(pointer.into()),
            ttl,
        )
    }

    /// A Lease held on what `on` names.
    pub fn on(kind: ResourceKind, mode: Mode, on: LeaseOn, ttl: SignedDuration) -> Self {
        Self {
            kind,
            mode,
            on,
            ttl,
            names: String::new(),
            waits: false,
            owned: false,
            scope: LeaseScope::Host,
        }
    }

    /// Scopes this Lease's resource ID per Context (`ctx:<context>/<id>` for non-default
    /// Contexts, unprefixed for `"default"`).
    #[must_use]
    pub const fn context_scoped(mut self) -> Self {
        self.scope = LeaseScope::Context;
        self
    }

    /// The declaration with a held resource making the Operation wait.
    #[must_use]
    pub fn waiting(mut self) -> Self {
        self.waits = true;
        self
    }

    /// The declaration taking its Lease under the resource's owner.
    #[must_use]
    pub fn owned(mut self) -> Self {
        self.owned = true;
        self
    }

    /// The declaration naming what it holds, for the registry row.
    #[must_use]
    pub fn naming(mut self, names: impl Into<String>) -> Self {
        self.names = names.into();
        self
    }

    /// The ID of the resource the Lease is held on for `arguments`, or none when it takes
    /// no Lease for them.
    pub fn resource_in(&self, arguments: &Value, machines: &dyn MachineNames) -> Option<String> {
        let member = |pointer: &str| {
            arguments
                .pointer(pointer)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        match &self.on {
            LeaseOn::Fixed(name) => Some(name.clone()),
            LeaseOn::Member(pointer) => member(pointer).map(str::to_owned),
            LeaseOn::Machine(pointer) => member(pointer).map(|name| machines.machine(name)),
            LeaseOn::Derived(derive) => (derive.0)(arguments, machines).filter(|s| !s.is_empty()),
        }
    }

    /// The ID of the resource the Lease is held on for `arguments` in `context`, or none
    /// when it takes no Lease for them. A context-scoped Lease prefixes non-default Contexts
    /// via [`ContextId::scoped`].
    pub fn resource_in_context(
        &self,
        arguments: &Value,
        machines: &dyn MachineNames,
        context: &ContextId,
    ) -> Option<String> {
        let id = self.resource_in(arguments, machines)?;
        Some(match self.scope {
            LeaseScope::Host => id,
            LeaseScope::Context => context.scoped(&id),
        })
    }

    /// The declaration as the registry row's `lease_declarations` lists it.
    pub fn row(&self) -> Value {
        let mut row = serde_json::Map::new();
        row.insert("kind".to_owned(), json!(self.kind));
        row.insert("mode".to_owned(), json!(self.mode));
        if !self.names.is_empty() {
            row.insert("names".to_owned(), json!(self.names));
        }
        if self.waits {
            row.insert("waits".to_owned(), Value::Bool(true));
        }
        if self.owned {
            row.insert("owned".to_owned(), Value::Bool(true));
        }
        if self.scope == LeaseScope::Context {
            row.insert("scope".to_owned(), json!(self.scope));
        }
        Value::Object(row)
    }
}

/// A child a composite dispatches. Its key is derived from its position in the plan
/// unless the parent names one.
#[derive(Debug, Clone, PartialEq)]
pub struct ChildSpec {
    pub key: Option<IntentKey>,
    pub capability: CapabilityName,
    pub arguments: Value,
    /// Survives the parent's abort and is reported detached.
    pub background: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): fixed by the declaration
    /// Siblings, by key, whose settlement the child waits on before its effect runs. Each
    /// is dispatched with it or before it.
    pub after: Vec<IntentKey>,
    /// The authority the child runs at, when another daemon owns what it acts on: the
    /// kernel dispatches a proxy record that carries it there (crate::proxy), and the
    /// composite waits on that record, which settles as the child did.
    pub authority: Option<crate::id::DaemonId>,
}

/// A child the composite has recorded, as its plan sees it: its key, its Operation once
/// recorded, and, once it settled, how it ended and the output its result recorded, so a
/// later step can depend on what an earlier one found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatched {
    pub key: IntentKey,
    pub settled: Option<TerminalKind>,
    pub operation: Option<crate::id::OperationId>,
    pub output: serde_json::Map<String, Value>,
}

impl Dispatched {
    /// A child recorded under `key`, settled as `settled` with no output.
    pub fn new(key: IntentKey, settled: Option<TerminalKind>) -> Self {
        Self {
            key,
            settled,
            operation: None,
            output: serde_json::Map::new(),
        }
    }
}

/// What a composite's plan names now: its children, and how many stages the whole plan
/// runs when each child is one stage of it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Planned {
    pub children: Vec<ChildSpec>,
    /// The stages the whole plan runs, when the composite reports its progress by stage:
    /// the kernel then records a `progress` entry naming each child as it dispatches it,
    /// and `done` before the composite's own effect runs.
    pub stages: Option<u32>,
    /// Optional keys of `background: true` children the composite waits on via kernel
    /// `WaitSubject::OperationSettled` before re-planning or composing, without aborting
    /// the composite if one of those children fails.
    pub wait_for: Vec<IntentKey>,
}

impl From<Vec<ChildSpec>> for Planned {
    fn from(children: Vec<ChildSpec>) -> Self {
        Self {
            children,
            stages: None,
            wait_for: Vec::new(),
        }
    }
}

/// Finds a recorded child in `dispatched` by its intent key.
pub fn find_dispatched<'a>(dispatched: &'a [Dispatched], key: &str) -> Option<&'a Dispatched> {
    dispatched.iter().find(|d| d.key.as_str() == key)
}

/// Builder for [`Planned`] composite child plans.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChildPlanBuilder {
    children: Vec<ChildSpec>,
    stages: Option<u32>,
    wait_for: Vec<IntentKey>,
}

impl ChildPlanBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a foreground child spec if both `key` and `capability` are valid names.
    pub fn child(mut self, key: &str, capability: &str, arguments: Value) -> Self {
        if let (Ok(key), Ok(capability)) = (IntentKey::new(key), CapabilityName::new(capability)) {
            self.children.push(ChildSpec {
                key: Some(key),
                capability,
                arguments,
                background: false,
                after: Vec::new(),
                authority: None,
            });
        }
        self
    }

    /// Appends a foreground cleanup child and adds its key to `wait_for`.
    pub fn cleanup_child(mut self, key: &str, capability: &str, arguments: Value) -> Self {
        if let (Ok(key), Ok(capability)) = (IntentKey::new(key), CapabilityName::new(capability)) {
            self.wait_for.push(key.clone());
            self.children.push(ChildSpec {
                key: Some(key),
                capability,
                arguments,
                background: false,
                after: Vec::new(),
                authority: None,
            });
        }
        self
    }

    /// Appends a pre-built [`ChildSpec`].
    pub fn spec(mut self, spec: ChildSpec) -> Self {
        self.children.push(spec);
        self
    }

    /// Adds `key` to `wait_for` if it is a valid [`IntentKey`].
    pub fn wait_for(mut self, key: &str) -> Self {
        if let Ok(key) = IntentKey::new(key) {
            self.wait_for.push(key);
        }
        self
    }

    /// Sets the total stage count reported by the composite plan.
    pub fn stages(mut self, stages: u32) -> Self {
        self.stages = Some(stages);
        self
    }

    /// Consumes the builder and returns the [`Planned`] value.
    pub fn build(self) -> Planned {
        Planned {
            children: self.children,
            stages: self.stages,
            wait_for: self.wait_for,
        }
    }
}

/// What a composite's children are, from its arguments and the children it has recorded so
/// far. The kernel asks again each time the composite is woken and dispatches, by key, the
/// children the plan names that it has not dispatched yet, so a later stage can depend on
/// how an earlier one ended, and a stage dispatched after a steer reads the steered
/// arguments.
pub type ChildPlan = Arc<dyn Fn(&Value, &[Dispatched]) -> Planned + Send + Sync>;

/// What a cancelled composite still owes once every child it dispatched has settled: the
/// cleanup of what its children made (core-and-federation.md, "Placement and
/// composition"), such as the stop of a machine a cancelled create booted.
#[derive(Debug, Clone, PartialEq)]
pub enum Cleanup {
    /// Nothing to clean up: the composite ends with the kernel's own cancelled result.
    Nothing,
    /// Dispatch this child, keyed [`CLEANUP_KEY`], and ask again once it has settled.
    Child(ChildSpec),
    /// The cleanup has settled: the composite ends cancelled with this output and summary.
    Done {
        output: serde_json::Map<String, Value>,
        summary: String,
    },
}

/// The key a composite's cleanup child is dispatched under.
pub const CLEANUP_KEY: &str = "cleanup";

/// What a cancelled composite's cleanup plan reads: the composite, its arguments, and how
/// each child it dispatched ended, its cleanup child included once that has settled.
#[derive(Debug, Clone, Copy)]
pub struct Cancelled<'a> {
    pub operation: crate::id::OperationId,
    pub arguments: &'a Value,
    pub children: &'a [crate::effect::ChildOutcome],
}

/// A cancelled composite's cleanup, decided each time the kernel finds every child it
/// dispatched settled.
pub type CleanupPlan = Arc<dyn Fn(&Cancelled<'_>) -> Cleanup + Send + Sync>;

/// The children a recurring read's succeeded result asks for, from its output: the idle
/// sweep's stops. Each is dispatched as a background child of the read under the key its
/// spec names, so the same child under the same key is the same Operation however often the
/// read runs.
pub type FollowUp = Arc<dyn Fn(&serde_json::Map<String, Value>) -> Vec<ChildSpec> + Send + Sync>;

/// The children a composite dispatches, and how it waits on them. The composite's own
/// effect runs once its plan names no new child and every child it dispatched has
/// settled. A cancel aborts its children bottom-up; with a `cleanup` plan it then settles
/// only once that plan says its cleanup is done.
#[derive(Clone)]
pub struct Composite {
    pub plan: ChildPlan,
    pub policy: WaitPolicy,
    pub cleanup: Option<CleanupPlan>,
}

impl fmt::Debug for Composite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Composite")
            .field("policy", &self.policy)
            .field("cleanup", &self.cleanup.is_some())
            .finish_non_exhaustive()
    }
}

/// How a capability's arguments name the bulkhead its effect runs under, when it keeps its
/// declared instance for its writer and its journal: the qualifier of the qualified name at
/// `pointer`, `<qualifier>/<name>`, looked up in `instances`, which maps each qualifier a
/// name may carry (an instance's ID, or a kind only one instance has) to the instance's ID.
/// A bare name or an unknown qualifier keeps the instance's bulkhead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedBulkhead {
    pub pointer: String,
    pub instances: BTreeMap<String, String>,
}

/// Which Contexts' settled Operations may trigger a recurring capability via `triggered_by`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TriggerScope {
    /// Host-wide default-Context observers may be triggered by Operations settling in any Context;
    /// non-default Context schedules still only wake for their own Context.
    #[default]
    AnyContext,
    /// Only Operations settling in the exact same `ContextId` wake this recurring schedule.
    SameContext,
}

/// A capability declared once, in data and handler together.
#[derive(Debug, Clone)]
pub struct CapabilityDecl {
    pub name: CapabilityName,
    pub input: SchemaDoc,
    pub output: SchemaDoc,
    /// The effect class and its handler as one value.
    pub effect: Effect,
    /// The provider instance that runs it, which the driver's bulkhead is keyed by.
    pub provider: String,
    /// The RFC 6901 pointer to the provider instance its arguments name, when it acts on
    /// that instance rather than the one it declares (fixtures decision 44): each effect
    /// runs on the named instance's bulkhead and worker, and a write waits, accepted and not
    /// begun, while another write on the same instance runs. None runs on `provider`.
    pub instance: Option<String>,
    /// Where the driver's bulkhead is read from, for a capability that keeps its declared
    /// instance and writer but acts on a resource its argument qualifies by instance, as a
    /// machine's `<instance>/<name>` does. None keys the bulkhead by the instance.
    pub bulkhead: Option<QualifiedBulkhead>,
    /// The output members carried as bulk text (fixtures decision 25): a string member
    /// longer than [`crate::BULK_INLINE`] bytes is retained whole as an artifact, and the
    /// result carries its head, tail, the bytes left out and the artifact in its place.
    pub bulk: Vec<String>,
    pub leases: Vec<LeaseDecl>,
    pub restart_limit: RestartLimit,
    pub when_busy: WhenBusy,
    /// The argument members a steer or queue may replace. Empty takes any member.
    pub steerable: Vec<String>,
    /// A cancel stops the effect in flight: the driver drops its future and the Operation
    /// ends cancelled. Otherwise the effect finishes and its result stands, as a
    /// non-interruptible phase may. A reconcilable write is never interrupted, because its
    /// outcome must be looked up before anything else.
    pub interruptible: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// The capability whose Operation undoes this one's effect, and how its arguments
    /// derive from the settled original.
    pub compensation: Option<crate::undo::Compensation>,
    pub retention: Retention,
    /// Where the resource the Decision is asked about is in the arguments.
    pub resource: Option<ResourceAt>,
    /// The Views a result is folded into.
    pub publishes: Vec<String>,
    pub composite: Option<Composite>,
    /// How long a pending reconciliation may keep asking before it ends unknown.
    pub recovery_budget: SignedDuration,
    /// How long the driver lets one run of the effect go before it gives the worker up as
    /// lost, so the Operation recovers by its effect class.
    pub timeout: SignedDuration,
    /// Makes the capability recurring: one accepted Intent reads again on the schedule
    /// until it is cancelled. Only a repeatable read keeping `latest_only` recurs.
    pub schedule: Option<crate::schedule::Recurrence>,
    /// The capabilities whose Operations, when they settle, trigger an early read of every
    /// recurring Operation of this one, as a readiness check reads again once the Operation
    /// that fixes its step settles.
    pub triggered_by: Vec<CapabilityName>,
    /// Context isolation policy for `triggered_by` wakes (defaults to [`TriggerScope::AnyContext`]).
    pub trigger_scope: TriggerScope,
    /// The children a recurring read's result asks for, dispatched after it is published.
    pub follow_up: Option<FollowUpDecl>,
    /// A succeeded result retains its whole output as evidence, the first artifact the
    /// result lists, so each row a View folds from it links the document it came from and
    /// the `evidence` View reads it at a selector.
    pub evidence: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// What the capability does, when to use it, one example and what each argument means:
    /// the registry View's row, which the MCP export and the generated skills read.
    pub describe: crate::describe::Describe,
    /// Where the capability's words come from when an untrusted bundle wrote them (K4).
    pub origin: Option<crate::describe::Origin>,
    /// Resources every invocation's Decision reads whatever the arguments, as a run's own
    /// capability's manifest names them.
    pub fixed_resources: Vec<String>,
    /// The delegated run a run-scoped capability belongs to; none for a shared one.
    pub run: Option<crate::principal::Principal>,
    /// Its effect is handed the shadow snapshots of the steps committed to the workspaces
    /// it holds, as a revert reads them (crate::workspace).
    pub reads_snapshots: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// Its results are protected content: each read of what it retained is decided with
    /// the fact `content_class: secret` (S7).
    pub secret: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): a declared property, independent of the rest
    /// It ends the resource its owned Lease names (ownership design, "Release"): once it
    /// settles `succeeded`, the resource's owner is woken and releases it.
    pub releases: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one owned-write role enum: Releases, Adopts, Checkpoint
    /// It takes into the daemon's account a live resource the daemon never wrote: the one
    /// owned write that may create the owner of unaccounted work (decision 3).
    pub adopts: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one owned-write role enum: Releases, Adopts, Checkpoint
    /// It captures the resource its owned Lease names inside the checkpoint boundary:
    /// its effect begins only once the boundary holds, and its success seals the journal
    /// cursor the capture covers with the capture's identity.
    pub checkpoint: bool, // ast-grep-ignore: no-new-state-flag -- debt(flag): one owned-write role enum: Releases, Adopts, Checkpoint
    /// How it bears on a sealed checkpoint its arguments name (checkpoints-grants-pools.md,
    /// "The pin"): it keeps the checkpoint from retirement while it is not settled, or it
    /// retires it, refused at Execute while anything pins it. None for anything else.
    pub pins: Option<Pin>,
    /// The semantic revision and the interrupted histories its recovery revision rests on
    /// ([`crate::revision`]). A reconcilable write is refused without a history of its own
    /// revision.
    pub recovery: crate::revision::RecoveryDecl,
    /// The check of its arguments beyond the schema, run at admission and in a preview.
    pub admits: Option<ArgumentsCheck>,
    /// Freeze a mutable machine alias for policy, leases and delayed execution.
    pub bind_machine: Option<MachineBinding>,
    /// Redacts sensitive members from its arguments before admission hashes, checks, or persists them.
    pub redact: Option<ArgumentsRedact>,
    /// Redacts sensitive members from its arguments before writing them to the journal or
    /// retained artifacts, while keeping the live unredacted arguments in RAM only until the
    /// effect begins (lost across process restarts, never written to `swd.db` or ATIF exports).
    pub redact_journal: Option<ArgumentsRedact>,
    /// Redacts sensitive members from its result output before writing `Body::Result` or any
    /// retained output/diagnostic artifacts to SQLite, while keeping a bounded in-memory copy
    /// for live callers (`operation()` and View reads) in the current daemon process.
    pub redact_result_journal: Option<ArgumentsRedact>,
    /// Derives policy facts from validated arguments before Decide and preview evaluation.
    pub policy_facts: Option<ArgumentsFacts>,
    /// Restricts admission to child Intents whose live parent has the named capability.
    pub child_of: Option<ChildOnly>,
}

/// Admission restriction requiring an Intent to be dispatched as a child of `parent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildOnly {
    pub parent: CapabilityName,
    pub reason: crate::Reason,
}

/// How a capability bears on the sealed checkpoint the member at its RFC 6901 pointer names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// An Operation of it that is not settled pins the checkpoint, as a revert, a fork and
    /// an export do.
    Holds(String),
    /// It retires the checkpoint: the kernel refuses its effect `SW_CHECKPOINT_PINNED`
    /// while anything pins it.
    Retires(String),
}

/// A recurring read's follow-up children, as a declaration carries them.
#[derive(Clone)]
pub struct FollowUpDecl(pub FollowUp);

impl fmt::Debug for FollowUpDecl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FollowUpDecl")
    }
}

impl CapabilityDecl {
    /// A declaration with the defaults: no Leases, the default restart limit, reject when
    /// busy over any member, not interruptible, no compensation, full retention, no composite
    /// and a ten-minute recovery budget, and a ten-minute timeout.
    pub fn new(
        name: CapabilityName,
        input: SchemaDoc,
        output: SchemaDoc,
        effect: Effect,
        provider: impl Into<String>,
    ) -> Self {
        Self {
            name,
            input,
            output,
            effect,
            provider: provider.into(),
            instance: None,
            bulkhead: None,
            bulk: Vec::new(),
            leases: Vec::new(),
            restart_limit: RestartLimit::default(),
            when_busy: WhenBusy::Reject,
            steerable: Vec::new(),
            interruptible: false,
            compensation: None,
            retention: Retention::Full,
            resource: None,
            publishes: vec!["operation".into()],
            composite: None,
            recovery_budget: SignedDuration::from_mins(10),
            timeout: SignedDuration::from_mins(10),
            schedule: None,
            triggered_by: Vec::new(),
            trigger_scope: TriggerScope::AnyContext,
            follow_up: None,
            evidence: false,
            describe: crate::describe::Describe::default(),
            origin: None,
            fixed_resources: Vec::new(),
            run: None,
            reads_snapshots: false,
            secret: false,
            releases: false,
            adopts: false,
            checkpoint: false,
            pins: None,
            recovery: crate::revision::RecoveryDecl::default(),
            admits: None,
            bind_machine: None,
            redact: None,
            redact_journal: None,
            redact_result_journal: None,
            policy_facts: None,
            child_of: None,
        }
    }

    /// The declaration made recurring on `schedule`, keeping `latest_only`.
    #[must_use]
    pub fn recurring(mut self, schedule: crate::schedule::Recurrence) -> Self {
        self.schedule = Some(schedule);
        self.retention = Retention::LatestOnly;
        self
    }

    pub fn class(&self) -> EffectClass {
        self.effect.class()
    }

    /// The provider instance an effect with `arguments` runs on: the one the arguments name
    /// when the capability takes its instance from them, else the one it declares.
    pub fn instance_in(&self, arguments: &Value) -> String {
        self.instance
            .as_deref()
            .and_then(|pointer| arguments.pointer(pointer))
            .and_then(Value::as_str)
            .filter(|named| !named.is_empty())
            .unwrap_or(&self.provider)
            .to_owned()
    }

    /// The driver's bulkhead for an effect with `arguments`: the instance the qualifier of
    /// the name at [`QualifiedBulkhead::pointer`] maps to, when the capability declares one
    /// and the name is qualified by a known instance, else [`Self::instance_in`]. A stuck
    /// instance then fills its own bulkhead only (P7, a write beside a hung instance).
    pub fn bulkhead_in(&self, arguments: &Value) -> String {
        self.bulkhead
            .as_ref()
            .and_then(|b| {
                let (qualifier, _) = arguments
                    .pointer(&b.pointer)
                    .and_then(Value::as_str)?
                    .split_once('/')?;
                b.instances.get(qualifier).cloned()
            })
            .unwrap_or_else(|| self.instance_in(arguments))
    }

    /// The capability that compensates this one, if it declares one.
    pub fn compensates(&self) -> Option<&CapabilityName> {
        self.compensation.as_ref().map(|c| &c.capability)
    }
}

/// Why a registration is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    #[error("{0} is registered twice")]
    Duplicate(CapabilityName),
    #[error("{0} is the kernel's own namespace")]
    Reserved(CapabilityName),
    #[error("{from} is compensated by {to}, which is not registered")]
    NoCompensation {
        from: CapabilityName,
        to: CapabilityName,
    },
    #[error("schema: {0}")]
    Schema(String),
    #[error("{capability}'s schedule: {reason}")]
    Schedule {
        capability: CapabilityName,
        reason: crate::schedule::ScheduleError,
    },
    #[error("{capability}'s Leases: {problem}")]
    Ownership {
        capability: CapabilityName,
        problem: &'static str,
    },
    #[error("{capability}'s recovery: {problem}")]
    Recovery {
        capability: CapabilityName,
        problem: String,
    },
    #[error(
        "{capability} names its instance at {pointer:?}, which is not a pointer into its arguments"
    )]
    InstancePointer {
        capability: CapabilityName,
        pointer: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_schema_checks_the_arguments() {
        let schema = SchemaDoc::parse(
            r#"{"type":"object","required":["machine"],"additionalProperties":false,
                "properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"}}}"#,
        )
        .unwrap();
        assert!(schema.check(&json!({"machine": "apple/int-9313"})).is_ok());
        assert!(schema.check(&json!({})).is_err());
        assert!(schema.check(&json!({"machine": 1})).is_err());
        assert!(
            schema
                .check(&json!({"machine": "m", "colour": "red"}))
                .is_err()
        );
        assert!(schema.check(&json!([])).is_err());
        assert!(SchemaDoc::parse("[]").is_err());
        assert!(SchemaDoc::parse("{").is_err());
        assert!(SchemaDoc::parse(r#"{"$ref":"https://example.test/s.json"}"#).is_err());
    }

    #[test]
    fn a_qualified_machine_names_its_instances_bulkhead() {
        struct Never;
        impl crate::effect::Execute for Never {
            fn execute<'a>(
                &'a self,
                _call: crate::effect::EffectCall<'a>,
            ) -> crate::effect::EffectFuture<'a, Result<crate::Receipt, crate::EffectError>>
            {
                Box::pin(std::future::pending())
            }
        }
        let mut decl = CapabilityDecl::new(
            CapabilityName::new("machine.start.v1").unwrap(),
            SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            SchemaDoc::parse(r#"{"type":"object"}"#).unwrap(),
            Effect::IdempotentWrite(Arc::new(Never)),
            "local",
        );
        let stuck = json!({"machine": "stuck/int-s000"});
        assert_eq!(decl.bulkhead_in(&stuck), "local");
        decl.bulkhead = Some(QualifiedBulkhead {
            pointer: "/machine".into(),
            instances: [("stuck", "stuck"), ("fake", "local"), ("local", "local")]
                .into_iter()
                .map(|(q, i)| (q.to_owned(), i.to_owned()))
                .collect(),
        });
        assert_eq!(decl.bulkhead_in(&stuck), "stuck");
        assert_eq!(decl.instance_in(&stuck), "local");
        assert_eq!(
            decl.bulkhead_in(&json!({"machine": "fake/int-9313"})),
            "local"
        );
        assert_eq!(decl.bulkhead_in(&json!({"machine": "int-9313"})), "local");
        assert_eq!(
            decl.bulkhead_in(&json!({"machine": "other/int-1"})),
            "local"
        );
        assert_eq!(decl.bulkhead_in(&json!({})), "local");
    }

    #[test]
    fn child_plan_builder_and_find_dispatched_work_together() {
        let planned = ChildPlanBuilder::new()
            .child("advise", "compute.advise.v1", json!({"x": 1}))
            .cleanup_child(CLEANUP_KEY, "placement.release.v1", json!({}))
            .stages(2)
            .build();
        assert_eq!(planned.children.len(), 2);
        assert_eq!(planned.stages, Some(2));
        assert_eq!(planned.wait_for, vec![IntentKey::new(CLEANUP_KEY).unwrap()]);

        let dispatched = vec![Dispatched::new(
            IntentKey::new("advise").unwrap(),
            Some(TerminalKind::Succeeded),
        )];
        assert!(find_dispatched(&dispatched, "advise").is_some());
        assert!(find_dispatched(&dispatched, "missing").is_none());
    }
}
