//! The typestate declaration: [`declare`] starts a [`Draft`] from a verb and the provider it
//! runs on, `.options(..)` sets the optional members, and [`complete`] turns it into the
//! kernel's [`CapabilityDecl`]. The name, the schemas, the effect and the descriptor come from
//! the verb and are never set by hand. A reconcilable write's draft is [`Unproven`] until
//! `.recovery(..)` gives it its interrupted histories, and only a [`Complete`] draft becomes
//! a declaration.

use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use sw_kernel_types::DispositionKind;
use sw_kernel_types::{
    ArgumentsCheck, ArgumentsFacts, ArgumentsRedact, CannotPerform, CapabilityDecl, CapabilityName,
    ChildOnly, Compensation, Composite, Effect, Execute, FollowUpDecl, HistoryOf,
    InterruptedHistory, Interruption, InvalidCapability, LeaseDecl, Pin, Principal,
    QualifiedBulkhead, Reconcilable, RecoveryDecl, Recurrence, RegistryError, ResourceAt,
    RestartLimit, Retention, SchemaDoc, TriggerScope, WhenBusy,
};

use crate::adapter::Typed;
use crate::class::NoHistory;
use crate::{Reconcile, Verb};

/// A draft whose verb needs no interrupted history, or that has not been given one yet.
#[derive(Debug)]
pub enum Unproven {}

/// A reconcilable write's draft that has its interrupted histories.
#[derive(Debug)]
pub enum Proven {}

/// The optional members of a declaration ([`CapabilityDecl`] has the meaning of each), with
/// [`CapabilityDecl::new`]'s defaults. The name, the schemas, the effect, the provider, the
/// descriptor and the recovery are not here: the verb and the draft fix them.
#[derive(Debug, Clone)]
pub struct Options {
    pub instance: Option<String>,
    pub bulkhead: Option<QualifiedBulkhead>,
    pub bulk: Vec<String>,
    pub leases: Vec<LeaseDecl>,
    pub restart_limit: RestartLimit,
    pub when_busy: WhenBusy,
    pub steerable: Vec<String>,
    pub interruptible: bool,
    pub compensation: Option<Compensation>,
    pub retention: Retention,
    pub resource: Option<ResourceAt>,
    pub publishes: Vec<String>,
    pub composite: Option<Composite>,
    pub recovery_budget: SignedDuration,
    pub timeout: SignedDuration,
    pub schedule: Option<Recurrence>,
    pub triggered_by: Vec<CapabilityName>,
    pub trigger_scope: TriggerScope,
    pub follow_up: Option<FollowUpDecl>,
    pub evidence: bool,
    pub fixed_resources: Vec<String>,
    pub run: Option<Principal>,
    pub reads_snapshots: bool,
    pub secret: bool,
    pub releases: bool,
    pub adopts: bool,
    pub checkpoint: bool,
    pub pins: Option<Pin>,
    pub admits: Option<ArgumentsCheck>,
    pub bind_machine: Option<sw_kernel_types::MachineBinding>,
    pub redact: Option<ArgumentsRedact>,
    pub redact_journal: Option<ArgumentsRedact>,
    pub redact_result_journal: Option<ArgumentsRedact>,
    pub policy_facts: Option<ArgumentsFacts>,
    pub child_of: Option<ChildOnly>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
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
            fixed_resources: Vec::new(),
            run: None,
            reads_snapshots: false,
            secret: false,
            releases: false,
            adopts: false,
            checkpoint: false,
            pins: None,
            admits: None,
            bind_machine: None,
            redact: None,
            redact_journal: None,
            redact_result_journal: None,
            policy_facts: None,
            child_of: None,
        }
    }
}

impl Options {
    /// Makes the capability recurring on `schedule`, keeping `latest_only`, as
    /// [`CapabilityDecl::recurring`] does.
    pub fn recurring(&mut self, schedule: Recurrence) {
        self.schedule = Some(schedule);
        self.retention = Retention::LatestOnly;
    }
}

/// The members of a declaration the verb and the draft fix.
struct Fixed {
    name: CapabilityName,
    input: SchemaDoc,
    output: SchemaDoc,
    effect: Effect,
    provider: String,
    describe: sw_kernel_types::describe::Describe,
    recovery: RecoveryDecl,
}

/// The one place a declaration is built: a struct literal with every member named and no
/// `..`, so a member the kernel adds to [`CapabilityDecl`] fails to compile here until the
/// draft says where it comes from.
fn declaration(fixed: Fixed, options: Options) -> CapabilityDecl {
    let Fixed {
        name,
        input,
        output,
        effect,
        provider,
        describe,
        recovery,
    } = fixed;
    let Options {
        instance,
        bulkhead,
        bulk,
        leases,
        restart_limit,
        when_busy,
        steerable,
        interruptible,
        compensation,
        retention,
        resource,
        publishes,
        composite,
        recovery_budget,
        timeout,
        schedule,
        triggered_by,
        trigger_scope,
        follow_up,
        evidence,
        fixed_resources,
        run,
        reads_snapshots,
        secret,
        releases,
        adopts,
        checkpoint,
        pins,
        admits,
        bind_machine,
        redact,
        redact_journal,
        redact_result_journal,
        policy_facts,
        child_of,
    } = options;
    CapabilityDecl {
        name,
        input,
        output,
        effect,
        provider,
        instance,
        bulkhead,
        bulk,
        leases,
        restart_limit,
        when_busy,
        steerable,
        interruptible,
        compensation,
        retention,
        resource,
        publishes,
        composite,
        recovery_budget,
        timeout,
        schedule,
        triggered_by,
        trigger_scope,
        follow_up,
        evidence,
        describe,
        // A verb is Forge's own; only a bundle's capabilities, which arrive as data, carry
        // an origin.
        origin: None,
        fixed_resources,
        run,
        reads_snapshots,
        secret,
        releases,
        adopts,
        checkpoint,
        pins,
        recovery,
        admits,
        bind_machine,
        redact,
        redact_journal,
        redact_result_journal,
        policy_facts,
        child_of,
    }
}

/// What a reconcilable write's test provider shows once its effect ran: either the hook
/// answers completed for the input given, or the provider cannot perform the work.
#[derive(Debug)]
pub enum AfterEffect<I> {
    Ran(I),
    CannotPerform(CannotPerform),
}

/// A reconcilable write's interrupted histories ([`sw_kernel_types::revision`]): one of its own
/// semantic revision with nothing done, and one whose effect ran or the statement that its
/// test provider cannot perform the work. Nothing else builds one.
#[derive(Debug)]
pub struct Recovery<V> {
    decl: RecoveryDecl,
    /// An input that did not serialise, refused at [`complete`].
    problem: Option<String>,
    verb: PhantomData<fn() -> V>,
}

impl<V: Reconcile> Recovery<V>
where
    V::Input: Serialize,
{
    /// The histories of semantic revision `semantic`: `nothing_done`'s Operation was never
    /// received and the hook answers `answers` for it, and `then` is what its test provider
    /// shows once the effect ran.
    pub fn new(
        semantic: u32,
        nothing_done: &V::Input,
        answers: DispositionKind,
        then: AfterEffect<V::Input>,
    ) -> Self {
        let mut problem = None;
        let mut value = |input: &V::Input| {
            serde_json::to_value(input).unwrap_or_else(|e| {
                problem = Some(e.to_string());
                serde_json::Value::Null
            })
        };
        let nothing_done = value(nothing_done);
        let then = match then {
            AfterEffect::Ran(input) => AfterEffect::Ran(value(&input)),
            AfterEffect::CannotPerform(why) => AfterEffect::CannotPerform(why),
        };
        Self {
            problem,
            ..Self::from_arguments(semantic, nothing_done, answers, then)
        }
    }
}

impl<V: Reconcile> Recovery<V> {
    /// The histories of semantic revision `semantic`, as [`Recovery::new`] makes them, from raw
    /// arguments rather than the verb's input: for a verb whose histories hold arguments its
    /// input type does not build, such as a stage's `{"operation": "create"}`.
    pub fn from_arguments(
        semantic: u32,
        nothing_done: serde_json::Value,
        answers: DispositionKind,
        then: AfterEffect<serde_json::Value>,
    ) -> Self {
        let mut histories = vec![InterruptedHistory::own(semantic, nothing_done, answers)];
        let cannot_perform = match then {
            AfterEffect::Ran(arguments) => {
                histories.push(InterruptedHistory::effect_ran(
                    HistoryOf::Own { semantic },
                    arguments,
                ));
                None
            }
            AfterEffect::CannotPerform(why) => Some(why),
        };
        Self {
            decl: RecoveryDecl {
                semantic,
                histories,
                cannot_perform,
            },
            problem: None,
            verb: PhantomData,
        }
    }

    /// Declares an earlier build's revision resumable with `history`, made with
    /// [`Draft::earlier_history`] from the arguments its Operations were accepted with.
    #[must_use]
    pub fn earlier(mut self, history: InterruptedHistory) -> Self {
        self.decl.histories.push(history);
        self
    }
}

/// A declaration being made, of verb `V` in state `S`. The verb's [`Verb::Mode`] decides how
/// the kernel's driver runs it.
pub struct Draft<V, S = Unproven> {
    verb: Arc<V>,
    provider: String,
    options: Options,
    recovery: RecoveryDecl,
    problem: Option<String>,
    state: PhantomData<fn() -> S>,
}

impl<V: Verb, S> std::fmt::Debug for Draft<V, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Draft")
            .field("verb", &V::NAME)
            .field("provider", &self.provider)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// The draft of `verb`, run on `provider`, with the default options.
pub fn declare<V: Verb>(verb: V, provider: impl Into<String>) -> Draft<V, Unproven> {
    Draft {
        verb: Arc::new(verb),
        provider: provider.into(),
        options: Options::default(),
        recovery: RecoveryDecl::default(),
        problem: None,
        state: PhantomData,
    }
}

impl<V: Verb, S> Draft<V, S> {
    /// The draft with its optional members set by `set`.
    #[must_use]
    pub fn options(mut self, set: impl FnOnce(&mut Options)) -> Self {
        set(&mut self.options);
        self
    }

    /// The declaration with the verb's members, `effect` and `recovery`.
    fn build(
        &self,
        effect: impl FnOnce(Typed<V, V::Mode>) -> Effect,
        recovery: RecoveryDecl,
    ) -> Result<CapabilityDecl, Invalid> {
        let fixed = Fixed {
            name: CapabilityName::new(V::NAME)?,
            input: crate::schema::doc_of::<V::Input>()?,
            output: crate::schema::doc_of::<V::Output>()?,
            effect: effect(Typed::new(self.verb.clone())),
            provider: self.provider.clone(),
            describe: V::describe().into(),
            recovery,
        };
        Ok(declaration(fixed, self.options.clone()))
    }

    fn decl(
        self,
        effect: impl FnOnce(Typed<V, V::Mode>) -> Effect,
    ) -> Result<CapabilityDecl, Invalid> {
        if let Some(problem) = self.problem.clone() {
            return Err(Invalid::Registry(RegistryError::Recovery {
                capability: CapabilityName::new(V::NAME)?,
                problem,
            }));
        }
        let recovery = self.recovery.clone();
        self.build(effect, recovery)
    }
}

impl<V: Reconcile> Draft<V, Unproven>
where
    Typed<V, V::Mode>: Reconcilable,
{
    /// The interrupted history of an Operation accepted with `arguments` under an earlier
    /// build, when this declaration had semantic revision `semantic`, interrupted `at`: it
    /// names the recovery revision that Operation pinned
    /// ([`sw_kernel_types::revision::revision`]), worked out from the draft as it stands, with
    /// this build's schemas, class and provider class. [`Recovery::earlier`] takes it, so a
    /// build declares that revision resumable.
    pub fn earlier_history(
        &self,
        semantic: u32,
        arguments: serde_json::Value,
        at: Interruption,
    ) -> Result<InterruptedHistory, Invalid> {
        let recovery = RecoveryDecl {
            semantic,
            ..RecoveryDecl::default()
        };
        let decl = self.build(|typed| Effect::ReconcilableWrite(Arc::new(typed)), recovery)?;
        let pinned = sw_kernel_types::revision::revision(&decl, &arguments).map_err(|e| {
            Invalid::Registry(RegistryError::Recovery {
                capability: decl.name.clone(),
                problem: e.to_string(),
            })
        })?;
        Ok(InterruptedHistory {
            of: HistoryOf::Earlier(pinned),
            arguments,
            at,
        })
    }
}

impl<V: Reconcile> Draft<V, Unproven> {
    /// The draft with its interrupted histories, which a reconcilable write needs before it
    /// is registered.
    pub fn recovery(self, recovery: Recovery<V>) -> Draft<V, Proven> {
        Draft {
            verb: self.verb,
            provider: self.provider,
            options: self.options,
            recovery: recovery.decl,
            problem: recovery.problem,
            state: PhantomData,
        }
    }
}

/// Why a complete draft is not a declaration: its name, a schema its types derive, or an
/// input of its histories.
#[derive(Debug, thiserror::Error)]
pub enum Invalid {
    #[error(transparent)]
    Name(#[from] InvalidCapability),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

/// A draft that has every member its effect class needs.
#[diagnostic::on_unimplemented(
    message = "a reconcilable write needs `.recovery(..)` before it is registered",
    label = "this draft has no interrupted histories",
    note = "give the draft its histories with `.recovery(sw_verb::Recovery::new(..))`"
)]
pub trait Complete {
    /// The kernel's declaration.
    fn complete(self) -> Result<CapabilityDecl, Invalid>;
}

impl<V: Verb> Complete for Draft<V, Unproven>
where
    V::Class: NoHistory,
    Typed<V, V::Mode>: Execute,
{
    fn complete(self) -> Result<CapabilityDecl, Invalid> {
        self.decl(|typed| <V::Class as NoHistory>::effect(Arc::new(typed)))
    }
}

impl<V: Reconcile> Complete for Draft<V, Proven>
where
    Typed<V, V::Mode>: Reconcilable,
{
    fn complete(self) -> Result<CapabilityDecl, Invalid> {
        self.decl(|typed| Effect::ReconcilableWrite(Arc::new(typed)))
    }
}

/// The declaration of a complete draft.
pub fn complete(draft: impl Complete) -> Result<CapabilityDecl, Invalid> {
    draft.complete()
}
