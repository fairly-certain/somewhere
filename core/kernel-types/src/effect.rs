//! Effects: what a capability's handler does, the requests the kernel hands its driver, and
//! the typed answers that come back (ownership design, decision 2). The effect class and
//! the handler are one value, so a reconcilable write cannot exist without its reconcile
//! hook. The kernel defines the futures but never polls them: `forged`'s driver polls them
//! on its runtime, and the scenario runner on its manual clock.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::attempt::Attempt;
use crate::budget::{AttemptBudget, current_attempt_budget, with_attempt_budget};
use crate::class::ProviderClass;
use crate::context::ContextId;
use crate::error::EffectError;
use crate::id::{DaemonId, OperationId};
use crate::interaction::{Checked, Interacted, InteractionReply, InteractionRequest};
use crate::lease::{LeaseBinding, Presented};
use crate::principal::{CapabilityName, Delegation, IntentKey};
use crate::state::{EffectClass, TerminalKind};
use crate::workspace::{CommittedStep, WorkspaceStep};

/// What a provider returned for an effect that ran: its native answer as evidence, the
/// capability's output members and summary for the result, and the resource Generation the
/// effect left.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    /// The provider instance that ran it.
    pub provider: String,
    /// The provider-native identifiers and response.
    pub native: Value,
    /// The capability's output members, which sit beside `state` in the result entry.
    #[serde(default)]
    pub output: Map<String, Value>,
    /// One sentence for a person.
    #[serde(default)]
    pub summary: String,
    /// The target resource's Generation after the effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
}

/// What a provider saw when the kernel asked it about an attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub provider: String,
    pub native: Value,
}

/// The provider revision that proves an absence: the listing or version the provider read
/// after which the attempt would show. It is never empty: an absence that names nothing it
/// rests on is not one the kernel accepts, so [`ProviderRevision::new`] refuses it and
/// nothing else builds one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ProviderRevision(String);

/// A revision with nothing in it, which proves no absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an absence's proof names no provider revision")]
pub struct EmptyRevision;

impl ProviderRevision {
    /// The revision `text` names, refused when it is empty or only white space.
    pub fn new(text: impl Into<String>) -> Result<Self, EmptyRevision> {
        let text = text.into();
        if text.trim().is_empty() {
            return Err(EmptyRevision);
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A reconcilable write's answer about an attempt identity. Each variant's recovery rule is
/// written once, in `pipeline::recovery`, and a new variant fails every exhaustive `match`
/// until its rule is.
#[derive(Debug, Clone, PartialEq)]
pub enum Disposition {
    /// The effect happened: the Operation settles with its receipt.
    Completed {
        outcome: Receipt,
        observation: Observation,
    },
    /// The provider has not settled the attempt yet: the Operation waits on a `time:`
    /// subject and asks again, within the capability's recovery budget.
    Pending {
        observation: Observation,
        retry: SignedDuration,
    },
    /// The effect did not happen, proven by a provider revision: it runs again under the
    /// same attempt. An absence without proof cannot be built, and `basis` says what the
    /// proof rests on.
    Absent {
        observation: Observation,
        proof: ProviderRevision,
        basis: AbsenceBasis,
    },
    /// The provider cannot say: the Operation ends `outcome-unknown` with the resource still
    /// owned.
    Unknown { observation: Observation },
}

/// What an absence's proof rests on (finding F40). Either way the revision names the read,
/// and the kernel runs the effect again under the same attempt; the journal keeps which it
/// was, so a person reading an absence knows whether a record of attempts or the target's
/// state proved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsenceBasis {
    /// The provider's record of the attempts it took holds none under this one: the
    /// earlier request cannot commit later.
    AttemptRecord,
    /// The target's state shows the action not done, and the action converges: asked
    /// again under the same attempt, it brings the target to the same state and cannot act
    /// twice. Only a hook whose action converges may answer this.
    ConvergingState,
}

/// Why a lookup's answer was read as pending rather than failing the Operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadAsPending {
    /// The provider answered unknown, which an authoritative provider promised not to.
    Unknown,
    /// The lookup failed: the provider could not be asked.
    LookupFailed,
}

/// The kind of a reconciliation's answer, as a receipt records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionKind {
    Completed,
    Pending,
    Absent,
    Unknown,
}

impl Disposition {
    /// The answer's kind, as a receipt records it.
    pub fn kind(&self) -> DispositionKind {
        match self {
            Disposition::Completed { .. } => DispositionKind::Completed,
            Disposition::Pending { .. } => DispositionKind::Pending,
            Disposition::Absent { .. } => DispositionKind::Absent,
            Disposition::Unknown { .. } => DispositionKind::Unknown,
        }
    }

    /// An absence the provider's record of attempts proves at `revision`, or unknown when
    /// the revision names nothing: an absence without proof is not one the kernel accepts.
    pub fn absent(observation: Observation, revision: impl Into<String>) -> Disposition {
        Self::absent_on(observation, revision, AbsenceBasis::AttemptRecord)
    }

    /// An absence the target's state proves at `revision` for an action that converges, or
    /// unknown when the revision names nothing.
    pub fn absent_from_state(observation: Observation, revision: impl Into<String>) -> Disposition {
        Self::absent_on(observation, revision, AbsenceBasis::ConvergingState)
    }

    fn absent_on(
        observation: Observation,
        revision: impl Into<String>,
        basis: AbsenceBasis,
    ) -> Disposition {
        match ProviderRevision::new(revision) {
            Ok(proof) => Disposition::Absent {
                observation,
                proof,
                basis,
            },
            Err(EmptyRevision) => Disposition::Unknown { observation },
        }
    }
}

/// A boxed future the driver polls.
pub type EffectFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One child a composite dispatched, as the composite's own effect reads it once every
/// child has settled: how it ended and what its result said, so the composite composes its
/// result from its children's.
#[derive(Debug, Clone, PartialEq)]
pub struct ChildOutcome {
    pub key: IntentKey,
    pub operation: OperationId,
    pub capability: CapabilityName,
    pub state: TerminalKind,
    /// The child's output members, as its result entry holds them.
    pub output: Map<String, Value>,
    pub summary: String,
    /// The child's error message, when it failed.
    pub error: Option<String>,
}

/// The daemon an effect runs for, as its provider is shown it (F58): this daemon's identity
/// and the earlier identities its store ran under, whose ownership a person's establishment
/// of a restore made this daemon's. A provider that fences by owner reads it. It is not
/// journalled: every run presents the identity of the daemon that runs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonIdentity {
    pub id: DaemonId,
    /// The earlier identities, oldest first, never including `id`.
    pub earlier: Vec<DaemonId>,
}

impl DaemonIdentity {
    /// A daemon whose store ran under no other identity.
    pub fn alone(id: DaemonId) -> Self {
        Self {
            id,
            earlier: Vec::new(),
        }
    }

    /// Whether `daemon` is this one or an earlier identity of its store.
    pub fn owns_as(&self, daemon: DaemonId) -> bool {
        self.id == daemon || self.earlier.contains(&daemon)
    }
}

/// What a handler is given to run an effect.
#[derive(Debug, Clone, Copy)]
pub struct EffectCall<'a> {
    pub attempt: &'a Attempt,
    /// The daemon the effect runs for.
    pub daemon: &'a DaemonIdentity,
    pub capability: &'a CapabilityName,
    pub arguments: &'a Value,
    pub provider: &'a str,
    /// Every fence the effect presents to its provider.
    pub fences: &'a [Presented],
    /// A composite's children in the order it dispatched them; empty for any other effect.
    pub children: &'a [ChildOutcome],
    /// The Operation's Intent key, which names a writer's step.
    pub key: &'a IntentKey,
    /// When the Operation was accepted, which work that takes time counts from.
    pub accepted: jiff::Timestamp,
    /// How each Lease the Operation holds stands as this run begins (crate::lease::Binding).
    pub leases: &'a [LeaseBinding],
    /// The steps committed to each workspace the Operation holds a Lease on, in log order.
    pub steps: &'a [CommittedStep],
    /// The capabilities its bundle requires that are not ready as this run begins; empty
    /// for a capability no bundle loaded (crate::bundle).
    pub missing: &'a [CapabilityName],
    /// The delegation this Operation acts under, when sent by a delegated run or proxy.
    pub delegation: Option<&'a Delegation>,
    /// The Context this Operation runs in.
    pub context: &'a ContextId,
}

impl EffectCall<'_> {
    /// The active attempt's single awake budget, when running under a driver or scoped budget.
    pub fn budget(&self) -> Option<Arc<AttemptBudget>> {
        current_attempt_budget()
    }
}

/// Runs an effect.
pub trait Execute: Send + Sync + 'static {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>>;

    /// Runs a step that may need a person (crate::interaction): `latest` is what became of
    /// the interaction this Operation last raised, with the one-time code its answer
    /// delivered, handed over once. A handler that never asks a person keeps the default,
    /// which runs [`Execute::execute`].
    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let _ = latest;
        let future = self.execute(call);
        Box::pin(async move { future.await.map(Interacted::Done) })
    }
}

/// A reconcilable write: it runs, and it answers about an attempt identity.
pub trait Reconcilable: Execute {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>>;

    /// The class of the provider an attempt with `arguments` is asked about (ownership
    /// design, decision 3), by which the kernel reads its lookup's answer. A handler that
    /// reaches several instances answers the class of the one the arguments name. The
    /// default is the weaker promise.
    fn class(&self, arguments: &Value) -> ProviderClass {
        let _ = arguments;
        ProviderClass::EvidenceOnly
    }
}

/// A capability's effect class and its handler as one value.
#[derive(Clone)]
pub enum Effect {
    RepeatableRead(Arc<dyn Execute>),
    IdempotentWrite(Arc<dyn Execute>),
    ReconcilableWrite(Arc<dyn Reconcilable>),
    NonReplayable(Arc<dyn Execute>),
}

impl fmt::Debug for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Effect::{:?}", self.class())
    }
}

impl Effect {
    pub fn class(&self) -> EffectClass {
        match self {
            Effect::RepeatableRead(_) => EffectClass::RepeatableRead,
            Effect::IdempotentWrite(_) => EffectClass::IdempotentWrite,
            Effect::ReconcilableWrite(_) => EffectClass::ReconcilableWrite,
            Effect::NonReplayable(_) => EffectClass::NonReplayable,
        }
    }
}

/// Whether the driver runs the effect or asks the provider about an earlier attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Run,
    Reconcile,
}

/// An effect the kernel asks its driver to run, emitted only after `effect_begun` is
/// committed with current fences. The driver runs it under a bulkhead per effect class and
/// provider instance, and returns an [`EffectDone`].
#[derive(Clone)]
pub struct EffectRequest {
    pub attempt: Attempt,
    pub daemon: DaemonIdentity,
    pub capability: CapabilityName,
    pub class: EffectClass,
    pub provider: String,
    /// The bulkhead the driver runs it under: its provider, or the instance a qualified
    /// argument names ([`crate::CapabilityDecl::bulkhead_in`]).
    pub bulkhead: String,
    pub kind: RequestKind,
    pub arguments: Value,
    pub fences: Vec<Presented>,
    pub effect: Effect,
    /// What became of the interaction the Operation last raised, for its handler.
    pub interaction: Option<InteractionReply>,
    /// A composite's settled children, for its own effect.
    pub children: Vec<ChildOutcome>,
    pub key: IntentKey,
    pub accepted: jiff::Timestamp,
    pub leases: Vec<LeaseBinding>,
    pub steps: Vec<CommittedStep>,
    pub missing: Vec<CapabilityName>,
    /// The delegation this Operation acts under, when any.
    pub delegation: Option<Delegation>,
    /// The Context this Operation runs in.
    pub context: ContextId,
    /// How long the driver lets the run go before it gives the worker up: its
    /// capability's timeout.
    pub timeout: jiff::SignedDuration,
    /// The shared awake-time attempt budget attached by the driver at dispatch, if any.
    pub budget: Option<Arc<AttemptBudget>>,
}

impl fmt::Debug for EffectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EffectRequest")
            .field("attempt", &self.attempt)
            .field("capability", &self.capability)
            .field("class", &self.class)
            .field("provider", &self.provider)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl EffectRequest {
    /// The class of the provider a reconcilable write's lookup asks; evidence only for any
    /// other effect, which no lookup answers.
    pub fn provider_class(&self) -> ProviderClass {
        match &self.effect {
            Effect::ReconcilableWrite(handler) => handler.class(&self.arguments),
            Effect::RepeatableRead(_) | Effect::IdempotentWrite(_) | Effect::NonReplayable(_) => {
                ProviderClass::EvidenceOnly
            }
        }
    }

    /// The future that runs the request and owns it, for a driver that keeps the future
    /// across polls: `forged`'s runtime spawns it, and the scenario world polls it again as
    /// its clock moves.
    pub fn start(self) -> EffectFuture<'static, EffectDone> {
        let budget = self.budget.clone();
        let fut = async move { self.run().await };
        match budget {
            Some(budget) => Box::pin(with_attempt_budget(budget, fut)),
            None => Box::pin(fut),
        }
    }

    /// The future that runs the request and answers with what the kernel takes back.
    pub fn run(&self) -> EffectFuture<'_, EffectDone> {
        let call = EffectCall {
            attempt: &self.attempt,
            daemon: &self.daemon,
            capability: &self.capability,
            arguments: &self.arguments,
            provider: &self.provider,
            fences: &self.fences,
            children: &self.children,
            key: &self.key,
            accepted: self.accepted,
            leases: &self.leases,
            steps: &self.steps,
            missing: &self.missing,
            delegation: self.delegation.as_ref(),
            context: &self.context,
        };
        let attempt = self.attempt;
        let budget = self.budget.clone();
        let fut: EffectFuture<'_, EffectDone> = match (&self.effect, self.kind) {
            (Effect::ReconcilableWrite(handler), RequestKind::Reconcile) => {
                let future = handler.reconcile(call);
                Box::pin(async move {
                    EffectDone {
                        attempt,
                        outcome: EffectOutcome::Reconciled(future.await),
                    }
                })
            }
            (
                Effect::RepeatableRead(handler)
                | Effect::IdempotentWrite(handler)
                | Effect::NonReplayable(handler),
                _,
            ) => {
                let future = handler.interact(call, self.interaction.as_ref());
                Box::pin(async move {
                    EffectDone {
                        attempt,
                        outcome: EffectOutcome::from(future.await),
                    }
                })
            }
            (Effect::ReconcilableWrite(handler), RequestKind::Run) => {
                let future = handler.interact(call, self.interaction.as_ref());
                Box::pin(async move {
                    EffectDone {
                        attempt,
                        outcome: EffectOutcome::from(future.await),
                    }
                })
            }
        };
        match budget {
            Some(budget) => Box::pin(with_attempt_budget(budget, fut)),
            None => fut,
        }
    }
}

/// What came back for a request.
#[derive(Debug, Clone, PartialEq)]
pub enum EffectOutcome {
    Ran(Result<Receipt, EffectError>),
    Reconciled(Result<Disposition, EffectError>),
    /// A person's work, checked and found done: a result with no receipt.
    Checked(Checked),
    /// The handler needs a person: the kernel records the interaction and waits.
    Asked(InteractionRequest),
    /// The handler waits on a subject; the effect runs again once it wakes.
    Awaited(crate::interaction::Await),
    /// A writer's effect ran and made one step on a workspace, which the kernel commits.
    Stepped(Box<(Receipt, WorkspaceStep)>),
}

impl From<Result<Interacted, EffectError>> for EffectOutcome {
    fn from(answer: Result<Interacted, EffectError>) -> Self {
        match answer {
            Ok(Interacted::Done(receipt)) => EffectOutcome::Ran(Ok(receipt)),
            Ok(Interacted::Checked(checked)) => EffectOutcome::Checked(checked),
            Ok(Interacted::Ask(request)) => EffectOutcome::Asked(request),
            Ok(Interacted::Await(wait)) => EffectOutcome::Awaited(wait),
            Ok(Interacted::Stepped(stepped)) => EffectOutcome::Stepped(stepped),
            Err(error) => EffectOutcome::Ran(Err(error)),
        }
    }
}

/// The driver's answer for one request, matched to its running Operation by attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct EffectDone {
    pub attempt: Attempt,
    pub outcome: EffectOutcome,
}
