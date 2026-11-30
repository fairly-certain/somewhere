//! [`Typed`]: a verb as the kernel's object-safe handler. It decodes the arguments into the
//! verb's input, runs the verb, and turns its typed answer into the kernel's: the output into
//! the receipt's members, and the failure into an [`EffectError`].

use std::marker::PhantomData;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::Value;
use sw_kernel_types::{
    Await, Checked, Disposition, EffectCall, EffectError, EffectFuture, Execute, Interacted,
    InteractionReply, InteractionRequest, Observation, ProviderClass, Receipt, Reconcilable,
};

use crate::{Interactive, Ran, Reconcile, Unreadable, Verb};

/// What an interactive verb's step answers: done, or one of the kernel's other answers
/// ([`Interacted`]).
#[derive(Debug)]
pub enum Answer<O> {
    Done(Ran<O>),
    Checked(Checked),
    Ask(InteractionRequest),
    /// It waits on a subject, or until an instant, and then runs again.
    Await(Await),
    /// A writer's run and the one step it made on a workspace.
    Stepped(Ran<O>, sw_kernel_types::workspace::WorkspaceStep),
}

impl<O> Answer<O> {
    /// The run, when the step is done: what a [`Verb::run`] that steps once answers a caller
    /// outside the kernel's driver with, refusing every other answer.
    pub fn done(self) -> Option<Ran<O>> {
        match self {
            Answer::Done(ran) => Some(ran),
            Answer::Checked(_) | Answer::Ask(_) | Answer::Await(_) | Answer::Stepped(..) => None,
        }
    }
}

/// What a reconcilable write's lookup answers ([`Reconcile::reconcile`]): the effect
/// happened, with its run, whose receipt names the call's provider unless the run names its
/// own; or one of the kernel's other dispositions. There is no way to pass a completed
/// [`Disposition`] built by hand, whose receipt would name whatever provider it was given:
/// [`Reconciled::try_from`] gives a completed one back.
///
/// The observation is the verb's, written as it is: its `provider` is what the verb read
/// the attempt from, such as the instance it resolved, and the adapter never changes it.
#[derive(Debug)]
pub enum Reconciled<O> {
    Completed {
        ran: Ran<O>,
        observation: Observation,
    },
    /// Pending, absent or unknown, made by [`Reconciled::pending`], [`Reconciled::absent`],
    /// [`Reconciled::absent_from_state`], [`Reconciled::unknown`] or
    /// [`Reconciled::try_from`].
    NotCompleted(NotCompleted),
}

/// A disposition that is not completed ([`Reconciled::NotCompleted`]); only this crate makes
/// one, so it never holds a completed one.
#[derive(Debug)]
pub struct NotCompleted(Disposition);

impl<O> Reconciled<O> {
    /// The provider has not settled the attempt yet ([`Disposition::Pending`]).
    pub fn pending(observation: Observation, retry: SignedDuration) -> Self {
        Reconciled::NotCompleted(NotCompleted(Disposition::Pending { observation, retry }))
    }

    /// An absence the provider's record of attempts proves ([`Disposition::absent`]).
    pub fn absent(observation: Observation, revision: impl Into<String>) -> Self {
        Reconciled::NotCompleted(NotCompleted(Disposition::absent(observation, revision)))
    }

    /// An absence the target's state proves ([`Disposition::absent_from_state`]).
    pub fn absent_from_state(observation: Observation, revision: impl Into<String>) -> Self {
        Reconciled::NotCompleted(NotCompleted(Disposition::absent_from_state(
            observation,
            revision,
        )))
    }

    /// The provider cannot say ([`Disposition::Unknown`]).
    pub fn unknown(observation: Observation) -> Self {
        Reconciled::NotCompleted(NotCompleted(Disposition::Unknown { observation }))
    }
}

/// A disposition the verb read from elsewhere, such as a provider's own lookup: any but a
/// completed one, which is given back so the verb answers [`Reconciled::Completed`] with its
/// run instead.
impl<O> TryFrom<Disposition> for Reconciled<O> {
    type Error = Disposition;

    fn try_from(disposition: Disposition) -> Result<Self, Disposition> {
        match disposition {
            Disposition::Completed { .. } => Err(disposition),
            Disposition::Pending { .. }
            | Disposition::Absent { .. }
            | Disposition::Unknown { .. } => {
                Ok(Reconciled::NotCompleted(NotCompleted(disposition)))
            }
        }
    }
}

mod sealed {
    pub trait Sealed {}
}

/// How the kernel's driver runs a verb ([`Verb::Mode`]): [`Plain`] or [`Asks`].
pub trait Mode: sealed::Sealed + Send + Sync + 'static {}

/// A verb that answers with a receipt: the kernel's driver runs [`Verb::run`].
#[derive(Debug, Clone, Copy)]
pub enum Plain {}

/// An [`Interactive`] verb: the kernel's driver runs [`Interactive::step`], and a caller
/// outside it [`Verb::run`].
#[derive(Debug, Clone, Copy)]
pub enum Asks {}

impl sealed::Sealed for Plain {}
impl sealed::Sealed for Asks {}
impl Mode for Plain {}
impl Mode for Asks {}

/// A verb adapted to the kernel's handler traits, as its mode `M` says. Each receipt names
/// the provider the kernel ran the call on ([`EffectCall::provider`], the declaration's
/// instance for the call's arguments), unless the run names its own ([`Ran::provider`]).
pub struct Typed<V, M = Plain> {
    verb: Arc<V>,
    mode: PhantomData<fn() -> M>,
}

impl<V, M> std::fmt::Debug for Typed<V, M>
where
    V: Verb,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Typed").field("verb", &V::NAME).finish()
    }
}

impl<V: Verb, M> Typed<V, M> {
    pub(crate) fn new(verb: Arc<V>) -> Self {
        Self {
            verb,
            mode: PhantomData,
        }
    }

    /// The verb's input from `arguments`, or the verb's failure that says they do not read
    /// ([`Verb::unreadable`]).
    fn input(arguments: &Value) -> Result<V::Input, EffectError> {
        serde_json::from_value(arguments.clone()).map_err(|e| V::unreadable(Unreadable(e)).into())
    }

    /// Runs [`Verb::run`] and answers with its receipt.
    fn ran<'a>(&'a self, call: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let input = Self::input(call.arguments)?;
            let provider = call.provider;
            let ran = self.verb.run(input, call).await.map_err(Into::into)?;
            ran.receipt(provider, V::NAME)
        })
    }
}

impl<V: Verb<Mode = Plain>> Execute for Typed<V, Plain> {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.ran(call)
    }
}

impl<V: Interactive> Execute for Typed<V, Asks> {
    /// A caller outside the kernel's driver: the verb's [`Interactive::undriven`] refusal,
    /// before the arguments are read, or else [`Verb::run`].
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        match self.verb.undriven() {
            Some(refused) => Box::pin(async move { Err(refused.into()) }),
            None => self.ran(call),
        }
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            let input = Self::input(call.arguments)?;
            let provider = call.provider;
            let answer = self
                .verb
                .step(input, call, latest)
                .await
                .map_err(Into::into)?;
            Ok(match answer {
                Answer::Done(ran) => Interacted::Done(ran.receipt(provider, V::NAME)?),
                Answer::Checked(checked) => Interacted::Checked(checked),
                Answer::Ask(request) => Interacted::Ask(request),
                Answer::Await(wait) => Interacted::Await(wait),
                Answer::Stepped(ran, step) => {
                    Interacted::Stepped(Box::new((ran.receipt(provider, V::NAME)?, step)))
                }
            })
        })
    }
}

fn reconciled<'a, V: Reconcile, M>(
    typed: &'a Typed<V, M>,
    call: EffectCall<'a>,
) -> EffectFuture<'a, Result<Disposition, EffectError>> {
    Box::pin(async move {
        let input = Typed::<V, M>::input(call.arguments)?;
        let provider = call.provider;
        match typed
            .verb
            .reconcile(input, call)
            .await
            .map_err(Into::into)?
        {
            Reconciled::Completed { ran, observation } => Ok(Disposition::Completed {
                outcome: ran.receipt(provider, V::NAME)?,
                observation,
            }),
            Reconciled::NotCompleted(NotCompleted(disposition)) => Ok(disposition),
        }
    })
}

impl<V: Reconcile<Mode = Plain>> Reconcilable for Typed<V, Plain> {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        reconciled(self, call)
    }

    fn class(&self, arguments: &Value) -> ProviderClass {
        self.verb.provider_class(arguments)
    }
}

impl<V: Reconcile<Mode = Asks> + Interactive> Reconcilable for Typed<V, Asks> {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        reconciled(self, call)
    }

    fn class(&self, arguments: &Value) -> ProviderClass {
        self.verb.provider_class(arguments)
    }
}
