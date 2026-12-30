//! The verb standard (development-loop-plan.md, "Phase 5: the verb standard"): a capability
//! defined once, as a type that implements [`Verb`]. Its typed input and output give the
//! decoder and both schema documents, its effect class is a type, its refusals are one
//! failure type, and its selection guidance is required.
//!
//! [`Typed`] adapts a verb to the kernel's object-safe handler traits, so the registry still
//! holds a [`sw_kernel_types::CapabilityDecl`] and a bundle's capabilities, which arrive as data,
//! are untouched. [`declare`] starts a [`Draft`]; [`complete`] turns a complete draft into the
//! declaration. A reconcilable write is complete only once `.recovery(..)` gave it its
//! interrupted histories, and `.recovery(..)` exists only for a reconcilable write. The
//! registry's own refusal stays as the second check.
//!
//! A verb names its effect class:
//!
//! ```compile_fail,E0046
//! // error[E0046]: not all trait items implemented, missing: `Class`
//! use sw_verb::{Described, Ran, Unreadable, Verb};
//! use sw_kernel_types::{EffectCall, EffectError};
//!
//! struct Fails;
//! impl From<Unreadable> for Fails {
//!     fn from(_: Unreadable) -> Self { Fails }
//! }
//! impl From<Fails> for EffectError {
//!     fn from(_: Fails) -> Self { unimplemented!() }
//! }
//! struct NoClass;
//! impl Verb for NoClass {
//!     const NAME: &'static str = "test.no-class.v1";
//!     type Input = ();
//!     type Output = ();
//!     type Failure = Fails;
//!     type Mode = sw_verb::Plain;
//!     fn describe() -> Described { Described::new("Nothing.", "Never.") }
//!     async fn run(&self, _: (), _: EffectCall<'_>) -> Result<Ran<()>, Fails> { unimplemented!() }
//! }
//! ```
//!
//! A reconcilable write is not registered without its interrupted histories:
//!
//! ```compile_fail,E0277
//! // error[E0277]: a reconcilable write needs `.recovery(..)` before it is registered
//! # use sw_verb::{Described, Ran, Reconcile, ReconcilableWrite, Reconciled, Unreadable, Verb};
//! # use sw_kernel_types::{EffectCall, EffectError, ProviderClass};
//! # struct Fails;
//! # impl From<Unreadable> for Fails { fn from(_: Unreadable) -> Self { Fails } }
//! # impl From<Fails> for EffectError { fn from(_: Fails) -> Self { unimplemented!() } }
//! # struct Write;
//! # impl Verb for Write {
//! #     const NAME: &'static str = "test.write.v1";
//! #     type Input = ();
//! #     type Output = ();
//! #     type Class = ReconcilableWrite;
//! #     type Failure = Fails;
//! #     type Mode = sw_verb::Plain;
//! #     fn describe() -> Described { Described::new("Nothing.", "Never.") }
//! #     async fn run(&self, _: (), _: EffectCall<'_>) -> Result<Ran<()>, Fails> { unimplemented!() }
//! # }
//! # impl Reconcile for Write {
//! #     async fn reconcile(&self, _: (), _: EffectCall<'_>) -> Result<Reconciled<()>, Fails> { unimplemented!() }
//! #     fn provider_class(&self, _: &serde_json::Value) -> ProviderClass { ProviderClass::EvidenceOnly }
//! # }
//! let decl = sw_verb::complete(sw_verb::declare(Write, "test"));
//! ```
//!
//! and `.recovery(..)` is offered to nothing else:
//!
//! ```compile_fail,E0599
//! // error[E0599]: the method `recovery` exists for struct `Draft<Read>`, but its trait
//! // bounds were not satisfied
//! # use sw_verb::{Described, Ran, RepeatableRead, Unreadable, Verb};
//! # use sw_kernel_types::{EffectCall, EffectError};
//! # struct Fails;
//! # impl From<Unreadable> for Fails { fn from(_: Unreadable) -> Self { Fails } }
//! # impl From<Fails> for EffectError { fn from(_: Fails) -> Self { unimplemented!() } }
//! # struct Read;
//! # impl Verb for Read {
//! #     const NAME: &'static str = "test.read.v1";
//! #     type Input = ();
//! #     type Output = ();
//! #     type Class = RepeatableRead;
//! #     type Failure = Fails;
//! #     type Mode = sw_verb::Plain;
//! #     fn describe() -> Described { Described::new("Nothing.", "Never.") }
//! #     async fn run(&self, _: (), _: EffectCall<'_>) -> Result<Ran<()>, Fails> { unimplemented!() }
//! # }
//! let draft = sw_verb::declare(Read, "test").recovery(todo!());
//! ```
//!
//! An interactive verb is run by its step, so it names the mode that says so; an
//! interactive verb whose mode is plain, which the kernel's driver would run without its
//! step, does not compile:
//!
//! ```compile_fail,E0271
//! // error[E0271]: type mismatch resolving `<Lend as Verb>::Mode == Asks`
//! # use sw_verb::{Answer, Described, IdempotentWrite, Interactive, Ran, Unreadable, Verb};
//! # use sw_kernel_types::{EffectCall, EffectError, InteractionReply};
//! # struct Fails;
//! # impl From<Unreadable> for Fails { fn from(_: Unreadable) -> Self { Fails } }
//! # impl From<Fails> for EffectError { fn from(_: Fails) -> Self { unimplemented!() } }
//! struct Lend;
//! impl Verb for Lend {
//!     const NAME: &'static str = "test.lend.v1";
//!     type Input = ();
//!     type Output = ();
//!     type Class = IdempotentWrite;
//!     type Failure = Fails;
//!     type Mode = sw_verb::Plain;
//!     fn describe() -> Described { Described::new("Lend.", "Never.") }
//!     async fn run(&self, _: (), _: EffectCall<'_>) -> Result<Ran<()>, Fails> { unimplemented!() }
//! }
//! impl Interactive for Lend {
//!     async fn step(&self, _: (), _: EffectCall<'_>, _: Option<&InteractionReply>)
//!         -> Result<Answer<()>, Fails> { unimplemented!() }
//! }
//! ```
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod adapter;
mod class;
mod describe;
mod draft;
pub mod laws;
pub mod reasons;
mod redact;
pub mod schema;
pub mod snapshot;
pub mod text;
mod variants;

use std::future::Future;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sw_kernel_types::{EffectCall, EffectError, InteractionReply, ProviderClass, Receipt};

pub use adapter::{Answer, Asks, Mode, NotCompleted, Plain, Reconciled, Typed};
pub use class::{
    Class, IdempotentWrite, NoHistory, NonReplayable, ReconcilableWrite, RepeatableRead,
};
pub use describe::Described;
pub use draft::{
    AfterEffect, Complete, Draft, Invalid, Options, Proven, Recovery, Unproven, complete, declare,
};
/// The schema derivation this crate pins, as `schemars1`: a verb's types derive
/// `JsonSchema` with `#[schemars(crate = "sw_verb::schemars")]`.
pub use schemars1 as schemars;
pub use variants::Variant;

/// A capability defined once: its name, typed input and output, effect class, failure,
/// selection guidance and effect.
pub trait Verb: Send + Sync + Sized + 'static {
    /// The capability's name, the one literal a family holds for it.
    const NAME: &'static str;
    /// What it is called with; its schema is the input schema admission checks. Its Rust name
    /// reaches clients: serde names the type in a refusal ("invalid length 1, expected struct
    /// BorrowArguments with 2 elements"), so a converted family keeps the old struct's name.
    type Input: DeserializeOwned + schemars1::JsonSchema + Send;
    /// What its result carries beside its state; it serialises to a JSON object.
    type Output: Serialize + schemars1::JsonSchema + Send;
    /// Its effect class, one of the kernel's four.
    type Class: Class;
    /// Everything it can refuse with, an argument that does not read included.
    type Failure: From<Unreadable> + Into<EffectError> + Send;
    /// How the kernel's driver runs it: [`Plain`] runs [`Verb::run`]; [`Asks`] runs
    /// [`Interactive::step`], and only a verb that implements [`Interactive`] may name it.
    /// The declaration follows from it, so an interactive verb cannot be declared as a
    /// plain one and have its step never called.
    type Mode: Mode;

    /// What it does and when to use it, which the registry View, the MCP export and the
    /// generated skills read.
    fn describe() -> Described;

    /// The failure for arguments that do not read as [`Verb::Input`]. By default it is the
    /// family's own, `Self::Failure::from(e)`; a verb whose old handler worded that refusal
    /// otherwise answers with its own here, so a family keeps one failure type and needs no
    /// wrapper for each verb.
    fn unreadable(e: Unreadable) -> Self::Failure {
        e.into()
    }

    /// Runs the effect.
    fn run<'a>(
        &'a self,
        input: Self::Input,
        call: EffectCall<'a>,
    ) -> impl Future<Output = Result<Ran<Self::Output>, Self::Failure>> + Send + 'a;
}

/// A reconcilable write: it runs, and it answers about an attempt identity
/// ([`sw_kernel_types::Reconcilable`]).
pub trait Reconcile: Verb<Class = ReconcilableWrite> {
    /// What the provider holds for the call's attempt. An effect that happened answers
    /// [`Reconciled::Completed`] with its run, whose receipt names the call's provider unless
    /// the run names its own ([`Ran::provider`]); any other answer is made with
    /// [`Reconciled::absent`], [`Reconciled::pending`], [`Reconciled::unknown`] or
    /// `Reconciled::try_from(disposition)`, which refuses a completed one.
    fn reconcile<'a>(
        &'a self,
        input: Self::Input,
        call: EffectCall<'a>,
    ) -> impl Future<Output = Result<Reconciled<Self::Output>, Self::Failure>> + Send + 'a;

    /// The class of the provider an attempt with these raw `arguments` is asked about
    /// ([`sw_kernel_types::Reconcilable::class`]). It reads the raw arguments, not the typed
    /// input, because the class is part of the recovery revision every Operation in flight
    /// pinned: a family converting a handler computes it exactly as the old handler did,
    /// from the same arguments, so an input type stricter than its schema cannot change a
    /// revision.
    fn provider_class(&self, arguments: &Value) -> ProviderClass;
}

/// A verb whose effect may answer with something other than a receipt: a person's
/// interaction, a check, a wait on a subject, or a workspace step. The kernel's driver
/// calls [`Interactive::step`].
///
/// A caller outside the driver, which the kernel never is for such a verb, is answered in one
/// of two ways, as the old handler's `execute` answered it:
///
/// - [`Interactive::undriven`] names a failure, and the call is refused with it before its
///   arguments are read, as a handler whose `execute` refused at once did;
/// - otherwise the arguments are read and [`Verb::run`] runs, as a handler whose `execute`
///   ran its step did: such a `run` steps once and takes [`Answer::done`], refusing anything
///   else.
pub trait Interactive: Verb<Mode = Asks> {
    fn step<'a>(
        &'a self,
        input: Self::Input,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> impl Future<Output = Result<Answer<Self::Output>, Self::Failure>> + Send + 'a;

    /// The refusal a caller outside the kernel's driver gets before its arguments are read,
    /// or `None`, the default, to read them and run [`Verb::run`].
    fn undriven(&self) -> Option<Self::Failure> {
        None
    }
}

/// The input of a verb whose handler never read its arguments. Its schema is an object with
/// no members, `{"type": "object", "additionalProperties": false}`, which admission holds a
/// call to; its decoder accepts anything, so a call that reaches the handler directly is
/// answered as before it was typed rather than refused with an argument error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, schemars1::JsonSchema)]
#[schemars(crate = "schemars1")]
#[serde(deny_unknown_fields)]
pub struct NoArguments {}

impl<'de> serde::Deserialize<'de> for NoArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| NoArguments {})
    }
}

/// Arguments that do not read as the verb's input: serde's account of why.
///
/// Its `Display` is serde's message, which quotes what the arguments held: `invalid type:
/// string "ghp_...", expected a boolean`, `unknown field `...``, `unknown variant `...``. A
/// family whose inputs can hold a secret (a token, a password, a one-time code, a key) must
/// not put that text in a refusal, a log line or an error chain: it uses
/// [`Unreadable::redacted`], which keeps the kind of error and what was expected and drops
/// every value the arguments held. A family whose refusal text is already pinned by its golden
/// table and whose inputs hold no secret keeps `Display`.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Unreadable(#[from] pub serde_json::Error);

impl Unreadable {
    /// serde's message with every value from the arguments replaced by `<redacted>`, for the
    /// shapes serde words itself: an invalid type or value (its kind kept), an unknown field
    /// or variant (its name redacted), an invalid length (the count redacted), and a missing
    /// or duplicate field. What was expected, which comes from the input type, stays.
    ///
    /// Any other message, such as a hand-written decoder's `Error::custom`, a `try_from`
    /// conversion's error, `Unexpected::Other` or another crate's parse error, is withheld
    /// whole: the rendering is a fixed phrase with serde_json's category of error alone
    /// (`data`, `syntax`, `eof` or `io`). It names no line or column: arguments decoded with
    /// `from_value` have none, and in text they would place the error inside a value and so
    /// tell its length.
    ///
    /// serde_json does not say where in the arguments the error is, so the rendering names no
    /// member: that needs `serde_path_to_error`, which the workspace does not pin.
    pub fn redacted(&self) -> String {
        redact::message(&self.0.to_string()).unwrap_or_else(|| {
            let category = match self.0.classify() {
                serde_json::error::Category::Io => "io",
                serde_json::error::Category::Syntax => "syntax",
                serde_json::error::Category::Data => "data",
                serde_json::error::Category::Eof => "eof",
            };
            format!("the arguments do not read ({category} error; its text is withheld)")
        })
    }
}

/// What an effect that ran returns: its typed output, its provider-native answer as
/// evidence, one sentence for a person, the resource Generation it left, and the provider
/// its receipt names when that is not the one the call ran on.
#[derive(Debug, Clone, PartialEq)]
pub struct Ran<O> {
    pub output: O,
    pub native: Value,
    pub summary: String,
    pub resource_generation: Option<u64>,
    /// The provider the receipt names, or `None` for the call's own
    /// ([`EffectCall::provider`], the instance the kernel ran it on).
    pub provider: Option<Provider>,
}

impl<O> Ran<O> {
    /// A run that left no resource Generation, whose receipt names the call's provider.
    pub fn new(output: O, native: Value, summary: impl Into<String>) -> Self {
        Self {
            output,
            native,
            summary: summary.into(),
            resource_generation: None,
            provider: None,
        }
    }

    /// The run with its receipt naming `provider` instead of the call's. The kernel journals
    /// a receipt's provider, and a read's View rows, coverage and federation origin take it
    /// as their source, so a verb names its own only where its old handler named another:
    /// the instance it resolved, or a source other than the instance it ran on.
    #[must_use]
    pub fn provider(mut self, provider: Provider) -> Self {
        self.provider = Some(provider);
        self
    }

    /// The run with its receipt naming `name` exactly as written, the empty string included,
    /// instead of the call's. It exists only to keep byte-identical a receipt that a handler
    /// wrote before it was a verb, such as one naming an instance taken from arguments that
    /// admission let be empty: the receipt's provider is journalled, and a View fold and a
    /// recovery read it. Any other verb names its provider with [`Ran::provider`] and
    /// [`Provider::new`], which refuses an empty name. This is the one way to an empty
    /// [`Provider`], and it is kept on `Ran` so that `Provider::new` still refuses one for
    /// every other caller.
    #[must_use]
    pub fn provider_as_written(mut self, name: impl Into<String>) -> Self {
        self.provider = Some(Provider(name.into()));
        self
    }
}

/// The provider a run names for its receipt ([`Ran::provider`]): [`Provider::new`] makes none
/// that is empty, since the kernel journals it, a View fold would fall back from an empty one
/// without a word, and an export would print a receipt from nobody. A verb that resolves a
/// name it cannot be sure of meets the empty case where it makes one, and answers with its
/// own failure there. The one exception is [`Ran::provider_as_written`], which keeps a
/// receipt an old handler wrote, empty or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider(String);

impl Provider {
    /// `name` as a provider, or [`EmptyProvider`] when it is empty.
    pub fn new(name: impl Into<String>) -> Result<Self, EmptyProvider> {
        let name = name.into();
        if name.is_empty() {
            Err(EmptyProvider)
        } else {
            Ok(Self(name))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A provider that is empty, which no receipt may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a receipt's provider is empty")]
pub struct EmptyProvider;

impl<O: Serialize> Ran<O> {
    /// A run whose `native` evidence mirrors its serialised typed `output`.
    pub fn from_output(output: O, summary: impl Into<String>) -> Result<Self, serde_json::Error> {
        let native = serde_json::to_value(&output)?;
        Ok(Self::new(output, native, summary))
    }

    /// The receipt the kernel takes, naming the provider the run named, or else `provider`,
    /// which the adapter passes as the call's. An output that does not serialise to a JSON
    /// object fails the effect.
    pub fn receipt(self, provider: &str, verb: &str) -> Result<Receipt, EffectError> {
        Ok(Receipt {
            provider: self
                .provider
                .map_or_else(|| provider.to_owned(), |named| named.0),
            native: self.native,
            output: members(self.output, verb)?,
            summary: self.summary,
            resource_generation: self.resource_generation,
        })
    }
}

fn members<O: Serialize>(output: O, verb: &str) -> Result<Map<String, Value>, EffectError> {
    match serde_json::to_value(output) {
        Ok(Value::Object(members)) => Ok(members),
        Ok(other) => Err(not_an_object(verb, &format!("it is {other}"))),
        Err(e) => Err(not_an_object(verb, &e.to_string())),
    }
}

fn not_an_object(verb: &str, why: &str) -> EffectError {
    EffectError::new(
        sw_kernel_types::Code::Failed,
        sw_kernel_types::reason::SW_EFFECT_FAILED,
        format!("{verb}'s output is not a JSON object: {why}"),
    )
}

#[doc(hidden)]
pub mod __private {
    pub use sw_kernel_types::Reason;
    pub use sw_kernel_types::next::{Hint, hint};
    pub use sw_kernel_types::reason::{Class, permanent, transient};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct SampleOutput {
        count: u32,
        label: &'static str,
    }

    #[test]
    fn ran_from_output_mirrors_serialized_output_into_native() {
        let ran = Ran::from_output(
            SampleOutput {
                count: 2,
                label: "ok",
            },
            "two ok",
        )
        .expect("serialize sample output");
        assert_eq!(ran.native, serde_json::json!({"count": 2, "label": "ok"}));
        assert_eq!(ran.summary, "two ok");
    }
}
