//! A verb through its draft, the registry and the adapter: the declaration has the defaults
//! of a hand-made one, the schemas its types derive, the class its type names and the
//! descriptor it describes; an argument that does not read is the verb's own failure; an
//! output becomes the receipt's members; and a reconcilable write with its histories is one
//! the registry accepts.
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{
    Attempt, CannotPerform, CapabilityDecl, CapabilityName, Code, DaemonId, DaemonIdentity,
    DispositionKind, Effect, EffectCall, EffectClass, EffectError, IntentKey, Interacted,
    Observation, ProviderClass, Reason, RegistryBuilder, SchemaDoc,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    AfterEffect, Answer, Described, IdempotentWrite, Interactive, Ran, ReconcilableWrite,
    Reconcile, Reconciled, Recovery, Unreadable, Verb, complete, declare,
};

/// Polls a future that is ready at once.
fn now<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future was not ready"),
    }
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("the arguments do not read: {0}")]
    Unreadable(#[from] Unreadable),
    #[error("{0} is busy")]
    Busy(String),
}

impl From<Failure> for EffectError {
    fn from(failure: Failure) -> Self {
        let (reason, retryable) = match &failure {
            Failure::Unreadable(_) => (sw_kernel::reason::SW_INTENT_ARGUMENTS, false),
            Failure::Busy(_) => (Reason::new("SW_TEST_BUSY"), true),
        };
        EffectError {
            code: Code::Failed,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct TouchArguments {
    #[schemars(length(min = 1))]
    machine: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
struct Touched {
    #[schemars(schema_with = "sw_verb::schema::object")]
    touch: Value,
}

struct Touch;

impl Verb for Touch {
    const NAME: &'static str = "test.touch.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new("Touch a machine.", "A machine needs touching.")
            .example(json!({"machine": "m"}))
            .arguments(&[("machine", "The machine.")])
    }

    async fn run(&self, input: TouchArguments, _: EffectCall<'_>) -> Result<Ran<Touched>, Failure> {
        if input.machine == "busy" {
            return Err(Failure::Busy(input.machine));
        }
        let touch = json!({"machine": input.machine});
        Ok(Ran::new(Touched { touch }, json!({}), "Touched."))
    }
}

fn call<T>(arguments: &Value, run: impl FnOnce(EffectCall<'_>) -> T) -> T {
    call_on("elsewhere", arguments, run)
}

/// Runs `run` on a call the kernel ran on `provider`.
fn call_on<T>(provider: &str, arguments: &Value, run: impl FnOnce(EffectCall<'_>) -> T) -> T {
    let attempt: Attempt = serde_json::from_value(
        json!({"operation": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "restart": 0, "fence": 1}),
    )
    .expect("an attempt");
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1));
    let key = IntentKey::new("k").expect("a key");
    let capability = CapabilityName::new("test.touch.v1").expect("a name");
    let context = sw_kernel::ContextId::default();
    run(EffectCall {
        attempt: &attempt,
        daemon: &daemon,
        capability: &capability,
        arguments,
        provider,
        fences: &[],
        children: &[],
        key: &key,
        accepted: Timestamp::UNIX_EPOCH,
        leases: &[],
        steps: &[],
        missing: &[],
        delegation: None,
        context: &context,
    })
}

fn handler(decl: &CapabilityDecl) -> std::sync::Arc<dyn sw_kernel::Execute> {
    match &decl.effect {
        Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h) => {
            h.clone()
        }
        Effect::ReconcilableWrite(h) => {
            let h: std::sync::Arc<dyn sw_kernel::Reconcilable> = h.clone();
            h
        }
    }
}

#[test]
fn a_declaration_has_a_hand_made_ones_defaults_and_the_verbs_own_members() {
    let decl = complete(declare(Touch, "touches")).expect("a declaration");
    let input = r#"{"type":"object","required":["machine"],"additionalProperties":false,"properties":{"machine":{"type":"string","minLength":1}}}"#;
    let output = r#"{"type":"object","properties":{"touch":{"type":"object"}}}"#;
    let mut by_hand = CapabilityDecl::new(
        CapabilityName::new("test.touch.v1").expect("a name"),
        SchemaDoc::parse(input).expect("a schema"),
        SchemaDoc::parse(output).expect("a schema"),
        decl.effect.clone(),
        "touches",
    );
    by_hand.describe = Touch::describe().into();
    assert_eq!(format!("{decl:?}"), format!("{by_hand:?}"));
    assert_eq!(decl.class(), EffectClass::IdempotentWrite);
    assert_eq!(
        decl.describe.use_when.as_deref(),
        Some("A machine needs touching.")
    );
}

#[test]
fn the_options_set_only_what_they_name() {
    let decl = complete(declare(Touch, "touches").options(|o| {
        o.timeout = jiff::SignedDuration::from_mins(1);
        o.resource = Some("/machine".into());
    }))
    .expect("a declaration");
    assert_eq!(decl.timeout, jiff::SignedDuration::from_mins(1));
    assert_eq!(
        decl.resource.and_then(|r| r.pointer().map(str::to_owned)),
        Some("/machine".to_owned())
    );
    assert_eq!(decl.publishes, ["operation"]);
}

#[test]
fn the_adapter_decodes_runs_and_answers_as_the_kernel_reads_it() {
    let decl = complete(declare(Touch, "touches")).expect("a declaration");
    let h = handler(&decl);
    let receipt = call(&json!({"machine": "m"}), |c| now(h.execute(c))).expect("a receipt");
    assert_eq!(
        receipt.provider, "elsewhere",
        "the provider the kernel ran the call on, not the declared one"
    );
    assert_eq!(
        Value::Object(receipt.output),
        json!({"touch": {"machine": "m"}})
    );
    assert_eq!(receipt.summary, "Touched.");
    let unread = call(&json!({"machine": "m", "x": 1}), |c| now(h.execute(c)));
    assert_eq!(
        unread,
        Err(EffectError {
            code: Code::Failed,
            reason: sw_kernel::reason::SW_INTENT_ARGUMENTS,
            message: "the arguments do not read: unknown field `x`, expected `machine`".into(),
            chain: Vec::new(),
            retryable: false,
        })
    );
    let busy = call(&json!({"machine": "busy"}), |c| now(h.interact(c, None)));
    assert!(matches!(
        busy,
        Err(EffectError {
            retryable: true,
            ..
        })
    ));
}

/// A wait the driver runs, which a caller outside it is refused.
struct Wait;

impl Verb for Wait {
    const NAME: &'static str = "test.wait.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Asks;

    fn describe() -> Described {
        Described::new("Wait.", "Never directly: a test runs it.")
    }

    async fn run(
        &self,
        input: TouchArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Touched>, Failure> {
        match self.step(input, call, None).await? {
            Answer::Done(ran) => Ok(ran),
            _ => Err(Failure::Busy("the driver".into())),
        }
    }
}

impl Interactive for Wait {
    async fn step(
        &self,
        _: TouchArguments,
        _: EffectCall<'_>,
        _: Option<&sw_kernel::InteractionReply>,
    ) -> Result<Answer<Touched>, Failure> {
        Ok(Answer::Await(sw_kernel::Await {
            on: sw_kernel::WaitSubject::Time(Timestamp::UNIX_EPOCH),
            until: Timestamp::UNIX_EPOCH,
            purpose: None,
        }))
    }
}

#[test]
fn an_interactive_verb_waits_under_the_driver_and_runs_outside_it() {
    let decl = complete(declare(Wait, "waits")).expect("a declaration");
    let h = handler(&decl);
    let args = json!({"machine": "m"});
    let waited = call(&args, |c| now(h.interact(c, None))).expect("an answer");
    assert!(matches!(waited, Interacted::Await(_)));
    let outside = call(&args, |c| now(h.execute(c)));
    assert_eq!(
        outside.map_err(|e| e.message),
        Err("the driver is busy".to_owned())
    );
}

/// A reconcilable write whose provider never received anything.
struct Write;

impl Verb for Write {
    const NAME: &'static str = "test.write.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new("Write.", "A test writes.")
    }

    async fn run(&self, input: TouchArguments, _: EffectCall<'_>) -> Result<Ran<Touched>, Failure> {
        Err(Failure::Busy(input.machine))
    }
}

impl Reconcile for Write {
    async fn reconcile(
        &self,
        _: TouchArguments,
        _: EffectCall<'_>,
    ) -> Result<Reconciled<Touched>, Failure> {
        let observation = Observation {
            provider: "writes".into(),
            native: json!({}),
        };
        Ok(Reconciled::absent(observation, "listing-1"))
    }

    fn provider_class(&self, _: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

#[test]
fn a_reconcilable_write_with_its_histories_registers() {
    let input = TouchArguments {
        machine: "m".into(),
    };
    let recovery = Recovery::new(
        0,
        &input,
        DispositionKind::Absent,
        AfterEffect::CannotPerform(CannotPerform::ScriptedLookups),
    );
    let decl = complete(declare(Write, "writes").recovery(recovery)).expect("a declaration");
    assert_eq!(decl.class(), EffectClass::ReconcilableWrite);
    assert_eq!(decl.recovery.histories.len(), 1);
    let mut registry = RegistryBuilder::new(1);
    registry.register(decl).expect("the registry accepts it");
}

#[test]
fn the_declaration_snapshot_shows_each_option_the_schema_snapshot_does_not() {
    use sw_verb::snapshot::declaration;
    let of = |set: fn(&mut sw_verb::Options)| {
        declaration(&complete(declare(Touch, "touches").options(set)).expect("a declaration"))
    };
    let plain = of(|_| {});
    assert_eq!(plain["interruptible"], json!(false));
    assert_eq!(plain["restart_limit"], json!(5));
    for (member, changed) in [
        ("interruptible", of(|o| o.interruptible = true)),
        (
            "timeout",
            of(|o| o.timeout = jiff::SignedDuration::from_mins(1)),
        ),
        ("resource", of(|o| o.resource = Some("/machine".into()))),
        ("publishes", of(|o| o.publishes = Vec::new())),
        ("steerable", of(|o| o.steerable = vec!["machine".into()])),
        (
            "when_busy",
            of(|o| o.when_busy = sw_kernel::WhenBusy::Steer),
        ),
        (
            "retention",
            of(|o| o.retention = sw_kernel::Retention::LatestOnly),
        ),
        (
            "leases",
            of(|o| {
                o.leases = vec![sw_kernel::LeaseDecl::machine(
                    sw_kernel::Mode::ExclusiveWrite,
                    "/machine",
                    jiff::SignedDuration::from_mins(30),
                )]
            }),
        ),
    ] {
        assert_ne!(plain[member], changed[member], "{member}");
        let mut rest = changed.clone();
        rest[member] = plain[member].clone();
        assert_eq!(rest, plain, "only {member} changed");
    }
    assert!(plain.get("redact").is_none());
    let redacted = of(|o| o.redact = Some(sw_kernel::ArgumentsRedact(std::sync::Arc::new(|_| {}))));
    assert_eq!(redacted["redact"], json!(true));

    assert!(plain.get("trigger_scope").is_none());
    let same_ctx_decl = complete(
        declare(Touch, "touches")
            .options(|o| o.trigger_scope = sw_kernel::TriggerScope::SameContext),
    )
    .expect("a declaration");
    assert_eq!(
        same_ctx_decl.trigger_scope,
        sw_kernel::TriggerScope::SameContext
    );
    let same_ctx_snap = declaration(&same_ctx_decl);
    assert_eq!(same_ctx_snap["trigger_scope"], json!("SameContext"));
}

/// A verb declared on `touches` whose instance is the argument `/instance`, and whose run
/// names the guest it reached when the machine is `guest`.
struct Placed;

impl Verb for Placed {
    const NAME: &'static str = "test.placed.v1";
    type Input = PlacedArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new("Touch a machine on an instance.", "A test touches one.")
    }

    async fn run(
        &self,
        input: PlacedArguments,
        _: EffectCall<'_>,
    ) -> Result<Ran<Touched>, Failure> {
        let ran = Ran::new(Touched { touch: json!({}) }, json!({}), "Touched.");
        Ok(if input.machine == "guest" {
            ran.provider(sw_verb::Provider::new("guest:m").expect("a provider"))
        } else {
            ran
        })
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct PlacedArguments {
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<String>,
}

#[test]
fn a_receipt_names_the_instance_the_kernel_ran_the_call_on_unless_the_run_names_another() {
    let decl = complete(declare(Placed, "touches").options(|o| {
        o.instance = Some("/instance".into());
    }))
    .expect("a declaration");
    let h = handler(&decl);
    for (arguments, expected) in [
        (json!({"machine": "m", "instance": "apple"}), "apple"),
        (json!({"machine": "m"}), "touches"),
        (json!({"machine": "guest", "instance": "apple"}), "guest:m"),
    ] {
        // The provider the kernel passes is the declaration's instance for the arguments
        // (sw_kernel's pipeline, EffectRequest.provider).
        let on = decl.instance_in(&arguments);
        let receipt = call_on(&on, &arguments, |c| now(h.execute(c))).expect("a receipt");
        assert_eq!(receipt.provider, expected, "{arguments}");
    }
    assert_ne!(
        decl.instance_in(&json!({"machine": "m", "instance": "apple"})),
        decl.provider
    );
}

/// An interactive verb whose step is done, or a workspace step, for a machine on an
/// instance: done names the call's provider, a step the guest it reached.
struct Stepping;

impl Verb for Stepping {
    const NAME: &'static str = "test.stepping.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Asks;

    fn describe() -> Described {
        Described::new("Step.", "Never directly: a test runs it.")
    }

    async fn run(
        &self,
        input: TouchArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Touched>, Failure> {
        self.step(input, call, None)
            .await?
            .done()
            .ok_or_else(|| Failure::Busy("the driver".into()))
    }
}

impl Interactive for Stepping {
    async fn step(
        &self,
        input: TouchArguments,
        _: EffectCall<'_>,
        _: Option<&sw_kernel::InteractionReply>,
    ) -> Result<Answer<Touched>, Failure> {
        let ran = Ran::new(Touched { touch: json!({}) }, json!({}), "Stepped.");
        let step = || sw_kernel::workspace::WorkspaceStep {
            workspace: "ws:m#app".into(),
            key: "k".into(),
            touched: Vec::new(),
            generation: 1,
            snapshot: json!({}),
        };
        Ok(match input.machine.as_str() {
            "guest" => {
                Answer::Done(ran.provider(sw_verb::Provider::new("guest:m").expect("a provider")))
            }
            "step" => Answer::Stepped(ran, step()),
            "guest-step" => Answer::Stepped(
                ran.provider(sw_verb::Provider::new("guest:m").expect("a provider")),
                step(),
            ),
            _ => Answer::Done(ran),
        })
    }
}

#[test]
fn an_interactive_steps_receipt_names_the_calls_provider_unless_its_run_names_another() {
    let decl = complete(declare(Stepping, "steps")).expect("a declaration");
    let h = handler(&decl);
    let provider_of = |machine: &str| match call_on("apple", &json!({"machine": machine}), |c| {
        now(h.interact(c, None))
    }) {
        Ok(Interacted::Done(receipt)) => receipt.provider,
        Ok(Interacted::Stepped(stepped)) => stepped.0.provider,
        other => panic!("not done: {other:?}"),
    };
    assert_eq!(provider_of("m"), "apple");
    assert_eq!(provider_of("guest"), "guest:m");
    assert_eq!(provider_of("step"), "apple");
    assert_eq!(provider_of("guest-step"), "guest:m");
    let outside =
        call_on("apple", &json!({"machine": "guest"}), |c| now(h.execute(c))).expect("a receipt");
    assert_eq!(outside.provider, "guest:m");
}

#[test]
fn a_lookups_own_disposition_passes_as_the_verb_built_it() {
    // The reconcile path is proven in tests/reconcile.rs; here a `Disposition` the verb
    // builds by hand passes as it is.
    let decl = complete(declare(Write, "writes").recovery(Recovery::new(
        0,
        &TouchArguments {
            machine: "m".into(),
        },
        DispositionKind::Absent,
        AfterEffect::CannotPerform(CannotPerform::ScriptedLookups),
    )))
    .expect("a declaration");
    let h = match &decl.effect {
        Effect::ReconcilableWrite(h) => h.clone(),
        other => panic!("not a reconcilable write: {other:?}"),
    };
    let answer = call(&json!({"machine": "m"}), |c| now(h.reconcile(c))).expect("an answer");
    assert_eq!(answer.kind(), DispositionKind::Absent);
}

/// The family's failure, and a verb that words its unreadable arguments its own way.
struct Worded;

impl Verb for Worded {
    const NAME: &'static str = "test.worded.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new("Word.", "A test words a refusal.")
    }

    fn unreadable(e: Unreadable) -> Failure {
        Failure::Busy(format!("the worded arguments ({e})"))
    }

    async fn run(&self, _: TouchArguments, _: EffectCall<'_>) -> Result<Ran<Touched>, Failure> {
        Ok(Ran::new(Touched { touch: json!({}) }, json!({}), "Worded."))
    }
}

#[test]
fn unreadable_arguments_are_the_family_refusal_unless_the_verb_words_its_own() {
    let arguments = json!({"machine": 7});
    let family = handler(&complete(declare(Touch, "touches")).expect("a declaration"));
    let refused = call(&arguments, |c| now(family.execute(c))).expect_err("refused");
    assert_eq!(refused.reason, sw_kernel::reason::SW_INTENT_ARGUMENTS);
    assert_eq!(
        refused.message,
        "the arguments do not read: invalid type: integer `7`, expected a string"
    );
    let own = handler(&complete(declare(Worded, "words")).expect("a declaration"));
    let refused = call(&arguments, |c| now(own.execute(c))).expect_err("refused");
    assert_eq!(refused.reason, Reason::new("SW_TEST_BUSY"));
    assert_eq!(
        refused.message,
        "the worded arguments (invalid type: integer `7`, expected a string) is busy"
    );
}

/// An interactive verb that a caller outside the driver is refused before its arguments are
/// read, as a workspace step's old `execute` refused.
struct OnlyDriven;

impl Verb for OnlyDriven {
    const NAME: &'static str = "test.only-driven.v1";
    type Input = TouchArguments;
    type Output = Touched;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Asks;

    fn describe() -> Described {
        Described::new("Step.", "Never directly: a test runs it.")
    }

    async fn run(&self, _: TouchArguments, _: EffectCall<'_>) -> Result<Ran<Touched>, Failure> {
        unreachable!("undriven answers first")
    }
}

impl Interactive for OnlyDriven {
    async fn step(
        &self,
        _: TouchArguments,
        _: EffectCall<'_>,
        _: Option<&sw_kernel::InteractionReply>,
    ) -> Result<Answer<Touched>, Failure> {
        Ok(Answer::Done(Ran::new(
            Touched { touch: json!({}) },
            json!({}),
            "Stepped.",
        )))
    }

    fn undriven(&self) -> Option<Failure> {
        Some(Failure::Busy("a step runs through interact; it".into()))
    }
}

#[test]
fn an_undriven_refusal_comes_before_the_arguments_are_read() {
    let h = handler(&complete(declare(OnlyDriven, "steps")).expect("a declaration"));
    for arguments in [
        json!({"machine": "m"}),
        json!({"machine": 7}),
        json!([1, 2]),
    ] {
        let refused = call(&arguments, |c| now(h.execute(c))).expect_err("refused");
        assert_eq!(
            refused.message, "a step runs through interact; it is busy",
            "{arguments}"
        );
    }
    // The driver still reads them.
    let unread = call(&json!({"machine": 7}), |c| now(h.interact(c, None)));
    assert_eq!(
        unread.map_err(|e| e.reason).err(),
        Some(sw_kernel::reason::SW_INTENT_ARGUMENTS)
    );
    // With no undriven refusal, the arguments are read first: serde's refusal.
    let waits = handler(&complete(declare(Wait, "waits")).expect("a declaration"));
    let unread = call(&json!({"machine": 7}), |c| now(waits.execute(c)));
    assert_eq!(
        unread.map_err(|e| e.message).err().as_deref(),
        Some("the arguments do not read: invalid type: integer `7`, expected a string")
    );
}

#[test]
fn a_run_cannot_name_an_empty_provider() {
    assert_eq!(sw_verb::Provider::new(""), Err(sw_verb::EmptyProvider));
    let named = sw_verb::Provider::new("guest:m").expect("a provider");
    assert_eq!(named.as_str(), "guest:m");
    let receipt = Ran::new(Touched { touch: json!({}) }, json!({}), "Touched.")
        .provider(named)
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(receipt.provider, "guest:m");
}

#[test]
fn a_run_may_keep_a_provider_as_an_old_handler_wrote_it() {
    let touched = || Ran::new(Touched { touch: json!({}) }, json!({}), "Touched.");
    // Empty, as an old receipt wrote it for an instance the arguments left empty.
    let empty = touched()
        .provider_as_written("")
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(empty.provider, "");
    let written = touched()
        .provider_as_written("fc")
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(written.provider, "fc");
    // The last of the two forms a run names wins.
    let named = sw_verb::Provider::new("guest:m").expect("a provider");
    let renamed = touched()
        .provider_as_written("")
        .provider(named.clone())
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(renamed.provider, "guest:m");
    let rewritten = touched()
        .provider(named)
        .provider_as_written("")
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(rewritten.provider, "");
    // Neither: the call's.
    let own = touched()
        .receipt("apple", "test.touch.v1")
        .expect("a receipt");
    assert_eq!(own.provider, "apple");
}
