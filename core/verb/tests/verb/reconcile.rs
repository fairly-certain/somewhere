//! A reconcilable write through the adapter, as the kernel drives it: its lookup answers with
//! the verb's disposition; its provider class is read from the raw arguments, decodable or
//! not, so it is what the old handler read; its own histories reach the registry as a
//! hand-built `RecoveryDecl` would; and an earlier revision's history, worked out from the
//! draft, names the revision a hand-built declaration of the same verb gives.
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{
    Attempt, CapabilityDecl, CapabilityName, Chain, Code, DaemonId, DaemonIdentity, Disposition,
    DispositionKind, Effect, EffectCall, EffectError, HistoryOf, IntentKey, InterruptedHistory,
    Interruption, Observation, ProviderClass, Reconcilable, RecoveryDecl, RegistryBuilder,
    SchemaDoc,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    AfterEffect, Described, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Recovery,
    Unreadable, Verb, complete, declare,
};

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
#[error("the arguments do not read: {0}")]
struct Failure(#[from] Unreadable);

impl From<Failure> for EffectError {
    fn from(failure: Failure) -> Self {
        EffectError::new(
            Code::Failed,
            sw_kernel::reason::SW_INTENT_ARGUMENTS,
            failure.to_string(),
        )
    }
}

/// Stricter than its schema would need to be for the class: an `instance` member is refused.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct MakeArguments {
    #[schemars(length(min = 1))]
    machine: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
struct Made {
    #[schemars(schema_with = "sw_verb::schema::string")]
    machine: String,
}

struct Make;

impl Verb for Make {
    const NAME: &'static str = "test.make.v1";
    type Input = MakeArguments;
    type Output = Made;
    type Class = ReconcilableWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new("Make a machine.", "A test makes one.")
    }

    async fn run(&self, input: MakeArguments, _: EffectCall<'_>) -> Result<Ran<Made>, Failure> {
        let machine = input.machine;
        Ok(Ran::new(Made { machine }, json!({}), "Made."))
    }
}

/// The class an old handler read: authoritative on the instance `apple`, from the raw
/// arguments.
fn old_class(arguments: &Value) -> ProviderClass {
    match arguments.get("instance").and_then(Value::as_str) {
        Some("apple") => ProviderClass::Authoritative {
            chain: Chain::new(["launchd"]).expect("a chain"),
        },
        _ => ProviderClass::EvidenceOnly,
    }
}

impl Reconcile for Make {
    async fn reconcile(
        &self,
        input: MakeArguments,
        _: EffectCall<'_>,
    ) -> Result<Reconciled<Made>, Failure> {
        let observation = Observation {
            provider: "makes".into(),
            native: json!({"machine": input.machine}),
        };
        // A machine named `done` was made: the lookup answers with its run, and one named
        // `guest` was made by the guest, which its receipt names.
        let machine = input.machine.clone();
        let ran = Ran::new(Made { machine }, json!({}), "Made.");
        Ok(match input.machine.as_str() {
            "done" => Reconciled::Completed { ran, observation },
            "guest" => Reconciled::Completed {
                ran: ran.provider(sw_verb::Provider::new("guest:m").expect("a provider")),
                observation,
            },
            "hand" => match Reconciled::try_from(Disposition::Completed {
                outcome: sw_kernel::Receipt {
                    provider: "by-hand".into(),
                    native: json!({}),
                    output: serde_json::Map::new(),
                    summary: "Made.".into(),
                    resource_generation: None,
                },
                observation,
            }) {
                Ok(passed) => passed,
                Err(completed) => Reconciled::Completed {
                    ran,
                    observation: match completed {
                        Disposition::Completed { observation, .. } => observation,
                        _ => unreachable!("it gave the completed one back"),
                    },
                },
            },
            _ => Reconciled::absent(observation, format!("listing-{}", input.machine)),
        })
    }

    fn provider_class(&self, arguments: &Value) -> ProviderClass {
        old_class(arguments)
    }
}

fn call<T>(arguments: &Value, run: impl FnOnce(EffectCall<'_>) -> T) -> T {
    call_on("makes", arguments, run)
}

fn call_on<T>(provider: &str, arguments: &Value, run: impl FnOnce(EffectCall<'_>) -> T) -> T {
    let attempt: Attempt = serde_json::from_value(
        json!({"operation": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "restart": 0, "fence": 1}),
    )
    .expect("an attempt");
    let daemon = DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1));
    let key = IntentKey::new("k").expect("a key");
    let capability = CapabilityName::new(Make::NAME).expect("a name");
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

fn hook(decl: &CapabilityDecl) -> Arc<dyn Reconcilable> {
    match &decl.effect {
        Effect::ReconcilableWrite(h) => h.clone(),
        other => panic!("not a reconcilable write: {other:?}"),
    }
}

fn arguments() -> MakeArguments {
    MakeArguments {
        machine: "m".into(),
    }
}

fn declared() -> CapabilityDecl {
    let recovery = Recovery::new(
        1,
        &arguments(),
        DispositionKind::Absent,
        AfterEffect::Ran(arguments()),
    );
    complete(declare(Make, "makes").recovery(recovery)).expect("a declaration")
}

#[test]
fn the_lookup_answers_with_the_verbs_disposition() {
    let h = hook(&declared());
    let answer = call(&json!({"machine": "m"}), |c| now(h.reconcile(c))).expect("an answer");
    let observation = Observation {
        provider: "makes".into(),
        native: json!({"machine": "m"}),
    };
    assert_eq!(answer, Disposition::absent(observation, "listing-m"));
    let unread = call(&json!({"machine": 1}), |c| now(h.reconcile(c)));
    assert_eq!(
        unread.map_err(|e| e.reason),
        Err(sw_kernel::reason::SW_INTENT_ARGUMENTS)
    );
}

#[test]
fn a_completed_lookup_names_the_calls_provider_unless_its_run_names_another() {
    let h = hook(&declared());
    let answer_of = |machine: &str| {
        call_on("apple", &json!({"machine": machine}), |c| {
            now(h.reconcile(c))
        })
        .map(|answer| match answer {
            Disposition::Completed {
                outcome,
                observation,
            } => Some((outcome.provider, observation.provider)),
            _ => None,
        })
        .expect("an answer")
    };
    // The receipt takes the call's provider or the run's own; the observation keeps the
    // provider the verb wrote, whatever the call ran on.
    let made = |receipt: &str| Some((receipt.to_owned(), "makes".to_owned()));
    assert_eq!(answer_of("done"), made("apple"));
    assert_eq!(answer_of("guest"), made("guest:m"));
    // A completed disposition built by hand is given back, never passed: its provider
    // `by-hand` does not reach the receipt.
    assert_eq!(answer_of("hand"), made("apple"));
    assert_eq!(answer_of("m"), None);
}

#[test]
fn only_a_disposition_that_is_not_completed_converts() {
    let observation = || Observation {
        provider: "makes".into(),
        native: json!({}),
    };
    assert!(
        Reconciled::<Made>::try_from(Disposition::Unknown {
            observation: observation()
        })
        .is_ok()
    );
    assert!(Reconciled::<Made>::try_from(Disposition::absent(observation(), "r")).is_ok());
    let completed = Disposition::Completed {
        outcome: sw_kernel::Receipt {
            provider: "by-hand".into(),
            native: json!({}),
            output: serde_json::Map::new(),
            summary: String::new(),
            resource_generation: None,
        },
        observation: observation(),
    };
    assert!(matches!(
        Reconciled::<Made>::try_from(completed),
        Err(Disposition::Completed { .. })
    ));
}

#[test]
fn the_provider_class_is_read_from_the_raw_arguments_whether_they_decode_or_not() {
    let h = hook(&declared());
    for arguments in [
        json!({"machine": "m"}),
        // Refused by the input type, as a stricter type than the old reading would refuse
        // it: the class is still the one the old handler read.
        json!({"machine": "m", "instance": "apple"}),
        json!({"instance": "apple"}),
        json!(null),
    ] {
        assert_eq!(h.class(&arguments), old_class(&arguments), "{arguments}");
    }
    assert_eq!(
        h.class(&json!({"instance": "apple"})).name(),
        "authoritative"
    );
}

#[test]
fn the_histories_reach_the_registry_as_a_hand_built_recovery() {
    let decl = declared();
    let by_hand = RecoveryDecl {
        semantic: 1,
        histories: vec![
            InterruptedHistory::own(1, json!({"machine": "m"}), DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 1 }, json!({"machine": "m"})),
        ],
        cannot_perform: None,
    };
    assert_eq!(decl.recovery.semantic, by_hand.semantic);
    assert_eq!(decl.recovery.histories, by_hand.histories);
    assert_eq!(decl.recovery.cannot_perform, by_hand.cannot_perform);
    let mut registry = RegistryBuilder::new(1);
    registry.register(decl).expect("the registry accepts it");
    let registry = registry.build().expect("a registry");
    let held = registry
        .get(&CapabilityName::new(Make::NAME).expect("a name"))
        .expect("registered");
    assert_eq!(held.recovery, by_hand);
}

#[test]
fn an_earlier_history_names_the_revision_a_hand_built_declaration_gives() {
    let draft = declare(Make, "makes");
    let old = json!({"machine": "m", "instance": "apple"});
    let history = draft
        .earlier_history(0, old.clone(), Interruption::EffectRan)
        .expect("a history");

    // The same verb declared by hand at semantic revision 0, with the adapter's hook.
    let input = r#"{"type":"object","required":["machine"],"additionalProperties":false,"properties":{"machine":{"type":"string","minLength":1}}}"#;
    let output = r#"{"type":"object","properties":{"machine":{"type":"string"}}}"#;
    let by_hand = CapabilityDecl::new(
        CapabilityName::new(Make::NAME).expect("a name"),
        SchemaDoc::parse(input).expect("a schema"),
        SchemaDoc::parse(output).expect("a schema"),
        Effect::ReconcilableWrite(hook(&declared())),
        "makes",
    );
    let pinned = sw_kernel::revision::revision(&by_hand, &old).expect("a revision");
    assert_eq!(history.of, HistoryOf::Earlier(pinned));
    assert_eq!(history.arguments, old);
    assert_eq!(history.at, Interruption::EffectRan);
    // The class is part of the revision: another instance pinned another one.
    let elsewhere = json!({"machine": "m", "instance": "docker"});
    assert_ne!(
        sw_kernel::revision::revision(&by_hand, &elsewhere).expect("a revision"),
        pinned
    );

    let nothing = draft
        .earlier_history(
            0,
            old.clone(),
            Interruption::NothingDone {
                answers: DispositionKind::Absent,
            },
        )
        .expect("a history");
    let recovery = Recovery::new(
        1,
        &arguments(),
        DispositionKind::Absent,
        AfterEffect::Ran(arguments()),
    )
    .earlier(nothing.clone())
    .earlier(history.clone());
    let decl = complete(draft.recovery(recovery)).expect("a declaration");
    let expected = RecoveryDecl {
        semantic: 1,
        histories: vec![
            InterruptedHistory::own(1, json!({"machine": "m"}), DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 1 }, json!({"machine": "m"})),
            InterruptedHistory::earlier(pinned, old.clone(), DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Earlier(pinned), old),
        ],
        cannot_perform: None,
    };
    assert_eq!(decl.recovery.semantic, expected.semantic);
    assert_eq!(decl.recovery.histories, expected.histories);
    assert_eq!(decl.recovery.cannot_perform, expected.cannot_perform);
    RegistryBuilder::new(1)
        .register(decl)
        .expect("the registry accepts it");
}

#[test]
fn histories_from_raw_arguments_reach_the_registry_as_written() {
    // Arguments the input type would refuse: a stage's histories hold only its operation.
    let raw = json!({"operation": "create"});
    let recovery = Recovery::<Make>::from_arguments(
        2,
        raw.clone(),
        DispositionKind::Absent,
        AfterEffect::Ran(raw.clone()),
    );
    let decl = complete(declare(Make, "makes").recovery(recovery)).expect("a declaration");
    let by_hand = RecoveryDecl {
        semantic: 2,
        histories: vec![
            InterruptedHistory::own(2, raw.clone(), DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 2 }, raw),
        ],
        cannot_perform: None,
    };
    assert_eq!(decl.recovery.semantic, by_hand.semantic);
    assert_eq!(decl.recovery.histories, by_hand.histories);
    assert_eq!(decl.recovery.cannot_perform, by_hand.cannot_perform);
    // The same as Recovery::new for arguments the input type builds.
    let typed = Recovery::new(
        1,
        &arguments(),
        DispositionKind::Absent,
        AfterEffect::Ran(arguments()),
    );
    let raw = Recovery::<Make>::from_arguments(
        1,
        json!({"machine": "m"}),
        DispositionKind::Absent,
        AfterEffect::Ran(json!({"machine": "m"})),
    );
    let typed = complete(declare(Make, "makes").recovery(typed)).expect("a declaration");
    let raw = complete(declare(Make, "makes").recovery(raw)).expect("a declaration");
    assert_eq!(typed.recovery, raw.recovery);
}
