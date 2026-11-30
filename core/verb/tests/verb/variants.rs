//! One handler type serving several verbs, one for each variant, each with its own name,
//! class and descriptor, as family-machines' lifecycle stages need: a read variant completes
//! with no histories, and a reconcilable one through its recovery.
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{
    CannotPerform, Code, DispositionKind, EffectCall, EffectClass, EffectError, Observation,
    ProviderClass,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    AfterEffect, Described, Plain, Ran, ReconcilableWrite, Reconcile, Recovery, RepeatableRead,
    Unreadable, Variant, Verb, complete, declare,
};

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

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
struct StageArguments {
    machine: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
struct Staged {
    #[schemars(schema_with = "sw_verb::schema::object")]
    stage: Value,
}

fn stage_text(name: &str) -> Described {
    Described::new(
        format!("Run the {name} stage."),
        "Never directly: its lifecycle dispatches it.",
    )
}

sw_verb::variants! {
    /// A stage that makes the machine.
    MachineStage = "test.stage.machine.v1", ReconcilableWrite, stage_text("machine");
    /// A stage that reads.
    DatabaseStage = "test.stage.database.v1", RepeatableRead, stage_text("database");
}

/// The one handler, with its run-time fields.
struct Stage<S> {
    host: String,
    variant: PhantomData<S>,
}

impl<S: Variant> Stage<S> {
    fn new(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            variant: PhantomData,
        }
    }
}

impl<S: Variant> Verb for Stage<S> {
    const NAME: &'static str = S::NAME;
    type Input = StageArguments;
    type Output = Staged;
    type Class = S::Class;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        S::describe()
    }

    async fn run(&self, input: StageArguments, _: EffectCall<'_>) -> Result<Ran<Staged>, Failure> {
        let stage = json!({"name": S::NAME, "machine": input.machine, "host": self.host});
        Ok(Ran::new(Staged { stage }, json!({}), "Staged."))
    }
}

impl<S: Variant<Class = ReconcilableWrite>> Reconcile for Stage<S> {
    async fn reconcile(
        &self,
        _: StageArguments,
        _: EffectCall<'_>,
    ) -> Result<sw_verb::Reconciled<Staged>, Failure> {
        let observation = Observation {
            provider: self.host.clone(),
            native: json!({}),
        };
        Ok(sw_verb::Reconciled::unknown(observation))
    }

    fn provider_class(&self, _: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

#[test]
fn each_variant_is_its_own_verb_with_its_own_class_and_descriptor() {
    let read = complete(declare(Stage::<DatabaseStage>::new("host"), "host")).expect("a read");
    let machine = StageArguments {
        machine: "m".into(),
    };
    let recovery = Recovery::new(
        0,
        &machine,
        DispositionKind::Unknown,
        AfterEffect::CannotPerform(CannotPerform::ScriptedLookups),
    );
    let write = complete(declare(Stage::<MachineStage>::new("host"), "host").recovery(recovery))
        .expect("a write");
    assert_eq!(read.name.as_str(), "test.stage.database.v1");
    assert_eq!(read.class(), EffectClass::RepeatableRead);
    assert_eq!(read.describe.summary, "Run the database stage.");
    assert_eq!(write.name.as_str(), "test.stage.machine.v1");
    assert_eq!(write.class(), EffectClass::ReconcilableWrite);
    assert_eq!(write.describe.summary, "Run the machine stage.");
    assert_eq!(read.input, write.input, "one input type serves both");
}
