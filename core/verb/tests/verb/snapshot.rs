//! The golden files' printed forms: a reasons table with classes and one without, a schema
//! row, and what a declaration's derived resource and Leases answer for fixed cases.
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::{Value, json};
use sw_kernel::{
    AsWritten, Code, DeriveLease, EffectCall, EffectError, LeaseDecl, LeaseOn, MachineNames, Mode,
    ResourceAt, ResourceKind,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, NoArguments, Ran, Unreadable, Verb, complete, declare};

mod classed {
    sw_verb::reasons! {
        /// Unknown.
        SW_TEST_UNKNOWN: permanent => "Read the View.",
        /// Busy.
        SW_TEST_BUSY: transient => "Retry the same call.",
    }
}

mod unclassed {
    sw_verb::reasons! {
        /// The store did not answer.
        SW_TEST_STORE => "Retry once the store answers.",
        /// A login was refused.
        SW_TEST_LOGIN => "Log in again.",
    }
}

mod mixed {
    sw_verb::reasons! {
        /// Unknown.
        SW_TEST_MIXED_UNKNOWN: permanent => "Read the View.",
        /// It exists.
        SW_TEST_MIXED_EXISTS => "Start it instead.",
        /// Busy.
        SW_TEST_MIXED_BUSY: transient => "Retry the same call."
    }
}

#[test]
fn a_table_of_both_forms_classes_only_the_rows_with_a_class() {
    assert_eq!(
        mixed::CLASSES
            .iter()
            .map(|c| (c.reason.as_str(), c.persistence))
            .collect::<Vec<_>>(),
        [
            (
                "SW_TEST_MIXED_UNKNOWN",
                sw_kernel::reason::Persistence::Permanent
            ),
            (
                "SW_TEST_MIXED_BUSY",
                sw_kernel::reason::Persistence::Transient
            ),
        ]
    );
    assert_eq!(
        mixed::HINTS.iter().map(|h| h.reason).collect::<Vec<_>>(),
        [
            "SW_TEST_MIXED_UNKNOWN",
            "SW_TEST_MIXED_EXISTS",
            "SW_TEST_MIXED_BUSY"
        ]
    );
    assert_eq!(mixed::SW_TEST_MIXED_EXISTS.as_str(), "SW_TEST_MIXED_EXISTS");
    assert_eq!(
        sw_verb::snapshot::reasons(mixed::CLASSES, mixed::HINTS),
        Ok(json!({
            "SW_TEST_MIXED_BUSY": {"class": "Transient", "hint": "Retry the same call."},
            "SW_TEST_MIXED_EXISTS": {"class": "unregistered", "hint": "Start it instead."},
            "SW_TEST_MIXED_UNKNOWN": {"class": "Permanent", "hint": "Read the View."},
        }))
    );
}

#[test]
fn reasons_print_each_class_and_hint_by_name() {
    assert_eq!(
        sw_verb::snapshot::reasons(classed::CLASSES, classed::HINTS),
        Ok(json!({
            "SW_TEST_BUSY": {"class": "Transient", "hint": "Retry the same call."},
            "SW_TEST_UNKNOWN": {"class": "Permanent", "hint": "Read the View."},
        }))
    );
    assert_eq!(unclassed::SW_TEST_STORE.as_str(), "SW_TEST_STORE");
    assert_eq!(
        sw_verb::snapshot::reasons(&[], unclassed::HINTS),
        Ok(json!({
            "SW_TEST_LOGIN": {"class": "unregistered", "hint": "Log in again."},
            "SW_TEST_STORE": {"class": "unregistered", "hint": "Retry once the store answers."},
        }))
    );
    // A class flipped or a hint reworded changes the print.
    let flipped = [sw_kernel::reason::permanent(classed::SW_TEST_BUSY)];
    assert_ne!(
        sw_verb::snapshot::reasons(&flipped, classed::HINTS),
        sw_verb::snapshot::reasons(classed::CLASSES, classed::HINTS)
    );
    let twice = [classed::CLASSES, classed::CLASSES].concat();
    assert_eq!(
        sw_verb::snapshot::reasons(&twice, classed::HINTS),
        Err("SW_TEST_UNKNOWN is classed twice".to_owned())
    );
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

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
struct Nothing {}

struct Reads;

impl Verb for Reads {
    const NAME: &'static str = "test.reads.v1";
    type Input = NoArguments;
    type Output = Nothing;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = sw_verb::Plain;

    fn describe() -> Described {
        Described::new("Read.", "A test reads.")
    }

    async fn run(&self, _: NoArguments, _: EffectCall<'_>) -> Result<Ran<Nothing>, Failure> {
        Ok(Ran::new(Nothing {}, json!({}), "Read."))
    }
}

#[test]
fn a_schema_row_names_both_digests_and_documents() {
    let decl = complete(declare(Reads, "reads")).expect("a declaration");
    let row = sw_verb::snapshot::schema(&decl).expect("a row");
    assert_eq!(row["name"], json!("test.reads.v1"));
    assert_eq!(row["class"], json!("idempotent_write"));
    assert_eq!(
        row["input"],
        json!(r#"{"additionalProperties":false,"type":"object"}"#)
    );
    assert_eq!(row["input_digest"], json!(decl.input.digest().to_string()));
    assert_eq!(row["output"], json!(r#"{"type":"object"}"#));
}

/// Names each machine `<kind>/<name>`, as a View with one kind would.
struct Kinded;

impl MachineNames for Kinded {
    fn machine(&self, name: &str) -> String {
        format!("docker/{name}")
    }
}

#[test]
fn derivations_print_what_each_derived_member_answers_for_each_case() {
    let derive = |arguments: &Value, machines: &dyn MachineNames| {
        arguments
            .get("machine")
            .and_then(Value::as_str)
            .map(|m| format!("ws:{}", machines.machine(m)))
    };
    let decl = complete(declare(Reads, "reads").options(|o| {
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(derive))));
        o.leases = vec![
            LeaseDecl::machine(
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(1),
            ),
            LeaseDecl::on(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                LeaseOn::Derived(DeriveLease(Arc::new(derive))),
                SignedDuration::from_mins(1),
            ),
        ];
    }))
    .expect("a declaration");
    let cases = [
        ("named", json!({"machine": "m"})),
        ("empty", json!({"machine": ""})),
        ("missing", json!({})),
        ("wrong type", json!({"machine": 7})),
    ];
    assert_eq!(
        sw_verb::snapshot::derivations(&decl, &cases, &Kinded),
        Some(json!({
            // The resource as the kernel reads it: an empty name is none.
            "resource": {"named": "ws:docker/m", "empty": "ws:docker/", "missing": null, "wrong type": null},
            "lease 1": {"named": "ws:docker/m", "empty": "ws:docker/", "missing": null, "wrong type": null},
        }))
    );
    let plain = complete(declare(Reads, "reads")).expect("a declaration");
    assert_eq!(
        sw_verb::snapshot::derivations(&plain, &cases, &AsWritten),
        None
    );
}

#[test]
fn no_arguments_reads_anything_and_its_schema_takes_nothing() {
    for arguments in [json!({}), json!({"x": 1}), json!(null), json!([1])] {
        assert_eq!(
            serde_json::from_value::<NoArguments>(arguments).ok(),
            Some(NoArguments {})
        );
    }
    assert_eq!(
        sw_verb::schema::value_of::<NoArguments>(),
        json!({"type": "object", "additionalProperties": false})
    );
}

#[test]
fn a_direct_call_runs_on_the_provider_the_kernel_would_pass() {
    let decl = complete(declare(Reads, "reads").options(|o| o.instance = Some("/instance".into())))
        .expect("a declaration");
    let operation = sw_kernel::OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 7);
    for (arguments, provider) in [
        (json!({"instance": "apple"}), "apple"),
        (json!({"instance": ""}), "reads"),
        (json!({}), "reads"),
    ] {
        let direct = sw_verb::snapshot::DirectCall::new(&decl, operation, arguments.clone())
            .expect("a call");
        assert_eq!(direct.provider(), decl.instance_in(&arguments));
        let call = direct.call();
        assert_eq!(call.provider, provider, "{arguments}");
        assert_eq!(call.arguments, &arguments);
        assert_eq!(call.capability, &decl.name);
        assert_eq!(call.attempt.operation, operation);
    }
}
