//! The pipeline's stages and the Intents delivered to Operations.

use serde_json::{Value, json};
use sw_kernel::{
    Budget, Code, EffectClass, EntryKind, GenerationValue, KernelError, Mode, OperationIntent,
    Precondition, Reply, RequestKind, ResourceKind, Scope, Subject, Submitted, ViewRequest,
};

use super::support::*;

const JOURNAL: &str = include_str!(
    "../../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
);

fn refused(result: Result<Submitted, KernelError>) -> sw_kernel::Refusal {
    match result {
        Err(KernelError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn start(machine: &str) -> Value {
    at(machine, 14)
}

/// A write on `machine` that read it at `generation`. The test world's start moves a
/// machine's Generation by one.
fn at(machine: &str, generation: u64) -> Value {
    json!({"machine": machine, "resource_generation": generation})
}

/// The members of each entry, the shape the fixture fixes.
fn members(value: &Value) -> Vec<String> {
    let mut names: Vec<String> = value
        .as_object()
        .expect("an entry is an object")
        .keys()
        .cloned()
        .collect();
    names.sort();
    names
}

#[test]
fn a_start_through_the_pipeline_writes_the_fixture_journal() {
    let mut w = World::with_config(|| sw_kernel::KernelConfig {
        configuration: Some(9),
        contract: Some(7),
        ..sw_kernel::KernelConfig::default()
    });
    let mut intent = person(
        "machine.start.v1",
        "mac-app-7f3e2c1a-start-int-9313",
        start("apple/int-9313"),
    );
    intent.expires = Some("2026-11-10T16:00:00Z".parse().unwrap());
    let submitted = w.submit(intent).unwrap();
    let Submitted::Accepted { operation, cursor } = submitted else {
        panic!("{submitted:?}");
    };
    assert!(
        cursor.is_some(),
        "the record's cursor is the intent entry's"
    );
    let now = w.now;
    let step = w.kernel().step(now).unwrap();
    assert_eq!(step.effects.len(), 1);
    let request = &step.effects[0];
    assert_eq!(request.class, EffectClass::ReconcilableWrite);
    assert_eq!(request.provider, "apple");
    assert_eq!(request.kind, RequestKind::Run);
    let kinds: Vec<ResourceKind> = request.fences.iter().map(|p| p.resource.kind).collect();
    assert!(
        kinds.contains(&ResourceKind::Busy),
        "the busy claim is a Lease on the Operation"
    );
    assert!(kinds.contains(&ResourceKind::Resource));
    let busy = w
        .kernel()
        .leases()
        .holder(ResourceKind::Busy, &operation.to_string())
        .cloned()
        .unwrap();
    assert_eq!(busy.mode, Mode::Busy);
    let done = block_on(step.effects[0].run());
    w.kernel().effect_done(done, now).unwrap();
    w.drive();

    let journal: Vec<Value> = w
        .kernel()
        .journal(operation)
        .iter()
        .map(|e| e.to_json().unwrap())
        .collect();
    let fixture: Vec<Value> = JOURNAL
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(journal.len(), fixture.len());
    for (ours, theirs) in journal.iter().zip(&fixture) {
        assert_eq!(members(ours), members(theirs), "{ours}");
        for member in [
            "kind",
            "capability",
            "key",
            "principal",
            "effect",
            "arguments",
            "parent",
            "provider",
            "native",
            "state",
            "machine",
            "summary",
            "artifacts",
            "views",
            "restart",
        ] {
            if let (Some(a), Some(b)) = (ours.get(member), theirs.get(member))
                && member != "arguments"
            {
                assert_eq!(a, b, "{member}");
            }
        }
        assert_eq!(
            ours.get("leases").map(|l| l.as_array().unwrap().len()),
            theirs.get("leases").map(|l| l.as_array().unwrap().len())
        );
        assert_eq!(
            ours.get("leases_released")
                .map(|l| l.as_array().unwrap().len()),
            theirs
                .get("leases_released")
                .map(|l| l.as_array().unwrap().len())
        );
    }
    assert_eq!(journal[6]["resource_generation"], 15);
    let pinned = journal[0]["pinned"].as_object().unwrap();
    assert_eq!(pinned["registry"], 27);
    assert_eq!(pinned["resource"], 14);
    assert_eq!(
        pinned["configuration"], 9,
        "the composition root's configuration Generation"
    );
    assert_eq!(pinned["contract"], 7, "the contract version");
    // The fixture's tuple, member for member, but the bundle Generation, which enters in
    // R2 commit 22, and the policy Generation, which the Rust kernel pins on every Operation.
    let mut ours: Vec<&String> = pinned.keys().filter(|k| *k != "policy").collect();
    ours.sort();
    let mut theirs: Vec<&String> = fixture[0]["pinned"]
        .as_object()
        .unwrap()
        .keys()
        .filter(|k| *k != "bundle")
        .collect();
    theirs.sort();
    assert_eq!(ours, theirs);
    assert!(
        w.kernel().leases().all().next().is_none(),
        "settle released every Lease"
    );
    assert_eq!(w.state(operation), "succeeded");
    assert_eq!(w.fakes.apple.runs().len(), 1);
}

/// What the reference model does not observe of the Intent key rules (model.rs): another
/// principal's scope. The model checks the rest, with which key's Operation a repeat names.
#[test]
fn a_repeat_names_its_operation_and_another_principals_key_is_another_scope() {
    let mut w = World::new();
    let first = operation_of(
        &w.submit(person("build.run.v1", "k", start("apple/a")))
            .unwrap(),
    );
    let again = w
        .submit(person("build.run.v1", "k", start("apple/a")))
        .unwrap();
    assert_eq!(again, Submitted::Existing { operation: first });
    let mut theirs = person("build.run.v1", "k", start("apple/b"));
    theirs.principal = "someone@else".parse().unwrap();
    assert!(matches!(
        w.submit(theirs).unwrap(),
        Submitted::Accepted { .. }
    ));
    let scope = Scope::root("example@mac".parse().unwrap());
    assert_eq!(w.kernel().by_key(&scope, &key("k")), Some(first));
}

#[test]
fn an_expired_receipt_is_never_a_new_intent() {
    let mut w = World::new();
    let mut intent = person("build.run.v1", "k", start("apple/a"));
    intent.expires = Some(w.now + jiff::SignedDuration::from_mins(1));
    w.submit(intent.clone()).unwrap();
    w.drive();
    w.advance(120);
    let refusal = refused(w.submit(intent.clone()));
    assert_eq!(refusal.reason, sw_kernel::reason::SW_INTENT_EXPIRED);
    let mut late = person("build.run.v1", "late", start("apple/a"));
    late.expires = Some(w.now);
    assert_eq!(
        refused(w.submit(late)).reason,
        sw_kernel::reason::SW_INTENT_EXPIRED
    );
}

#[test]
fn admission_budgets_are_per_principal() {
    fn budgeted() -> sw_kernel::KernelConfig {
        sw_kernel::KernelConfig {
            admission: Some(sw_kernel::AdmissionBudget {
                capacity: 2,
                refill: sw_kernel::Rate {
                    tokens_per_hour: 1.0,
                },
            }),
            ..Default::default()
        }
    }
    let mut w = World::with_config(budgeted);
    for k in ["a", "b"] {
        w.submit(person("build.run.v1", k, start("apple/a")))
            .unwrap();
    }
    assert!(
        matches!(
            w.submit(person("build.run.v1", "a", start("apple/a")))
                .unwrap(),
            Submitted::Existing { .. }
        ),
        "a retry is not charged"
    );
    assert_eq!(
        refused(w.submit(person("build.run.v1", "c", start("apple/a")))).code,
        Code::BudgetExceeded
    );
    let mut other = person("build.run.v1", "c", start("apple/a"));
    other.principal = "someone@else".parse().unwrap();
    assert!(
        w.submit(other).is_ok(),
        "one principal's budget never starves another"
    );
}

#[test]
fn arguments_preconditions_and_unknown_capabilities_are_refused_before_anything_runs() {
    let mut w = World::new();
    assert_eq!(
        refused(w.submit(person("machine.start.v1", "a", json!({})))).reason,
        sw_kernel::reason::SW_ARGUMENTS_INVALID
    );
    assert_eq!(
        refused(w.submit(person("machine.frob.v1", "a", start("apple/a")))).code,
        Code::UnknownCapability
    );
    let mut stale = person("machine.start.v1", "b", start("apple/a"));
    stale.preconditions = vec![Precondition::Equals(
        Subject::Resource,
        GenerationValue::Counter(13),
    )];
    let refusal = refused(w.submit(stale));
    assert_eq!(refusal.code, Code::StaleGeneration);
    assert_eq!(
        refusal.generation.unwrap().current,
        Some(GenerationValue::Counter(14))
    );
    assert!(
        w.kernel().leases().all().next().is_none(),
        "a refusal rolls back its Leases"
    );
}

/// The resource Generation fold: a settled write leaves its Generation, and a later write
/// that read the earlier one is refused `stale-generation`, naming both, before anything is
/// recorded or run.
#[test]
fn a_write_that_read_a_generation_the_fold_no_longer_holds_is_refused_stale() {
    let mut w = World::new();
    w.submit(person("machine.start.v1", "a", start("apple/a")))
        .unwrap();
    w.drive();
    let stale = refused(w.submit(person("machine.start.v1", "b", start("apple/a"))));
    assert_eq!(stale.code, Code::StaleGeneration);
    assert_eq!(stale.reason, sw_kernel::reason::SW_PRECONDITION_GENERATION);
    let mismatch = stale.generation.expect("the mismatch");
    assert_eq!(mismatch.id.as_deref(), Some("apple/a"));
    assert_eq!(mismatch.expected, sw_kernel::GenerationValue::Counter(14));
    assert_eq!(
        mismatch.current,
        Some(sw_kernel::GenerationValue::Counter(15))
    );
    let fresh = w
        .submit(person("machine.start.v1", "c", at("apple/a", 15)))
        .unwrap();
    let record = w.operation(operation_of(&fresh));
    assert_eq!(record.pinned.resource, Some(15), "pinned from the fold");
}

#[test]
fn an_effect_answer_for_another_attempt_is_refused() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    w.submit(person("build.run.v1", "a", start("apple/a")))
        .unwrap();
    w.drive();
    let request = w.held[0].clone();
    let mut done = block_on(request.run());
    done.attempt.restart = sw_kernel::RestartCount::new(7);
    let now = w.now;
    assert!(w.kernel().effect_done(done.clone(), now).is_err());
    done.attempt = request.attempt;
    w.kernel().effect_done(done.clone(), now).unwrap();
    assert!(
        w.kernel().effect_done(done, now).is_err(),
        "an answer is taken once"
    );
    assert_eq!(w.kernel().in_flight().count(), 0);
}

#[test]
fn a_failed_effect_fails_its_operation_with_the_providers_chain() {
    let mut w = World::new();
    w.fakes.build.fail();
    let op = operation_of(
        &w.submit(person("build.run.v1", "a", start("apple/a")))
            .unwrap(),
    );
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.unwrap().error.unwrap();
    assert_eq!(error.chain, ["exit status 1"]);
}

#[test]
fn an_ask_waits_for_the_open_attempt_and_resumes_at_pin() {
    let mut w = World::new();
    let expires = w.now + jiff::SignedDuration::from_hours(2);
    let submitted = w
        .submit(agent(
            "machine.delete.v1",
            "del",
            start("apple/int-9299"),
            expires,
        ))
        .unwrap();
    let Submitted::Asked { operation, ask } = submitted.clone() else {
        panic!("{submitted:?}");
    };
    assert_eq!(ask.to.to_string(), "example@mac");
    assert_eq!(w.state(operation), "waiting");
    assert!(
        w.kernel().leases().all().next().is_none(),
        "nothing is acquired before the reply"
    );
    let now = w.now;
    let decisions = w
        .kernel()
        .view(
            ViewRequest {
                view: "decisions".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .unwrap();
    assert_eq!(decisions.rows.len(), 1);
    w.drive();
    assert!(
        w.fakes.apple.runs().is_empty(),
        "nothing runs while it asks"
    );

    let person: sw_kernel::Principal = "example@mac".parse().unwrap();
    let stale = w.kernel().deliver(
        operation,
        OperationIntent::Answer {
            key: key("attempt-2"),
            reply: Some(Reply::Once),
            code: None,
        },
        &person,
        now,
    );
    assert_eq!(refused(stale).code, Code::AttemptSuperseded);
    let reply = OperationIntent::Answer {
        key: key("attempt-1"),
        reply: Some(Reply::Always),
        code: None,
    };
    let own = w.kernel().deliver_as_owner(operation, reply.clone(), now);
    assert_eq!(
        refused(own).code,
        Code::DecisionDenied,
        "a run never answers an ask raised under its own delegation"
    );
    w.kernel()
        .deliver(operation, reply.clone(), &person, now)
        .unwrap();
    assert_eq!(
        w.kernel().deliver(operation, reply, &person, now).unwrap(),
        Submitted::Existing { operation }
    );
    let record = w.operation(operation);
    assert!(record.pinned.policy.is_some(), "the reply pins the tuple");
    w.drive();
    assert_eq!(w.state(operation), "succeeded");
    assert!(
        w.kernel()
            .policy()
            .saved
            .patterns()
            .iter()
            .any(|p| p.principal == "agent:claude/*"),
        "always saves the offered pattern"
    );
    assert_eq!(
        w.fakes.approvals.saved.lock().unwrap().len(),
        1,
        "the save Operation reached the daemon's store"
    );
    // The same question again is allowed by the saved pattern.
    let again = w
        .submit(agent(
            "machine.delete.v1",
            "del-2",
            at("apple/int-9299", 15),
            expires,
        ))
        .unwrap();
    assert!(matches!(again, Submitted::Accepted { .. }), "{again:?}");
}

#[test]
fn a_rejected_or_expired_ask_fails_and_a_denial_or_ceiling_runs_nothing() {
    let mut w = World::new();
    let expires = w.now + jiff::SignedDuration::from_hours(2);
    let rejected = operation_of(
        &w.submit(agent(
            "machine.delete.v1",
            "a",
            start("apple/int-1"),
            expires,
        ))
        .unwrap(),
    );
    let now = w.now;
    let person: sw_kernel::Principal = "example@mac".parse().unwrap();
    w.kernel()
        .deliver(
            rejected,
            OperationIntent::Answer {
                key: key("attempt-1"),
                reply: Some(Reply::Reject),
                code: None,
            },
            &person,
            now,
        )
        .unwrap();
    assert_eq!(w.state(rejected), "failed");
    let expired = operation_of(
        &w.submit(agent(
            "machine.delete.v1",
            "b",
            start("apple/int-2"),
            expires,
        ))
        .unwrap(),
    );
    assert!(
        w.kernel().next_wake().is_some(),
        "an ask's deadline is a wake"
    );
    w.advance(21 * 60);
    w.drive();
    assert_eq!(w.state(expired), "failed");

    let base = refused(w.submit(agent("machine.start.v1", "c", start("apple/base"), expires)));
    assert_eq!(base.code, Code::DecisionDenied);
    let outside = refused(w.submit(agent("build.run.v1", "d", start("apple/int-3"), expires)));
    assert_eq!(outside.reason, sw_kernel::reason::SW_DECISION_CEILING);
    let lapsed = refused(w.submit(agent("machine.start.v1", "e", start("apple/int-4"), w.now)));
    assert_eq!(lapsed.code, Code::DelegationExpired);
    assert!(w.fakes.apple.runs().is_empty());
}

/// What the reference model does not observe of cancel (model.rs): the reason a cancel of a
/// settled Operation is refused with. The model checks the code and the rest.
#[test]
fn a_cancel_of_a_settled_operation_names_its_state_as_the_reason() {
    let mut w = World::new();
    let idle = operation_of(
        &w.submit(person("build.run.v1", "a", start("apple/a")))
            .unwrap(),
    );
    let now = w.now;
    w.kernel()
        .deliver_as_owner(idle, OperationIntent::Cancel { key: key("c1") }, now)
        .unwrap();
    assert_eq!(
        refused(
            w.kernel()
                .deliver_as_owner(idle, OperationIntent::Cancel { key: key("c2") }, now)
        )
        .reason,
        sw_kernel::reason::SW_OPERATION_STATE
    );
}

/// A cancel of an interruptible running effect stops it: the step hands its attempt to the
/// driver, which drops the effect and reports it lost, and the Operation ends cancelled
/// (`spec/OperationFlow.tla`, `InterruptInFlight`).
#[test]
fn cancel_interrupts_an_interruptible_running_effect() {
    let mut w = World::new();
    w.hold = vec!["build.follow.v1".into()];
    let busy = operation_of(
        &w.submit(person("build.follow.v1", "f", start("apple/a")))
            .unwrap(),
    );
    w.drive();
    assert_eq!(w.held.len(), 1, "the effect is in flight");
    let attempt = w.held[0].attempt;
    let now = w.now;
    w.kernel()
        .deliver_as_owner(busy, OperationIntent::Cancel { key: key("c1") }, now)
        .unwrap();
    let step = w.kernel().step(now).unwrap();
    assert_eq!(step.interrupts, [attempt], "the cancel stops the effect");
    // The driver drops the effect's future and tells the kernel.
    w.held.clear();
    w.kernel().effect_lost(attempt).unwrap();
    w.drive();
    assert_eq!(w.state(busy), "cancelled");
    assert!(w.fakes.build.runs().is_empty(), "the effect never answered");
}

#[test]
fn steer_and_queue_follow_when_busy_and_apply_once_at_the_next_boundary() {
    let mut w = World::new();
    let provision = operation_of(
        &w.submit(person("machine.provision.v1", "p", start("apple/a")))
            .unwrap(),
    );
    let now = w.now;
    w.kernel()
        .deliver_as_owner(
            provision,
            OperationIntent::Steer {
                key: key("s1"),
                arguments: json!({"offline": true}),
            },
            now,
        )
        .unwrap();
    w.kernel()
        .deliver_as_owner(
            provision,
            OperationIntent::Queue {
                key: key("q1"),
                arguments: json!({"later": 1}),
            },
            now,
        )
        .unwrap();
    let edit = operation_of(
        &w.submit(person("workspace.edit.v1", "e", start("apple/a")))
            .unwrap(),
    );
    assert_eq!(
        refused(w.kernel().deliver_as_owner(
            edit,
            OperationIntent::Steer {
                key: key("s2"),
                arguments: json!({})
            },
            now
        ))
        .code,
        Code::WhenBusyRejected
    );
    w.kernel()
        .deliver_as_owner(
            edit,
            OperationIntent::Queue {
                key: key("q2"),
                arguments: json!({"x": 1}),
            },
            now,
        )
        .unwrap();
    let build = operation_of(
        &w.submit(person("build.run.v1", "b", start("apple/a")))
            .unwrap(),
    );
    assert_eq!(
        refused(w.kernel().deliver_as_owner(
            build,
            OperationIntent::Queue {
                key: key("q3"),
                arguments: json!({})
            },
            now
        ))
        .code,
        Code::WhenBusyRejected
    );
    w.drive();
    let record = w.operation(provision);
    assert_eq!(record.arguments["offline"], true);
    assert_eq!(record.arguments["later"], 1);
    assert!(record.pending.is_empty(), "applied once");
    assert_eq!(w.operation(edit).arguments["x"], 1);
}

#[test]
fn undo_creates_the_compensation_once_and_refuses_what_cannot_be_undone() {
    let mut w = World::new();
    let create = operation_of(
        &w.submit(person("machine.create.v1", "c", start("apple/int-7")))
            .unwrap(),
    );
    let now = w.now;
    assert_eq!(
        refused(
            w.kernel()
                .deliver_as_owner(create, OperationIntent::Undo { key: key("u0") }, now)
        )
        .reason,
        sw_kernel::reason::SW_OPERATION_UNSETTLED
    );
    w.drive();
    let undone = w
        .kernel()
        .deliver_as_owner(create, OperationIntent::Undo { key: key("u1") }, now)
        .unwrap();
    let compensation = operation_of(&undone);
    let reverse = w.operation(compensation);
    assert_eq!(reverse.capability.as_str(), "machine.delete.v1");
    assert_eq!(
        reverse.key.as_str(),
        "u1",
        "the reverse is keyed by the undo"
    );
    assert_eq!(w.operation(create).compensation, Some(compensation));
    assert_eq!(
        sw_kernel::Reversal::of(&reverse),
        sw_kernel::Reversal::Reversing
    );
    for again in ["u2", "u1"] {
        let answered = w
            .kernel()
            .deliver_as_owner(create, OperationIntent::Undo { key: key(again) }, now)
            .unwrap();
        assert_eq!(
            operation_of(&answered),
            compensation,
            "a second undo, under {again}, answers the same compensation"
        );
    }
    w.drive();
    assert_eq!(w.state(compensation), "succeeded");
    assert_eq!(
        sw_kernel::Reversal::of(&w.operation(compensation)),
        sw_kernel::Reversal::Reversed
    );

    let build = operation_of(
        &w.submit(person("build.run.v1", "b", at("apple/int-7", 16)))
            .unwrap(),
    );
    w.drive();
    let refusal = refused(w.kernel().deliver_as_owner(
        build,
        OperationIntent::Undo { key: key("u3") },
        now,
    ));
    assert_eq!(refusal.code, Code::NoCompensation);
    assert_eq!(refusal.reason, sw_kernel::reason::SW_UNDO_NO_COMPENSATION);
    let named = refusal
        .undo()
        .cloned()
        .expect("the effect that remains is named");
    assert_eq!(
        (named.operation, named.capability.as_str()),
        (build, "build.run.v1")
    );
    assert!(
        named.remaining_effect.contains("int-7 is running."),
        "{}",
        named.remaining_effect
    );
    assert!(
        refusal
            .hint
            .is_some_and(|h| h.contains("rewinding files or a conversation does not undo it"))
    );
}

#[test]
fn abandon_fails_with_its_consequence_and_releases_everything() {
    let mut w = World::new();
    w.hold = vec!["machine.start.v1".into()];
    let op = operation_of(
        &w.submit(person("machine.start.v1", "a", start("apple/a")))
            .unwrap(),
    );
    w.drive();
    let now = w.now;
    let silent = refused(w.kernel().deliver_as_owner(
        op,
        OperationIntent::Abandon {
            key: key("ab0"),
            consequence: "  ".into(),
        },
        now,
    ));
    assert_eq!(
        silent.reason,
        sw_kernel::reason::SW_INTENT_ARGUMENTS,
        "an abandon says what it leaves behind"
    );
    w.kernel()
        .deliver_as_owner(
            op,
            OperationIntent::Abandon {
                key: key("ab"),
                consequence: "the container may be running".into(),
            },
            now,
        )
        .unwrap();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "failed");
    let result = record.result.unwrap();
    assert_eq!(result.summary, "Abandoned: the container may be running");
    let error = result.error.expect("the consequence is the error");
    assert_eq!(
        (error.reason, error.message.as_str()),
        (
            sw_kernel::reason::SW_OPERATION_ABANDONED,
            "the container may be running"
        )
    );
    assert!(w.kernel().leases().all().next().is_none());
    assert!(
        w.release(0).is_err(),
        "the abandoned attempt's answer is refused"
    );
    let finished = refused(w.kernel().deliver_as_owner(
        op,
        OperationIntent::Abandon {
            key: key("ab2"),
            consequence: "again".into(),
        },
        now,
    ));
    assert_eq!(finished.reason, sw_kernel::reason::SW_OPERATION_FINISHED);
    let lifetime = w.kernel().lifetime();
    let ends_with_its_epoch = refused(w.kernel().deliver_as_owner(
        lifetime,
        OperationIntent::Abandon {
            key: key("ab3"),
            consequence: "stop".into(),
        },
        now,
    ));
    assert_eq!(
        ends_with_its_epoch.reason,
        sw_kernel::reason::SW_INTENT_PARENT,
        "the daemon's lifetime ends with its epoch"
    );
}

#[test]
fn a_composite_dispatches_keyed_children_and_completes_after_them() {
    let mut w = World::new();
    let parent = operation_of(
        &w.submit(person("machine.provision.v1", "prov", start("apple/int-5")))
            .unwrap(),
    );
    let record = w.operation(parent);
    let keys: Vec<&str> = record.children.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(keys, ["step-1", "step-2"]);
    assert_eq!(record.state.as_str(), "waiting");
    let child = record.children[0].id.unwrap();
    assert_eq!(w.operation(child).parent, Some(parent));
    w.drive();
    assert_eq!(w.state(parent), "succeeded");
    assert_eq!(
        w.fakes.provision.runs().len(),
        1,
        "the composite's own effect runs after its children"
    );
    let journal = w.kernel().journal(parent).to_vec();
    let settled_at = journal
        .iter()
        .position(|e| e.kind() == EntryKind::Settled)
        .unwrap();
    let woken = journal
        .iter()
        .position(|e| {
            matches!(
                &e.body,
                sw_kernel::Body::Admitted(sw_kernel::Admitted::Event { .. })
            )
        })
        .unwrap();
    assert!(
        woken < settled_at,
        "a child's settlement wakes the parent by an admitted entry"
    );
}

#[test]
fn a_failed_child_fails_fast_and_a_background_child_survives_the_abort() {
    let mut w = World::new();
    w.fakes.apple.fail();
    w.hold = vec!["build.run.v1".into()];
    let parent = operation_of(
        &w.submit(person(
            "machine.provision.v1",
            "prov",
            json!({"machine": "apple/x", "background": true}),
        ))
        .unwrap(),
    );
    let build = w.operation(parent).children[1].id.unwrap();
    w.drive();
    assert_eq!(w.state(parent), "failed");
    assert!(
        !w.operation(build).settled(),
        "a background child survives its parent's abort"
    );
    w.release(0).unwrap();
    w.drive();
    assert_eq!(w.state(build), "succeeded");

    let mut w = World::new();
    w.fakes.apple.fail();
    let parent = operation_of(
        &w.submit(person(
            "machine.provision.v1",
            "prov",
            json!({"machine": "apple/y"}),
        ))
        .unwrap(),
    );
    w.drive();
    let children: Vec<_> = w
        .operation(parent)
        .children
        .iter()
        .map(|c| c.id.unwrap())
        .collect();
    assert_eq!(w.state(parent), "failed");
    assert!(
        children
            .iter()
            .all(|c| w.kernel().operation(*c).unwrap().settled()),
        "bottom-up: every owned child settles first"
    );
}

#[test]
fn views_show_the_record_the_generations_and_refuse_an_unknown_name() {
    let mut w = World::new();
    let op = operation_of(
        &w.submit(person("build.run.v1", "a", start("apple/a")))
            .unwrap(),
    );
    let now = w.now;
    let page = w
        .kernel()
        .view(
            ViewRequest {
                view: "operation".into(),
                operation: Some(op),
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .unwrap();
    assert_eq!(page.rows[0]["state"], "accepted");
    let generations = w
        .kernel()
        .view(
            ViewRequest {
                view: "generations".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .unwrap();
    assert_eq!(
        generations.rows.len(),
        1,
        "the lifetime is the kernel's own and is left out"
    );
    let mut unknown = |name: &str| {
        w.kernel()
            .view(
                ViewRequest {
                    view: name.into(),
                    operation: None,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                now,
            )
            .unwrap_err()
    };
    let nothing = unknown("nothing");
    assert_eq!(nothing.reason.as_str(), "SW_VIEW_UNKNOWN");
    // The refusal an agent met most in the 2026-11-08 baselines names the Views there are
    // and the arguments the ones that need any take.
    let hint = nothing.hint.expect("a hint");
    assert!(
        hint.contains("The Views are ") && hint.contains("generations"),
        "{hint}"
    );
    assert!(hint.contains("operation takes operation=<op_ID>"), "{hint}");
    // A common guess is sent to the View that holds what it asked for.
    let notes = unknown("notes").hint.expect("a hint");
    assert!(
        notes.starts_with("An Operation's notes, journal and result are in its operation View: read sw://views/operation?operation=<op_ID>."),
        "{notes}"
    );
    let near = unknown("generation").hint.expect("a hint");
    assert!(
        near.starts_with("Read sw://views/generations instead."),
        "{near}"
    );
    // The hint names only Views a read reaches: the transport's daemon View is not the
    // kernel's, so a kernel served by nothing beside it does not list it.
    assert!(!hint.contains("daemon"), "{hint}");
    let daemon = unknown("daemon").hint.expect("a hint");
    assert!(!daemon.contains("daemon,"), "{daemon}");
}

// The post-fix Mistral baseline (2026-11-08): a refusal listed the daemon View, which the
// composition the run read through did not serve. The composition names the Views it
// serves beside the kernel, and only then are they listed.
#[test]
fn an_unknown_view_lists_the_views_served_beside_the_kernel_only_when_they_are() {
    fn beside() -> sw_kernel::KernelConfig {
        sw_kernel::KernelConfig {
            served_beside: vec!["daemon".into()],
            ..sw_kernel::KernelConfig::default()
        }
    }
    let mut w = World::with_config(beside);
    let now = w.now;
    let hint = w
        .kernel()
        .view(
            ViewRequest {
                view: "nothing".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .unwrap_err()
        .hint
        .expect("a hint");
    assert!(hint.contains("daemon, decisions"), "{hint}");
    assert!(w.kernel().view_names().contains(&"daemon".to_owned()));
}

#[test]
fn a_keyed_latest_view_folds_the_results_it_names() {
    fn with_view() -> sw_kernel::KernelConfig {
        sw_kernel::KernelConfig {
            views: vec![sw_kernel::ViewDecl {
                fold: sw_kernel::FoldSpec {
                    view: "machines".into(),
                    key: "/state".into(),
                    replace: false,
                    stale_seconds: None,
                    unavailable_seconds: None,
                },
                capability: name("machine.start.v1"),
                rows: "/machine".into(),
                completeness: None,
                source: None,
                updates: Vec::new(),
                resources: None,
                dynamic: None,
                index: None,
                partition: Default::default(),
            }],
            ..Default::default()
        }
    }
    let mut w = World::with_config(with_view);
    w.submit(person("machine.start.v1", "a", start("apple/a")))
        .unwrap();
    w.drive();
    let now = w.now;
    let page = w
        .kernel()
        .view(
            ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget::FLEET,
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .unwrap();
    assert_eq!(page.coverage[0].source, "apple");
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["key"], "running");
}

/// A module that supplies a fact, for the Decide stage.
struct Snapshots(i64);

impl sw_kernel::FactSource for Snapshots {
    fn facts(
        &self,
        question: &sw_kernel::policy::Question,
    ) -> Option<sw_kernel::policy::ModuleFacts> {
        question
            .action
            .starts_with("machine.")
            .then(|| sw_kernel::policy::ModuleFacts {
                source: format!("provider:{}", self.0),
                facts: [("retained_snapshots".to_owned(), json!(self.0))].into(),
            })
    }
}

#[test]
fn modules_supply_facts_at_decide_and_disagreeing_modules_deny() {
    fn agreeing() -> sw_kernel::KernelConfig {
        sw_kernel::KernelConfig {
            facts: vec![Box::new(Snapshots(2))],
            ..Default::default()
        }
    }
    fn disagreeing() -> sw_kernel::KernelConfig {
        sw_kernel::KernelConfig {
            facts: vec![Box::new(Snapshots(2)), Box::new(Snapshots(3))],
            ..Default::default()
        }
    }
    let mut w = World::with_config(agreeing);
    assert!(
        w.submit(person("machine.start.v1", "a", start("apple/a")))
            .is_ok()
    );
    let mut w = World::with_config(disagreeing);
    let refusal = refused(w.submit(person("machine.start.v1", "a", start("apple/a"))));
    assert_eq!(refusal.code, Code::DecisionDenied);
    assert!(
        w.submit(person("build.run.v1", "b", start("apple/a")))
            .is_ok(),
        "no module speaks to a build"
    );
}

#[test]
fn each_delivered_intent_is_decided_and_recorded_and_a_stranger_is_refused() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let mine = operation_of(
        &w.submit(person("build.run.v1", "a", start("apple/a")))
            .unwrap(),
    );
    w.drive();
    let now = w.now;
    let before = w.kernel().decisions(mine).unwrap();
    let stranger: sw_kernel::Principal = "someone@mac".parse().unwrap();
    let refused_stranger = refused(w.kernel().deliver(
        mine,
        OperationIntent::Cancel {
            key: key("c-stranger"),
        },
        &stranger,
        now,
    ));
    assert_eq!(refused_stranger.code, Code::DecisionDenied);
    assert!(!w.operation(mine).cancel_requested, "nothing ran");
    let run: sw_kernel::Principal = "agent:claude/run-9".parse().unwrap();
    assert_eq!(
        refused(w.kernel().deliver(
            mine,
            OperationIntent::Cancel {
                key: key("c-agent")
            },
            &run,
            now,
        ))
        .code,
        Code::DecisionDenied
    );
    let owner: sw_kernel::Principal = "example@mac".parse().unwrap();
    w.kernel()
        .deliver(
            mine,
            OperationIntent::Cancel {
                key: key("c-owner"),
            },
            &owner,
            now,
        )
        .unwrap();
    assert!(w.operation(mine).cancel_requested);
    let after = w.kernel().decisions(mine).unwrap();
    assert_eq!(
        after.len(),
        before.len() + 1,
        "the allowed delivery recorded its Decision; the refused ones rolled back with their entries"
    );

    let expires = w
        .now
        .checked_add(jiff::SignedDuration::from_hours(1))
        .unwrap();
    let delegated = operation_of(
        &w.submit(agent(
            "machine.start.v1",
            "run",
            start("apple/int-9"),
            expires,
        ))
        .unwrap(),
    );
    w.kernel()
        .deliver(
            delegated,
            OperationIntent::Cancel { key: key("c-for") },
            &owner,
            now,
        )
        .unwrap();

    let lifetime = w.kernel().lifetime();
    assert_eq!(
        refused(w.kernel().deliver(
            lifetime,
            OperationIntent::GiveWay {
                key: key("give-way-agent")
            },
            &run,
            now,
        ))
        .code,
        Code::DecisionDenied,
        "an agent run cannot make the daemon give way"
    );
    w.kernel()
        .deliver(
            lifetime,
            OperationIntent::GiveWay {
                key: key("give-way-person"),
            },
            &owner,
            now,
        )
        .unwrap();
    assert_eq!(
        w.kernel().decisions(lifetime).unwrap().len(),
        2,
        "its lifetime Decision and the give-way's"
    );
}

#[test]
fn packet_declaring_notifications_view_receives_live_and_persisted_rows() {
    use std::sync::Arc;

    struct NotificationsSummaryPacket {
        reads: Vec<String>,
        fold: sw_digest::Digest<sw_digest::Fold>,
    }

    impl sw_kernel::packet::Packet for NotificationsSummaryPacket {
        fn name(&self) -> &str {
            "notif-summary"
        }

        fn reads(&self) -> &[String] {
            &self.reads
        }

        fn fold(&self) -> sw_digest::Digest<sw_digest::Fold> {
            self.fold
        }

        fn build(
            &self,
            query: &sw_kernel::PacketQuery<'_>,
        ) -> Result<sw_kernel::Packed, sw_kernel::Refusal> {
            let held = query.view(sw_kernel::notify::VIEW);
            let rows = held
                .map(|view| {
                    view.rows
                        .iter()
                        .map(|r| sw_kernel::PacketRow {
                            row: r.latest.current.clone(),
                            pinned: true,
                            evidence: None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            Ok(sw_kernel::Packed {
                rows,
                coverage: held.map_or_else(Vec::new, |v| v.coverage.clone()),
                ..Default::default()
            })
        }
    }

    fn config() -> sw_kernel::KernelConfig {
        let fold =
            sw_digest::digest::<sw_digest::Fold>(&json!({"view": "notif-summary"}).to_string())
                .expect("fold digest");
        let packet = sw_kernel::PacketDecl(Arc::new(NotificationsSummaryPacket {
            reads: vec![sw_kernel::notify::VIEW.into()],
            fold,
        }));
        sw_kernel::KernelConfig {
            notifications: vec![sw_kernel::NotificationRule {
                id: "pipeline-finished".into(),
                source: sw_kernel::RuleSource::Capability(name("gitlab.pipelines.observe.v1")),
                key: "gitlab:{project}:pipeline:{pipeline}".into(),
                rows: "/pipelines".into(),
                alert_when: sw_kernel::Predicate(vec![
                    sw_kernel::Clause::Exists(sw_kernel::Side::Previous),
                    sw_kernel::Clause::is_in(
                        sw_kernel::Side::Previous,
                        "status",
                        &["created", "pending", "running"],
                    ),
                    sw_kernel::Clause::is_in(
                        sw_kernel::Side::Current,
                        "status",
                        &["success", "failed"],
                    ),
                ]),
                keep: vec!["ref".into()],
                show: Vec::new(),
                refetch: None,
                message: None,
                retain: None,
            }],
            packets: vec![packet],
            ..Default::default()
        }
    }

    let mut w = World::with_config(config);
    w.fakes.pipelines.set(vec![json!({
        "project": "p",
        "pipeline": 42,
        "ref": "INT-1",
        "status": "running",
    })]);
    w.submit(person(
        "gitlab.pipelines.observe.v1",
        "pipelines-watch",
        json!({"account": "gitlab/gitlab.test"}),
    ))
    .expect("submit");
    w.drive();

    w.fakes.pipelines.set(vec![json!({
        "project": "p",
        "pipeline": 42,
        "ref": "INT-1",
        "status": "success",
    })]);
    w.advance(70);
    w.drive();

    let now = w.now;
    let page = w
        .kernel()
        .view(
            ViewRequest {
                view: "notif-summary".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("packet page");
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0]["subject"], "gitlab:p:pipeline:42");
    assert_eq!(page.rows[0]["alert"], true);
    assert_eq!(page.rows[0]["current"]["status"], "success");

    // Reopening from SQLite preserves persisted notifications in packet_page too.
    w.crash();
    w.open();
    let reopened = w
        .kernel()
        .view(
            ViewRequest {
                view: "notif-summary".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            },
            now,
        )
        .expect("reopened packet page");
    assert_eq!(reopened.rows.len(), 1);
    assert_eq!(reopened.rows[0]["subject"], "gitlab:p:pipeline:42");
    assert_eq!(reopened.rows[0]["alert"], true);
}

#[test]
fn capability_with_redact_strips_secrets_before_sqlite_intent_and_artifacts() {
    use std::sync::{Arc, Mutex};

    use sw_kernel::{
        ArgumentsRedact, CapabilityDecl, Effect, EffectCall, EffectError, EffectFuture, Execute,
        Kernel, KernelConfig, Receipt, RegistryBuilder, RngIds, SchemaDoc,
    };

    #[derive(Debug)]
    struct CaptureArgs {
        seen: Mutex<Vec<Value>>,
    }

    impl Execute for CaptureArgs {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.seen.lock().expect("seen").push(call.arguments.clone());
            Box::pin(async move {
                Ok(Receipt {
                    provider: call.provider.to_owned(),
                    native: json!({"ok": true}),
                    output: Default::default(),
                    summary: "done".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let handler = Arc::new(CaptureArgs {
        seen: Mutex::new(Vec::new()),
    });
    let mut decl = CapabilityDecl::new(
        name("build.advise.v1"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"command":{"type":"string"},"note":{"type":"string"}},"additionalProperties":false}"#,
        )
        .expect("input schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("output schema"),
        Effect::RepeatableRead(handler.clone()),
        "builder",
    );
    decl.redact = Some(ArgumentsRedact(Arc::new(|args| {
        if let Some(obj) = args.as_object_mut()
            && let Some(cmd) = obj.get("command").and_then(Value::as_str)
        {
            let head = cmd
                .split_whitespace()
                .filter(|tok| !tok.contains('='))
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            if head.is_empty() {
                obj.remove("command");
            } else {
                obj.insert("command".into(), json!(head));
            }
        }
    })));
    let mut builder = RegistryBuilder::new(1);
    builder.register(decl).expect("register");
    let registry = builder.build().expect("registry");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("timestamp");
    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(9)),
        now,
    )
    .expect("open kernel");

    // 1. Inline Intent (< INLINE_ARGUMENTS_BUDGET): secret stripped before entries (`kind=intent`).
    let inline_secret = "SECRET_INLINE_TOKEN_VALUE";
    let inline_op = operation_of(
        &kernel
            .submit(
                person(
                    "build.advise.v1",
                    "advise-inline",
                    json!({"command": format!("TOKEN={inline_secret} cargo test")}),
                ),
                now,
            )
            .expect("submit inline"),
    );

    // 2. Large Intent (> INLINE_ARGUMENTS_BUDGET = 2048): spills to `artifacts`; secret must
    //    be absent from both `entries` (`kind=intent`) and `artifacts`.
    let artifact_secret = "SECRET_ARTIFACT_TOKEN_VALUE";
    let padding = "x".repeat(2600);
    let spilled_op = operation_of(
        &kernel
            .submit(
                person(
                    "build.advise.v1",
                    "advise-spilled",
                    json!({
                        "command": format!("API_KEY={artifact_secret} make smoke"),
                        "note": padding,
                    }),
                ),
                now,
            )
            .expect("submit spilled"),
    );

    for _ in 0..8 {
        let step = checked_step(&mut kernel, now);
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            let done = block_on(req.run());
            kernel.effect_done(done, now).expect("effect done");
        }
    }

    assert_eq!(
        kernel.operation(inline_op).expect("inline op").arguments,
        json!({"command": "cargo test"})
    );
    assert_eq!(
        kernel.operation(spilled_op).expect("spilled op").arguments["command"],
        json!("make smoke")
    );

    let seen = handler.seen.lock().expect("seen");
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], json!({"command": "cargo test"}));
    assert_eq!(seen[1]["command"], json!("make smoke"));

    let conn = rusqlite::Connection::open(&path).expect("sqlite");
    let mut stmt = conn
        .prepare(
            "SELECT operation, body FROM entries WHERE kind = 'intent' AND operation IN (?1, ?2)",
        )
        .expect("prepare entries");
    let intent_bodies: Vec<(String, String)> = stmt
        .query_map([inline_op.to_string(), spilled_op.to_string()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .expect("query entries")
        .collect::<Result<_, _>>()
        .expect("collect entries");
    assert_eq!(intent_bodies.len(), 2);
    for (op_id, body) in &intent_bodies {
        assert!(
            !body.contains(inline_secret) && !body.contains(artifact_secret),
            "intent entry for {op_id} leaked secret: {body}"
        );
    }

    let mut art_stmt = conn
        .prepare("SELECT operation, body FROM artifacts")
        .expect("prepare artifacts");
    let artifact_bodies: Vec<(String, Vec<u8>)> = art_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query artifacts")
        .collect::<Result<_, _>>()
        .expect("collect artifacts");
    assert!(
        artifact_bodies
            .iter()
            .any(|(op_id, _)| op_id == &spilled_op.to_string()),
        "large intent arguments spilled to artifacts table"
    );
    for (op_id, body) in &artifact_bodies {
        let text = String::from_utf8_lossy(body);
        assert!(
            !text.contains(inline_secret) && !text.contains(artifact_secret),
            "artifact for {op_id} leaked secret"
        );
        assert!(
            text.contains("make smoke"),
            "spilled artifact kept redacted command: {text}"
        );
    }
}

#[test]
fn oversized_effect_error_and_keeps_evidence_summary_settle_bounded_and_unblock_give_way() {
    use std::sync::Arc;

    use sw_kernel::{
        CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture,
        Execute, IntentKey, Kernel, KernelConfig, OperationIntent, OperationState, Principal,
        Reason, Receipt, RegistryBuilder, RngIds, SchemaDoc, Terminal,
    };

    #[derive(Debug)]
    struct HugeError;
    impl Execute for HugeError {
        fn execute<'a>(
            &'a self,
            _: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Err(EffectError::new(
                    Code::Failed,
                    Reason::new("SW_TEST_HUGE_ERROR"),
                    "é".repeat(1600), // 3,200 UTF-8 bytes
                ))
            })
        }
    }

    #[derive(Debug)]
    struct HugeEvidenceSummary;
    impl Execute for HugeEvidenceSummary {
        fn execute<'a>(
            &'a self,
            _: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                let mut output = serde_json::Map::new();
                output.insert("verdict".into(), json!("ok"));
                output.insert("payload".into(), json!("p".repeat(5000)));
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output,
                    summary: "s".repeat(5000),
                    resource_generation: None,
                })
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("forge.sqlite");
    let now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("timestamp");
    let any = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).expect("schema");
    let err_decl = CapabilityDecl::new(
        CapabilityName::new("test.huge-error.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(HugeError)),
        "test",
    );
    let mut ev_decl = CapabilityDecl::new(
        CapabilityName::new("test.huge-evidence.v1").expect("cap"),
        any.clone(),
        any,
        Effect::RepeatableRead(Arc::new(HugeEvidenceSummary)),
        "test",
    );
    ev_decl.evidence = true;

    let mut builder = RegistryBuilder::new(1);
    builder.register(err_decl).expect("register err");
    builder.register(ev_decl).expect("register ev");
    let registry = builder.build().expect("registry");
    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(42)),
        now,
    )
    .expect("open");

    // 1. Oversized EffectError (3,200 bytes) with empty output must settle Failed cleanly
    //    (<= 4 KiB entry), retain full diagnostic payload as an artifact, and leave 0 in-flight.
    let err_op = operation_of(
        &kernel
            .submit(person("test.huge-error.v1", "huge-err", json!({})), now)
            .expect("submit huge error"),
    );
    // 2. keeps_evidence capability with 5,000-byte summary + 5,000-byte output must settle
    //    Succeeded cleanly with evidence artifact at index 0 + full summary retained in artifacts.
    let ev_op = operation_of(
        &kernel
            .submit(person("test.huge-evidence.v1", "huge-ev", json!({})), now)
            .expect("submit huge evidence"),
    );

    for _ in 0..8 {
        let step = checked_step(&mut kernel, now);
        if step.effects.is_empty() && step.published.is_empty() {
            break;
        }
        for req in step.effects {
            let done = block_on(req.run());
            kernel.effect_done(done, now).expect("effect done");
        }
    }

    assert_eq!(kernel.in_flight().count(), 0, "no zombie left in running");

    let reader = kernel.reader().expect("reader");
    let err_rec = kernel.operation(err_op).expect("err op");
    assert!(matches!(
        err_rec.state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    let err_res = err_rec.result.as_ref().expect("err result");
    assert!(
        err_res.summary.contains("[truncated; see artifact ev_"),
        "expected truncation pointer in summary: {}",
        err_res.summary
    );
    let err_detail = err_res.error.as_ref().expect("err detail");
    assert!(
        err_detail.message.contains("[truncated; see artifact ev_"),
        "expected truncation pointer in error.message: {}",
        err_detail.message
    );
    assert!(!err_res.artifacts.is_empty(), "expected retained artifact");
    let expected_msg = "é".repeat(1600);
    let retained_err = err_res
        .artifacts
        .iter()
        .find_map(|a| reader.artifact(a.reference).ok().flatten())
        .expect("retained error diagnostic artifact");
    assert_eq!(
        retained_err["error"]["message"].as_str(),
        Some(expected_msg.as_str()),
        "retained artifact must preserve full 3,200-byte UTF-8 error message"
    );

    let ev_rec = kernel.operation(ev_op).expect("ev op");
    assert_eq!(
        ev_rec.state,
        OperationState::Settled(Terminal::Succeeded),
        "keeps_evidence with 5,000-byte summary must succeed"
    );
    let ev_res = ev_rec.result.as_ref().expect("ev result");
    assert!(
        ev_res.artifacts.len() >= 2,
        "expected whole evidence at [0] plus diagnostic summary artifact: {:?}",
        ev_res.artifacts
    );
    let whole_ev = reader
        .artifact(ev_res.artifacts[0].reference)
        .expect("read whole evidence")
        .expect("whole evidence present");
    assert_eq!(whole_ev["verdict"], json!("ok"));
    assert_eq!(whole_ev["payload"], json!("p".repeat(5000)));
    let summary_art = reader
        .artifact(ev_res.artifacts[1].reference)
        .expect("read summary artifact")
        .expect("summary artifact present");
    assert_eq!(summary_art["summary"], json!("s".repeat(5000)));

    // 3. Give-way must complete immediately with no zombie blocking kernel.running.
    let lifetime = kernel.lifetime();
    let daemon_principal = Principal::Daemon(kernel.daemon().0);
    kernel
        .deliver(
            lifetime,
            OperationIntent::GiveWay {
                key: IntentKey::new("gw-after-huge-err").expect("key"),
            },
            &daemon_principal,
            now,
        )
        .expect("deliver give-way");
    for _ in 0..4 {
        let _ = kernel.step(now).expect("step give-way");
        if kernel.operation(lifetime).is_some_and(|r| r.settled()) {
            break;
        }
    }
    assert!(
        kernel.operation(lifetime).is_some_and(|r| r.settled()),
        "give_way lifetime operation must settle immediately once no zombie remains"
    );
}

#[test]
fn decisions_hot_path_is_in_memory_rollback_safe_reopen_safe_and_falls_back_after_f202_eviction() {
    use std::sync::Arc;

    use sw_kernel::{
        CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
        IntentKey, Kernel, KernelConfig, OperationIntent, Principal, Receipt, RegistryBuilder,
        RngIds, SchemaDoc,
    };

    #[derive(Debug)]
    struct QuickWrite;
    impl Execute for QuickWrite {
        fn execute<'a>(
            &'a self,
            _: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: serde_json::Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let make_registry = || {
        let any = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).expect("s");
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new("test.dec-write.v1").expect("cap"),
                any.clone(),
                any,
                Effect::IdempotentWrite(Arc::new(QuickWrite)),
                "test",
            ))
            .expect("register");
        builder.build().expect("registry")
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("forge.sqlite");
    let base_now: jiff::Timestamp = "2026-11-03T15:00:00Z".parse().expect("timestamp");
    let ts = |secs: i64| {
        base_now
            .checked_add(jiff::SignedDuration::from_secs(secs))
            .expect("ts")
    };
    let make_config = || KernelConfig {
        settled_limit: Some(2),
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        policy(),
        make_config(),
        Box::new(RngIds::seeded(77)),
        ts(0),
    )
    .expect("open");

    let op1 = operation_of(
        &kernel
            .submit(person("test.dec-write.v1", "dec-op-1", json!({})), ts(0))
            .expect("submit op1"),
    );
    let after_accept = kernel.decisions(op1).expect("decisions after accept");
    assert_eq!(after_accept.len(), 1);
    assert_eq!(
        kernel.operation(op1).expect("in-memory op1").decisions,
        after_accept
    );

    // Denied delivery rolls back its transaction: must NOT leak a DecisionId into record.decisions.
    let denied = kernel.deliver(
        op1,
        OperationIntent::Cancel {
            key: IntentKey::new("cancel-denied").expect("k"),
        },
        &Principal::Person("intruder@local".into()),
        ts(1),
    );
    assert!(denied.is_err(), "other person cannot cancel op1");
    assert_eq!(
        kernel.decisions(op1).expect("decisions after rollback"),
        after_accept,
        "rolled-back delivery decision must not appear in in-memory decisions"
    );

    // Allowed delivery commits and appends its DecisionId in order.
    let owner_principal = kernel.operation(op1).expect("op1").principal.clone();
    kernel
        .deliver(
            op1,
            OperationIntent::Cancel {
                key: IntentKey::new("cancel-allowed").expect("k"),
            },
            &owner_principal,
            ts(2),
        )
        .expect("owner cancel succeeds");
    let after_cancel = kernel.decisions(op1).expect("decisions after cancel");
    assert_eq!(after_cancel.len(), 2);
    assert_eq!(after_cancel[0], after_accept[0]);
    assert_eq!(
        kernel.operation(op1).expect("in-memory op1").decisions,
        after_cancel
    );

    // Reopen from disk: startup scan populates record.decisions identically.
    drop(kernel);
    let (mut kernel2, _) = Kernel::open(
        &path,
        make_registry(),
        policy(),
        make_config(),
        Box::new(RngIds::seeded(78)),
        ts(10),
    )
    .expect("reopen");
    assert_eq!(
        kernel2
            .operation(op1)
            .expect("op1 loaded at boot")
            .decisions,
        after_cancel,
        "reopened in-memory record must carry all recorded decisions"
    );
    assert_eq!(
        kernel2.decisions(op1).expect("decisions after reopen"),
        after_cancel
    );

    // Submit and settle 4 more ops so F202 (settled_limit = 2) evicts op1 from memory.
    for i in 0..4i64 {
        let _ = kernel2
            .submit(
                person("test.dec-write.v1", &format!("evict-{i}"), json!({})),
                ts(20 + i),
            )
            .expect("submit evict");
        for _ in 0..4 {
            let step = checked_step(&mut kernel2, ts(20 + i));
            if step.effects.is_empty() && step.published.is_empty() {
                break;
            }
            for req in step.effects {
                let done = block_on(req.run());
                kernel2.effect_done(done, ts(20 + i)).expect("done");
            }
        }
    }
    assert!(
        !kernel2.operations().any(|r| r.id == op1),
        "op1 must be evicted from in-memory core.records by F202 settled_limit"
    );
    assert_eq!(
        kernel2
            .decisions(op1)
            .expect("decisions via SQLite fallback"),
        after_cancel,
        "evicted op1 must still return exact decisions via indexed SQLite fallback"
    );
}

#[test]
fn capability_policy_facts_flow_into_decide_and_preview() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use sw_kernel::{
        ArgumentsFacts, CapabilityDecl, Effect, EffectCall, EffectError, EffectFuture, Execute,
        Kernel, KernelConfig, Receipt, RegistryBuilder, RngIds, SchemaDoc,
    };

    #[derive(Debug)]
    struct Noop;
    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
                Ok(Receipt {
                    provider: call.provider.to_owned(),
                    native: json!({"ok": true}),
                    output: Default::default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let mut decl = CapabilityDecl::new(
        name("ingress.share.v1"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"scope":{"type":"string"},"block_dev_paths":{"type":"boolean"}},"additionalProperties":false}"#,
        )
        .expect("input"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("output"),
        Effect::IdempotentWrite(Arc::new(Noop)),
        "ingress",
    );
    decl.policy_facts = Some(ArgumentsFacts(Arc::new(|args| {
        let scope = args
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("tailnet");
        let block = args
            .get("block_dev_paths")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        BTreeMap::from([
            ("ingress_scope".into(), Value::String(scope.into())),
            ("ingress_block_dev_paths".into(), json!(block)),
        ])
    })));

    let mut builder = RegistryBuilder::new(1);
    builder.register(decl).expect("register");
    let registry = builder.build().expect("registry");

    let shipped = sw_kernel::policy::Policy {
        layers: vec![sw_kernel::policy::Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new(
            "approvals",
            vec![sw_kernel::policy::SavedPattern {
                principal: "*@*".into(),
                action: "ingress.share.v1".into(),
                resources: vec!["*".into()],
                scope: sw_kernel::policy::LayerName::User,
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let ts = |secs: i64| -> jiff::Timestamp {
        "2026-12-02T15:00:00Z"
            .parse::<jiff::Timestamp>()
            .expect("base")
            .checked_add(jiff::SignedDuration::from_secs(secs))
            .expect("ts")
    };
    let now = ts(1);
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("swd.db"),
        registry,
        shipped,
        KernelConfig::default(),
        Box::new(RngIds::seeded(11)),
        now,
    )
    .expect("open kernel");

    let person_principal: sw_kernel::Principal = "example@mac".parse().expect("person");
    let agent_principal: sw_kernel::Principal = "agent:claude/s1".parse().expect("agent");

    // Preview honors policy_facts: tailnet+filtered is allowed via saved approval, public asks
    // (person) or denies (agent).
    let (tailnet_person, _) = kernel
        .preview(
            &person_principal,
            None,
            &name("ingress.share.v1"),
            &json!({"scope": "tailnet", "block_dev_paths": true}),
            now,
        )
        .expect("preview tailnet");
    assert_eq!(tailnet_person, sw_kernel::policy::Effect::Allow);

    let (public_person, _) = kernel
        .preview(
            &person_principal,
            None,
            &name("ingress.share.v1"),
            &json!({"scope": "public", "block_dev_paths": true}),
            now,
        )
        .expect("preview public person");
    assert_eq!(public_person, sw_kernel::policy::Effect::Ask);

    let (public_agent, _) = kernel
        .preview(
            &agent_principal,
            None,
            &name("ingress.share.v1"),
            &json!({"scope": "public", "block_dev_paths": true}),
            now,
        )
        .expect("preview public agent");
    assert_eq!(public_agent, sw_kernel::policy::Effect::Deny);

    // Full Decide pipeline honors policy_facts identically.
    let op_tailnet = operation_of(
        &kernel
            .submit(
                person(
                    "ingress.share.v1",
                    "share-tailnet",
                    json!({"scope": "tailnet"}),
                ),
                now,
            )
            .expect("submit tailnet"),
    );
    let step = checked_step(&mut kernel, now);
    assert_eq!(step.effects.len(), 1, "tailnet share runs immediately");
    assert_eq!(
        kernel.operation(op_tailnet).expect("op").state,
        sw_kernel::OperationState::Live(sw_kernel::Live::Running)
    );

    let op_public = operation_of(
        &kernel
            .submit(
                person(
                    "ingress.share.v1",
                    "share-public",
                    json!({"scope": "public"}),
                ),
                ts(2),
            )
            .expect("submit public"),
    );
    let step2 = checked_step(&mut kernel, ts(2));
    assert!(
        step2.effects.is_empty(),
        "public share must wait for once-only ask"
    );
    assert_eq!(
        kernel.operation(op_public).expect("op").state,
        sw_kernel::OperationState::Live(sw_kernel::Live::Waiting)
    );
    let decisions_view = kernel
        .view(
            sw_kernel::ViewRequest {
                view: "decisions".into(),
                operation: None,
                arguments: Default::default(),
                budget: sw_kernel::Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                context: Default::default(),
            },
            ts(2),
        )
        .expect("decisions view");
    assert_eq!(decisions_view.rows.len(), 1);
    assert_eq!(decisions_view.rows[0]["action"], "ingress.share.v1");
    assert_eq!(
        decisions_view.rows[0]["replies"],
        json!(["once", "reject"]),
        "public share ask must offer once/reject without always: {:?}",
        decisions_view.rows[0]
    );
    assert!(
        decisions_view.rows[0].get("save_pattern").is_none()
            || decisions_view.rows[0]["save_pattern"].is_null(),
        "public share ask must not offer a save_pattern: {:?}",
        decisions_view.rows[0]
    );
}

#[test]
fn redact_result_journal_keeps_live_output_bounded_in_ram_and_scrubs_sqlite_and_artifacts() {
    use std::sync::Arc;
    use sw_kernel::{
        ArgumentsRedact, CapabilityDecl, Effect, EffectCall, EffectError, EffectFuture, Execute,
        Kernel, KernelConfig, Receipt, RegistryBuilder, RngIds, SchemaDoc,
    };

    #[derive(Debug)]
    struct TokenIssuer;
    impl Execute for TokenIssuer {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let tag = call
                .arguments
                .get("tag")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_owned();
            let large = call
                .arguments
                .get("large")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Box::pin(async move {
                let mut output = serde_json::Map::new();
                output.insert("token".into(), json!(format!("swg_secret_{tag}")));
                output.insert("tag".into(), json!(tag));
                if large {
                    output.insert("padding".into(), json!("p".repeat(3200)));
                }
                Ok(Receipt {
                    provider: "issuer".into(),
                    native: json!({"tag": output["tag"]}),
                    output,
                    summary: "issued".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let mut decl = CapabilityDecl::new(
        name("token.issue.v1"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(TokenIssuer)),
        "issuer",
    );
    decl.redact_result_journal = Some(ArgumentsRedact(Arc::new(|val| {
        if let Some(obj) = val.as_object_mut()
            && let Some(tok) = obj.get_mut("token")
            && tok.as_str().is_some_and(|s| !s.is_empty())
        {
            *tok = json!("[REDACTED]");
        }
    })));
    let mut builder = RegistryBuilder::new(1);
    builder.register(decl).expect("register");
    let registry = builder.build().expect("registry");

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let mut now: jiff::Timestamp = "2026-11-03T16:00:00Z".parse().expect("timestamp");
    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(17)),
        now,
    )
    .expect("open kernel");

    // Submit 66 operations (including a large one that spills to `artifacts`) to verify both
    // spilled-artifact scrubbing and the 64-entry RAM cap on `ephemeral_results`.
    let mut ops = Vec::new();
    for i in 0..66usize {
        now = now
            .checked_add(jiff::SignedDuration::from_millis(10))
            .expect("tick");
        let op = operation_of(
            &kernel
                .submit(
                    person(
                        "token.issue.v1",
                        &format!("issue-{i}"),
                        json!({"tag": format!("{i}"), "large": i == 65}),
                    ),
                    now,
                )
                .expect("submit"),
        );
        for _ in 0..8 {
            let step = checked_step(&mut kernel, now);
            if step.effects.is_empty() && step.published.is_empty() {
                break;
            }
            for req in step.effects {
                let done = block_on(req.run());
                kernel.effect_done(done, now).expect("effect done");
            }
        }
        ops.push(op);
    }

    // Oldest two (0, 1) were evicted by the 64-entry cap; newest 64 (2..66) remain in RAM.
    assert!(kernel.ephemeral_result(ops[0]).is_none());
    assert!(kernel.ephemeral_result(ops[1]).is_none());
    assert_eq!(
        kernel
            .ephemeral_result(ops[2])
            .and_then(|m| m.get("token"))
            .and_then(Value::as_str),
        Some("swg_secret_2")
    );
    assert_eq!(
        kernel
            .ephemeral_result(ops[65])
            .and_then(|m| m.get("token"))
            .and_then(Value::as_str),
        Some("swg_secret_65")
    );

    // SQLite `entries` and `artifacts` must contain ZERO occurrences of `swg_secret_`.
    let conn = rusqlite::Connection::open(&path).expect("sqlite");
    let mut entry_stmt = conn.prepare("SELECT body FROM entries").expect("entries");
    for body in entry_stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query")
    {
        let body = body.expect("row");
        assert!(
            !body.contains("swg_secret_"),
            "entries row leaked secret: {body}"
        );
    }
    let mut art_stmt = conn
        .prepare("SELECT operation, body FROM artifacts")
        .expect("artifacts");
    let arts: Vec<(String, Vec<u8>)> = art_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("collect");
    assert!(
        arts.iter().any(|(op, _)| op == &ops[65].to_string()),
        "large output must have spilled to artifacts"
    );
    for (op, body) in arts {
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("swg_secret_"),
            "artifact for {op} leaked secret"
        );
        if op == ops[65].to_string() {
            assert!(
                text.contains("[REDACTED]"),
                "spilled artifact must contain [REDACTED]: {text}"
            );
        }
    }
}
