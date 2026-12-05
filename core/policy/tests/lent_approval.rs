//! Lent approvals and pay-as-you-go spend in the shipped default policy: an approved
//! `offload.run.v1` that cannot spend pay-as-you-go lends its approval to the steps its plan
//! dispatches, and a write that states `allow_payg: true` asks a person every time, whatever
//! is saved or lent.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_kernel_types::id::OperationId;
use sw_kernel_types::principal::Delegation;
use sw_kernel_types::{ContextId, DecisionId, EffectClass, Reply};
use sw_policy::{
    Decision, Effect, Layer, LayerName, Lender, ModuleFacts, Policy, Question, Saved, SavedPattern,
    TraceRows, evaluate, evaluate_lent,
};

const PERSON: &str = "example@mac";
const AGENT: &str = "agent:claude/session-3f9a";
const OFFLOAD: &str = "offload.run.v1";
const CLEANUP: &str = "offload.cleanup.v1";
const RESERVE: &str = "placement.apply.v1";

fn policy_of(layers: Vec<Layer>, saved: Vec<SavedPattern>) -> Policy {
    Policy {
        layers,
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", saved).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"lent-approval-test"}"#).expect("digest"),
    }
}

fn shipped(saved: Vec<SavedPattern>) -> Policy {
    policy_of(vec![Layer::shipped("0.32.0").expect("shipped")], saved)
}

fn write(principal: &str, action: &str) -> Question {
    Question {
        principal: principal.parse().expect("principal"),
        delegation: None,
        action: action.into(),
        effect_class: Some(EffectClass::IdempotentWrite),
        resources: Vec::new(),
        destination: None,
        facts: BTreeMap::new(),
        intent: None,
        context: ContextId::default(),
    }
}

fn lender(action: &str, facts: &[(&str, Value)]) -> Lender {
    Lender {
        operation: "op_01JBQ8M7A4C6E8G0J274N6Q8S0"
            .parse::<OperationId>()
            .expect("operation"),
        action: action.into(),
        facts: facts
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect(),
    }
}

fn non_payg_offload() -> Lender {
    lender(OFFLOAD, &[("allow_payg", json!(false))])
}

fn payg(allow: bool) -> Vec<ModuleFacts> {
    vec![ModuleFacts {
        source: "capability:test".into(),
        facts: BTreeMap::from([("allow_payg".to_owned(), json!(allow))]),
    }]
}

fn saved_for(principal: &str, action: &str) -> SavedPattern {
    SavedPattern {
        scope: LayerName::Workspace,
        principal: principal.into(),
        action: action.into(),
        resources: vec!["*".into()],
        context: Default::default(),
    }
}

fn decide(
    question: &Question,
    facts: &[ModuleFacts],
    policy: &Policy,
    lender: Option<&Lender>,
) -> Decision {
    let id: DecisionId = "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().expect("id");
    let now: Timestamp = "2026-12-05T01:00:00Z".parse().expect("ts");
    evaluate_lent(question, facts, policy, lender, id, now)
}

/// The trace row a lender adds: the lends judged, in file order.
fn lent_row(decision: &Decision) -> Vec<(String, bool, Option<&'static str>, Option<String>)> {
    let row = decision
        .trace
        .layers
        .iter()
        .find(|l| l.source.starts_with("lent:"))
        .expect("a lent row");
    assert_eq!(row.layer, LayerName::Saved);
    let TraceRows::Saved { candidates } = &row.rows else {
        panic!("a lent row lists its lends as candidates");
    };
    candidates
        .iter()
        .map(|c| {
            (
                c.pattern.clone(),
                c.satisfies,
                c.failed_on,
                c.detail.clone(),
            )
        })
        .collect()
}

#[test]
fn an_approved_non_payg_offload_lends_its_approval_to_each_step_of_its_plan() {
    let policy = shipped(Vec::new());
    let offload = non_payg_offload();
    for principal in [PERSON, AGENT] {
        for step in [RESERVE, "placement.release.v1"] {
            let question = write(principal, step);
            // Alone, the step asks, as every write does: nothing is saved.
            let alone = decide(&question, &[], &policy, None);
            assert_eq!(alone.outcome, Effect::Ask, "{principal} {step} alone");
            assert_eq!(
                alone.ask.as_ref().map(|a| a.statement.as_str()),
                Some("writes-ask")
            );
            assert!(
                !alone
                    .trace
                    .layers
                    .iter()
                    .any(|l| l.source.starts_with("lent:")),
                "no lender, no lent row"
            );
            // Dispatched by the approved offload's plan, it is allowed with no second ask.
            let lent = decide(&question, &[], &policy, Some(&offload));
            assert_eq!(lent.outcome, Effect::Allow, "{principal} {step} lent");
            assert!(lent.ask.is_none());
            assert!(lent.saved.is_empty(), "a lend is not a saved approval");
            let rows = lent_row(&lent);
            assert_eq!(
                rows.first(),
                Some(&(
                    format!(
                        "an-approved-offload-lends-its-approval-to-its-placement lent by {OFFLOAD}"
                    ),
                    true,
                    None,
                    None
                )),
                "{principal} {step}"
            );
        }
    }
}

#[test]
fn a_lend_names_its_parent_its_children_and_the_parents_facts_exactly() {
    let policy = shipped(Vec::new());
    let reserve = write(PERSON, RESERVE);
    // A parent that states allow_payg true, states nothing, or states something that is not
    // false lends nothing: the lend fails closed.
    for (case, facts) in [
        ("payg", vec![("allow_payg", json!(true))]),
        ("no fact", vec![]),
        ("another fact", vec![("spend", json!("none"))]),
        ("not a boolean", vec![("allow_payg", json!("no"))]),
        ("null", vec![("allow_payg", Value::Null)]),
        ("a list", vec![("allow_payg", json!([false]))]),
    ] {
        let decision = decide(&reserve, &[], &policy, Some(&lender(OFFLOAD, &facts)));
        assert_eq!(decision.outcome, Effect::Ask, "{case}");
        assert_eq!(
            lent_row(&decision).first().map(|r| (r.1, r.2)),
            Some((false, Some("parent_facts"))),
            "{case}"
        );
    }
    // Another parent lends nothing, even one that states the fact.
    for parent in [
        "machine.create.v1",
        "offload.run.v2",
        "offload.run",
        "build.run.v1",
    ] {
        let other = lender(parent, &[("allow_payg", json!(false))]);
        let decision = decide(&reserve, &[], &policy, Some(&other));
        assert_eq!(decision.outcome, Effect::Ask, "{parent}");
        assert!(
            lent_row(&decision)
                .iter()
                .all(|r| !r.1 && r.2 == Some("parent")),
            "{parent}"
        );
    }
    // A step the lend does not name is not lent to, however near its name.
    // The machines an offload makes, runs on and deletes, and its cleanup, keep their own asks.
    for step in [
        "machine.create.v1",
        "machine.exec.v1",
        "machine.delete.v1",
        "machine.stop.v1",
        CLEANUP,
        "placement.apply",
        "placement.apply.v2",
        "workspace.run.v1",
        "kernel.approval.save.v1",
        OFFLOAD,
    ] {
        let decision = decide(
            &write(PERSON, step),
            &[],
            &policy,
            Some(&non_payg_offload()),
        );
        assert_eq!(decision.outcome, Effect::Ask, "{step}");
        assert_eq!(
            lent_row(&decision).first().map(|r| (r.1, r.2)),
            Some((false, Some("children"))),
            "{step}"
        );
    }
    // A cleanup lends nothing, with or without a spend fact: a client may submit one under
    // its own offload, and what it deletes is decided where the ask names the machine.
    for facts in [vec![], vec![("allow_payg", json!(false))]] {
        let cleanup = lender(CLEANUP, &facts);
        for step in [
            "machine.delete.v1",
            "placement.release.v1",
            RESERVE,
            "machine.create.v1",
            "machine.exec.v1",
            CLEANUP,
        ] {
            let decision = decide(&write(AGENT, step), &[], &policy, Some(&cleanup));
            assert_eq!(decision.outcome, Effect::Ask, "{step}");
            assert!(lent_row(&decision).iter().all(|r| !r.1), "{step}");
        }
    }
}

#[test]
fn nothing_asking_judges_no_lend_and_a_lend_covers_only_the_resources_that_ask() {
    let offload = non_payg_offload();
    let with = |layer: &str, body: &str| {
        let text = format!("layer: {layer}\nversion: 1\nstatements:\n{body}");
        policy_of(
            vec![
                Layer::shipped("0.32.0").expect("shipped"),
                Layer::parse("policy.yaml", &text).expect("layer"),
            ],
            Vec::new(),
        )
    };
    // A read is allowed and a denied write is denied before any lend is looked at: the lent
    // row names no lend, as the saved row names no approval.
    let mut read = write(AGENT, "placement.plan.v1");
    read.effect_class = Some(EffectClass::RepeatableRead);
    let allowed = decide(&read, &[], &shipped(Vec::new()), Some(&offload));
    assert_eq!(allowed.outcome, Effect::Allow);
    assert!(lent_row(&allowed).is_empty());
    let denied = with(
        "user",
        "  - id: no-reservations\n    when:\n      action: placement.apply.v1\n    effect: deny\n",
    );
    let decision = decide(&write(AGENT, RESERVE), &[], &denied, Some(&offload));
    assert_eq!(decision.outcome, Effect::Deny);
    assert!(lent_row(&decision).is_empty());
    // Facts two modules disagree on join deny, and no lend lowers that.
    let disagree = [
        ModuleFacts {
            source: "a".into(),
            facts: BTreeMap::from([("allow_payg".to_owned(), json!(false))]),
        },
        ModuleFacts {
            source: "b".into(),
            facts: BTreeMap::from([("allow_payg".to_owned(), json!(true))]),
        },
    ];
    let decision = decide(
        &write(AGENT, RESERVE),
        &disagree,
        &shipped(Vec::new()),
        Some(&offload),
    );
    assert_eq!(decision.outcome, Effect::Deny);

    // A question about several resources is decided one by one: the lend covers the one only
    // the shipped layer asks about, and the outcome is still the join with the others.
    let several = |resources: &[&str]| Question {
        resources: resources.iter().map(|r| (*r).to_owned()).collect(),
        ..write(AGENT, RESERVE)
    };
    let asked_above = with(
        "user",
        "  - id: ask-on-prod\n    when:\n      action: placement.apply.v1\n      resources: \"boat/prod-*\"\n    effect: ask\n    ask:\n      replies: [once, always, reject]\n      deadline: 1h\n      on_expiry: deny\n",
    );
    let decision = decide(
        &several(&["boat/dev-1", "boat/prod-1"]),
        &[],
        &asked_above,
        Some(&offload),
    );
    assert_eq!(decision.outcome, Effect::Ask, "one resource still asks");
    assert_eq!(
        decision.ask.as_ref().map(|a| a.statement.as_str()),
        Some("ask-on-prod")
    );
    let row = decision
        .trace
        .layers
        .iter()
        .find(|l| l.source.starts_with("lent:"))
        .expect("a lent row");
    let TraceRows::Saved { candidates } = &row.rows else {
        panic!("candidates");
    };
    assert_eq!(candidates[0].resources, vec!["boat/dev-1".to_owned()]);
    assert!(!candidates[0].satisfies, "not every resource was covered");
    let denied_one = with(
        "user",
        "  - id: never-prod\n    when:\n      action: placement.apply.v1\n      resources: \"boat/prod-*\"\n    effect: deny\n",
    );
    let decision = decide(
        &several(&["boat/dev-1", "boat/prod-1"]),
        &[],
        &denied_one,
        Some(&offload),
    );
    assert_eq!(
        decision.outcome,
        Effect::Deny,
        "a denied resource denies the whole"
    );
    let decision = decide(
        &several(&["boat/dev-1", "boat/dev-2"]),
        &[],
        &asked_above,
        Some(&offload),
    );
    assert_eq!(
        decision.outcome,
        Effect::Allow,
        "every resource was lent to"
    );
}

#[test]
fn a_lend_never_reaches_past_a_delegations_ceiling() {
    let ceiling = |body: &str| {
        Layer::parse(
            "ceiling",
            &format!("layer: ceiling\nversion: 1\nstatements:\n{body}"),
        )
        .expect("ceiling")
    };
    let mut policy = shipped(Vec::new());
    policy.ceilings = BTreeMap::from([
        (
            "offloads-only".to_owned(),
            ceiling("  - {id: offload, when: {action: 'offload.run.v1'}, effect: allow}\n"),
        ),
        (
            "offloads-and-placement".to_owned(),
            ceiling(
                "  - {id: offload, when: {action: ['offload.run.v1', 'placement.*']}, effect: allow}\n",
            ),
        ),
    ]);
    let under = |name: &str| Question {
        delegation: Some(Delegation {
            for_person: PERSON.parse().expect("person"),
            ceiling: name.into(),
            expires: "2026-12-06T00:00:00Z".parse().expect("ts"),
            granted_by: "dec_01JBQ9D1F3H5K7M9P1R3T5V7X9".parse().expect("decision"),
            proxy: None,
            compute_allowance: None,
        }),
        ..write(AGENT, RESERVE)
    };
    // Outside the run's ceiling the reservation is denied before any layer or lend is read.
    let outside = decide(
        &under("offloads-only"),
        &[],
        &policy,
        Some(&non_payg_offload()),
    );
    assert_eq!(outside.outcome, Effect::Deny);
    assert!(
        !outside
            .trace
            .layers
            .iter()
            .any(|l| l.source.starts_with("lent:")),
        "nothing was lent outside the ceiling"
    );
    // Within it the lend applies, and a ceiling the daemon does not hold is a deny.
    let within = decide(
        &under("offloads-and-placement"),
        &[],
        &policy,
        Some(&non_payg_offload()),
    );
    assert_eq!(within.outcome, Effect::Allow);
    let unknown = decide(&under("no-such"), &[], &policy, Some(&non_payg_offload()));
    assert_eq!(unknown.outcome, Effect::Deny);
}

/// The statement that makes pay-as-you-go spend ask every time, as a rule file carries it.
/// The shipped layer does not hold it yet: it rests on the compute family stating the fact,
/// so it ships with that. Here it proves that nothing saved or lent ever covers it.
const PAYG_ASKS_EACH_TIME: &str = r#"layer: default
version: 1
statements:
  - id: a-person-approves-each-payg-spend
    when:
      principal: ["*@*", "agent:*"]
      effect_class: [idempotent_write, reconcilable_write, non_replayable]
      facts:
        allow_payg: "true"
    effect: ask
    ask:
      replies: [once, reject]
      deadline: 1h
      on_expiry: deny
"#;

#[test]
fn a_payg_offload_and_its_steps_ask_under_the_shipped_policy_and_are_never_lent() {
    let policy = shipped(Vec::new());
    for principal in [PERSON, AGENT] {
        // The offload itself asks, whether or not it may spend pay-as-you-go.
        for allow in [true, false] {
            let decision = decide(&write(principal, OFFLOAD), &payg(allow), &policy, None);
            assert_eq!(decision.outcome, Effect::Ask, "{principal} offload {allow}");
        }
        // Each step of an offload that may spend pay-as-you-go asks: nothing is lent.
        let spending = lender(OFFLOAD, &[("allow_payg", json!(true))]);
        for step in [
            RESERVE,
            "placement.release.v1",
            "machine.create.v1",
            "machine.exec.v1",
            "machine.delete.v1",
            CLEANUP,
        ] {
            let decision = decide(&write(principal, step), &[], &policy, Some(&spending));
            assert_eq!(decision.outcome, Effect::Ask, "{principal} {step}");
            let ask = decision.ask.as_ref().expect("an ask");
            assert_eq!(ask.statement, "writes-ask");
            assert_eq!(ask.to.to_string(), principal);
            assert!(lent_row(&decision).iter().all(|r| !r.1), "{step}");
        }
    }
}

#[test]
fn payg_spend_asks_a_person_every_time_whatever_is_saved_or_lent() {
    let saved = vec![
        saved_for("*@*", "*"),
        saved_for("agent:*", "*"),
        saved_for(PERSON, OFFLOAD),
        saved_for(PERSON, RESERVE),
    ];
    // Read before the shipped statements, as it stands before writes-ask in a rule file: among
    // asks of one rank the first is the one put to the person, and this one offers no always.
    let policy = policy_of(
        vec![
            Layer::parse("payg.yaml", PAYG_ASKS_EACH_TIME).expect("payg"),
            Layer::shipped("0.32.0").expect("shipped"),
        ],
        saved,
    );
    for principal in [PERSON, AGENT] {
        for action in [OFFLOAD, RESERVE, "machine.create.v1"] {
            let question = write(principal, action);
            for lent_by in [
                None,
                Some(non_payg_offload()),
                Some(lender(OFFLOAD, &[("allow_payg", json!(true))])),
                Some(lender(CLEANUP, &[])),
            ] {
                let decision = decide(&question, &payg(true), &policy, lent_by.as_ref());
                assert_eq!(
                    decision.outcome,
                    Effect::Ask,
                    "{principal} {action} lent by {lent_by:?}"
                );
                let ask = decision.ask.as_ref().expect("an ask");
                assert_eq!(ask.statement, "a-person-approves-each-payg-spend");
                assert_eq!(ask.replies, vec![Reply::Once, Reply::Reject]);
                assert!(ask.offered.is_none(), "payg offers no approval to save");
                assert_eq!(ask.to.to_string(), principal);
                assert!(decision.saved.is_empty(), "no saved approval applied");
                if lent_by.is_some() {
                    assert!(
                        lent_row(&decision).iter().all(|r| !r.1),
                        "no lend satisfied a payg ask"
                    );
                }
            }
            // The same write without payg spend is covered by what is saved.
            let plain = decide(&question, &payg(false), &policy, None);
            assert_eq!(
                plain.outcome,
                Effect::Allow,
                "{principal} {action} non-payg"
            );
        }
    }
    // A read that states the fact is still a read: the statement is about spend, a write.
    let mut read = write(AGENT, "placement.plan.v1");
    read.effect_class = Some(EffectClass::RepeatableRead);
    assert_eq!(
        decide(&read, &payg(true), &policy, None).outcome,
        Effect::Allow
    );
}

#[test]
fn a_lend_never_lowers_a_deny_a_once_only_ask_or_a_higher_layers_ask() {
    let offload = non_payg_offload();
    let with = |layer: &str, body: &str| {
        let text = format!("layer: {layer}\nversion: 1\nstatements:\n{body}");
        policy_of(
            vec![
                Layer::shipped("0.32.0").expect("shipped"),
                Layer::parse("policy.yaml", &text).expect("layer"),
            ],
            Vec::new(),
        )
    };
    let reserve = write(AGENT, RESERVE);

    // A deny in any layer stands.
    let denied = with(
        "user",
        "  - id: no-reservations\n    when:\n      action: placement.apply.v1\n    effect: deny\n",
    );
    assert_eq!(
        decide(&reserve, &[], &denied, Some(&offload)).outcome,
        Effect::Deny
    );

    // An ask the owner adds in a layer above the lend's stands, and still offers always.
    let asked = with(
        "user",
        "  - id: ask-each-reservation\n    when:\n      action: placement.apply.v1\n    effect: ask\n    ask:\n      replies: [once, always, reject]\n      deadline: 1h\n      on_expiry: deny\n",
    );
    let decision = decide(&reserve, &[], &asked, Some(&offload));
    assert_eq!(decision.outcome, Effect::Ask);
    assert_eq!(
        decision.ask.as_ref().map(|a| a.statement.as_str()),
        Some("ask-each-reservation")
    );
    assert_eq!(
        lent_row(&decision).first().and_then(|r| r.3.clone()),
        Some("lent by the default layer, below the user layer's ask".to_owned())
    );

    // A final organisation ask and a once-only ask stand.
    let fin = with(
        "organisation",
        "  - id: org-asks\n    when:\n      action: placement.apply.v1\n    effect: ask\n    final: true\n    ask:\n      replies: [once, reject]\n      deadline: 1h\n      on_expiry: deny\n",
    );
    let decision = decide(&reserve, &[], &fin, Some(&offload));
    assert_eq!(decision.outcome, Effect::Ask);
    assert_eq!(
        lent_row(&decision).first().and_then(|r| r.3.clone()),
        Some("a final statement asks".to_owned())
    );
    let once = with(
        "default",
        "  - id: once-only\n    when:\n      action: placement.apply.v1\n    effect: ask\n    ask:\n      replies: [once, reject]\n      deadline: 1h\n      on_expiry: deny\n",
    );
    let decision = decide(&reserve, &[], &once, Some(&offload));
    assert_eq!(decision.outcome, Effect::Ask);
    assert_eq!(
        lent_row(&decision).first().and_then(|r| r.3.clone()),
        Some("an asking statement offers no always reply".to_owned())
    );

    // The policy with no lender decides exactly as `evaluate` does.
    let id: DecisionId = "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().expect("id");
    let now: Timestamp = "2026-12-05T01:00:00Z".parse().expect("ts");
    let policy = shipped(Vec::new());
    let plain = evaluate(&reserve, &[], &policy, id, now);
    let unlent = decide(&reserve, &[], &policy, None);
    assert_eq!(plain.outcome, unlent.outcome);
    assert_eq!(
        serde_json::to_value(&plain.trace).expect("trace"),
        serde_json::to_value(&unlent.trace).expect("trace")
    );
}

#[test]
fn a_rule_file_refuses_a_lend_that_is_not_exact() {
    let file = |layer: &str, lend: &str| {
        Layer::parse(
            "policy.yaml",
            &format!("layer: {layer}\nversion: 1\nlends:\n{lend}"),
        )
    };
    let ok = "  - id: a\n    parent: offload.run.v1\n    children: [placement.apply.v1]\n    parent_facts:\n      allow_payg: \"false\"\n";
    for layer in ["default", "organisation", "user"] {
        assert_eq!(file(layer, ok).expect("an exact lend").lends().len(), 1);
    }
    for (case, layer, lend, says) in [
        (
            "a ceiling",
            "ceiling",
            ok,
            "a ceiling layer lends no approval",
        ),
        (
            "a workspace file, which ranks above the owner's asks",
            "workspace",
            ok,
            "a workspace layer lends no approval",
        ),
        (
            "a parent glob",
            "user",
            "  - id: a\n    parent: \"offload.*\"\n    children: [placement.apply.v1]\n",
            "parent names one capability exactly",
        ),
        (
            "a child glob",
            "user",
            "  - id: a\n    parent: offload.run.v1\n    children: [\"*\"]\n",
            "children names each capability exactly",
        ),
        (
            "a fact glob",
            "user",
            "  - id: a\n    parent: offload.run.v1\n    children: [placement.apply.v1]\n    parent_facts:\n      allow_payg: \"*\"\n",
            "parent_facts names each fact and its values exactly",
        ),
        (
            "no id",
            "user",
            "  - id: \"\"\n    parent: offload.run.v1\n    children: [placement.apply.v1]\n",
            "a lend has no id",
        ),
        (
            "an id twice",
            "user",
            "  - id: a\n    parent: offload.run.v1\n    children: [placement.apply.v1]\n  - id: a\n    parent: offload.run.v1\n    children: [placement.release.v1]\n",
            "lend a appears twice",
        ),
        (
            "an unknown member",
            "user",
            "  - id: a\n    parent: offload.run.v1\n    children: [placement.apply.v1]\n    principal: \"*\"\n",
            "unknown field",
        ),
    ] {
        let error = file(layer, lend).expect_err(case);
        assert!(error.detail.contains(says), "{case}: {}", error.detail);
    }
    // No children is refused where the list is read or where it is checked.
    assert!(
        file(
            "user",
            "  - id: a\n    parent: offload.run.v1\n    children: []\n"
        )
        .is_err()
    );
}
