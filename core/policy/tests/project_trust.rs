//! Exact-principal scoping for project trust approvals (`work.project.approve.v1` / `project-trust:*`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use sw_kernel_types::{ContextId, DecisionId, EffectClass};
use sw_policy::{Effect, Layer, Policy, Question, Saved, evaluate};

#[test]
fn project_trust_always_preserves_exact_agent_principal() {
    let mut policy = Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
            )
            .expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", vec![]).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"trust-test"}"#).expect("digest"),
    };
    let id: DecisionId = "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().expect("id");
    let now: Timestamp = "2026-11-28T04:00:00Z".parse().expect("ts");
    let resource = "project-trust:default:sha256:0000000000000000000000000000000000000000000000000000000000000000(destinations=api.github.com)";
    let make_question = |principal: &str| Question {
        principal: principal.parse().expect("principal"),
        action: "work.project.approve.v1".into(),
        effect_class: Some(EffectClass::IdempotentWrite),
        resources: vec![resource.into()],
        destination: None,
        delegation: None,
        facts: BTreeMap::new(),
        intent: None,
        context: ContextId::default(),
    };

    let q1 = make_question("agent:claude/run-1");
    let asked1 = evaluate(&q1, &[], &policy, id, now);
    assert_eq!(asked1.outcome, Effect::Ask);
    let offered = asked1.ask.expect("ask").offered.expect("offered");
    assert_eq!(
        offered.principal, "agent:claude/run-1",
        "project trust Always must preserve the exact agent run principal, never agent:claude/*"
    );

    policy.saved = policy.saved.with(offered).expect("with offered");
    let retry1 = evaluate(&q1, &[], &policy, id, now);
    assert_eq!(
        retry1.outcome,
        Effect::Allow,
        "same agent run must be allowed on retry after Always"
    );

    let q2 = make_question("agent:claude/run-2");
    let asked2 = evaluate(&q2, &[], &policy, id, now);
    assert_eq!(
        asked2.outcome,
        Effect::Ask,
        "different agent run of the same harness must still prompt Ask"
    );
}
