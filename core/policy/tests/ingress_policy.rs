//! Shipped default policy rules for ingress external shares (`ingress.share.v1`,
//! `ingress.fork-share.v1`) and dev SSO persona switching (`ingress.persona.set.v1`,
//! `ingress.persona.clear.v1`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use sw_kernel_types::{ContextId, DecisionId, EffectClass, Reply};
use sw_policy::{Effect, Layer, Policy, Question, Saved, evaluate};

fn shipped_policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("0.32.0").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"ingress-policy-test"}"#).expect("digest"),
    }
}

fn question(principal: &str, action: &str) -> Question {
    Question {
        principal: principal.parse().expect("principal"),
        delegation: None,
        action: action.into(),
        effect_class: Some(EffectClass::IdempotentWrite),
        resources: vec!["docker/web-1".into()],
        destination: None,
        facts: BTreeMap::new(),
        intent: None,
        context: ContextId::default(),
    }
}

#[test]
fn external_ingress_shares_and_dev_personas_enforce_shipped_default_policy() {
    let policy = shipped_policy();
    let id: DecisionId = "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().expect("id");
    let now: Timestamp = "2026-12-02T01:00:00Z".parse().expect("ts");

    for action in ["ingress.share.v1", "ingress.fork-share.v1"] {
        let agent = evaluate(
            &question("agent:claude/session-3f9a", action),
            &[],
            &policy,
            id,
            now,
        );
        assert_eq!(agent.outcome, Effect::Deny, "{action} denied to agent");

        let person = evaluate(&question("example@mac", action), &[], &policy, id, now);
        assert_eq!(person.outcome, Effect::Ask, "{action} asks person");
        let ask = person.ask.expect("ask");
        assert_eq!(
            ask.statement,
            "a-person-approves-each-external-ingress-share"
        );
        assert!(!ask.replies.contains(&Reply::Always), "{:?}", ask.replies);
        assert!(ask.offered.is_none());

        let daemon = evaluate(
            &question("dmn_01M6FYH37WM416B4G08RYAJBBG", action),
            &[],
            &policy,
            id,
            now,
        );
        assert_eq!(daemon.outcome, Effect::Deny, "{action} denied to daemon");
    }

    for action in ["ingress.persona.set.v1", "ingress.persona.clear.v1"] {
        let agent = evaluate(
            &question("agent:claude/session-3f9a", action),
            &[],
            &policy,
            id,
            now,
        );
        assert_eq!(agent.outcome, Effect::Deny, "{action} denied to agent");
    }
}
