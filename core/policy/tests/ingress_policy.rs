//! Shipped default policy rules for ingress shares (`ingress.share.v1`,
//! `ingress.fork-share.v1`) and dev SSO persona switching (`ingress.persona.set.v1`,
//! `ingress.persona.clear.v1`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_kernel_types::{ContextId, DecisionId, EffectClass, Reply};
use sw_policy::{
    Effect, Layer, LayerName, ModuleFacts, Policy, Question, Saved, SavedPattern, evaluate,
};

fn shipped_policy(saved: Vec<SavedPattern>) -> Policy {
    Policy {
        layers: vec![Layer::shipped("0.32.0").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", saved).expect("saved"),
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

fn share_facts(scope: &str, block_dev_paths: bool) -> ModuleFacts {
    ModuleFacts {
        source: "capability:ingress.share.v1".into(),
        facts: BTreeMap::from([
            ("ingress_scope".into(), Value::String(scope.into())),
            ("ingress_block_dev_paths".into(), json!(block_dev_paths)),
        ]),
    }
}

#[test]
fn external_ingress_shares_and_dev_personas_enforce_shipped_default_policy() {
    let policy = shipped_policy(Vec::new());
    let saved_policy = shipped_policy(vec![
        SavedPattern {
            principal: "*@*".into(),
            action: "ingress.share.v1".into(),
            resources: vec!["*".into()],
            scope: LayerName::User,
            context: ContextId::default(),
        },
        SavedPattern {
            principal: "*@*".into(),
            action: "ingress.fork-share.v1".into(),
            resources: vec!["*".into()],
            scope: LayerName::User,
            context: ContextId::default(),
        },
        SavedPattern {
            principal: "agent:*".into(),
            action: "ingress.share.v1".into(),
            resources: vec!["*".into()],
            scope: LayerName::User,
            context: ContextId::default(),
        },
    ]);
    let id: DecisionId = "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().expect("id");
    let now: Timestamp = "2026-12-02T01:00:00Z".parse().expect("ts");

    for action in ["ingress.share.v1", "ingress.fork-share.v1"] {
        // 1. Public shares: denied to agents, once-only ask for people (even with saved approvals).
        let public = [share_facts("public", true)];
        let agent_public = evaluate(
            &question("agent:claude/session-3f9a", action),
            &public,
            &saved_policy,
            id,
            now,
        );
        assert_eq!(
            agent_public.outcome,
            Effect::Deny,
            "{action} public denied to agent"
        );

        for pol in [&policy, &saved_policy] {
            let person_public = evaluate(&question("example@mac", action), &public, pol, id, now);
            assert_eq!(
                person_public.outcome,
                Effect::Ask,
                "{action} public asks person"
            );
            let ask = person_public.ask.expect("ask");
            assert_eq!(ask.statement, "a-person-approves-each-public-ingress-share");
            assert!(!ask.replies.contains(&Reply::Always), "{:?}", ask.replies);
            assert!(ask.offered.is_none());
        }

        // 2. Unfiltered shares (block_dev_paths: false, even on tailnet): denied to agents,
        // once-only ask for people even when saved approvals cover the action.
        let unfiltered = [share_facts("tailnet", false)];
        let agent_unfiltered = evaluate(
            &question("agent:claude/session-3f9a", action),
            &unfiltered,
            &saved_policy,
            id,
            now,
        );
        assert_eq!(
            agent_unfiltered.outcome,
            Effect::Deny,
            "{action} unfiltered denied to agent"
        );
        for pol in [&policy, &saved_policy] {
            let person_unfiltered =
                evaluate(&question("example@mac", action), &unfiltered, pol, id, now);
            assert_eq!(
                person_unfiltered.outcome,
                Effect::Ask,
                "{action} unfiltered asks person"
            );
            let ask = person_unfiltered.ask.expect("ask");
            assert_eq!(
                ask.statement,
                "a-person-approves-each-unfiltered-ingress-share"
            );
            assert!(!ask.replies.contains(&Reply::Always), "{:?}", ask.replies);
            assert!(ask.offered.is_none());
        }

        // 3. Safe tailnet + filtered shares: ask with Always by default, and satisfied by
        // user saved-approvals.yaml.
        let tailnet = [share_facts("tailnet", true)];
        let person_tailnet = evaluate(&question("example@mac", action), &tailnet, &policy, id, now);
        assert_eq!(
            person_tailnet.outcome,
            Effect::Ask,
            "{action} tailnet asks by default"
        );
        let ask = person_tailnet.ask.expect("ask");
        assert_eq!(ask.statement, "writes-ask");
        assert!(ask.replies.contains(&Reply::Always), "{:?}", ask.replies);

        let person_tailnet_saved = evaluate(
            &question("example@mac", action),
            &tailnet,
            &saved_policy,
            id,
            now,
        );
        assert_eq!(
            person_tailnet_saved.outcome,
            Effect::Allow,
            "{action} tailnet allowed by saved approval"
        );

        let agent_tailnet = evaluate(
            &question("agent:claude/session-3f9a", action),
            &tailnet,
            &policy,
            id,
            now,
        );
        assert_eq!(
            agent_tailnet.outcome,
            Effect::Ask,
            "{action} tailnet asks for agent so a person can approve"
        );

        let daemon = evaluate(
            &question("dmn_01M6FYH37WM416B4G08RYAJBBG", action),
            &tailnet,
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
