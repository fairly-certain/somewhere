//! The evaluator against `decision-trace.json`, the lattice's rules, and the properties
//! the trace fixture's note asks for.

use std::collections::BTreeMap;

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;

const RULES: &str =
    include_str!("../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const TRACE: &str =
    include_str!("../../../docs/proposals/forge/core-platform/fixtures/decision-trace.json");

fn digest(fill: char) -> Digest<PolicyKind> {
    format!("sha256:{}", fill.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn layer(source: &str, text: &str) -> Layer {
    Layer::parse(source, text).unwrap()
}

/// The fixture's policy: the shipped default, an empty managed organisation layer,
/// `policy-rules.yaml` as the user layer, a workspace that allows agents to delete ticket
/// machines, the run's ceiling and one saved approval for other machines.
fn fixture_policy() -> Policy {
    let ceiling = layer(
        "~/.config/somewhere/ceilings/machines-own-ticket.yaml",
        "layer: ceiling\nversion: 1\nstatements:\n  - id: own-ticket-machines\n    when: {action: 'machine.*', resources: ['apple/int-9299']}\n    effect: allow\n    reason: \"apple/int-9299 belongs to the run's ticket\"\n",
    );
    Policy {
        layers: vec![
            Layer::shipped("0.32.0").unwrap().with_generation(digest('0')),
            layer("managed", "layer: organisation\nversion: 1\nstatements: []\n")
                .with_generation(digest('1')),
            layer("~/.config/somewhere/policy.yaml", RULES).with_generation(
                "sha256:5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f"
                    .parse()
                    .unwrap(),
            ),
            layer(
                "repo/.somewhere/policy.yaml",
                "layer: workspace\nversion: 1\nstatements:\n  - id: agents-may-delete-ticket-machines\n    when: {action: 'machine.delete.*', principal: 'agent:*'}\n    effect: allow\n",
            )
            .with_generation(digest('2')),
        ],
        ceilings: BTreeMap::from([("machines-own-ticket".to_owned(), ceiling)]),
        saved: Saved::new(
            "~/.local/state/somewhere/approvals.json",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "agent:claude/*".into(),
                action: "machine.delete.*".into(),
                resources: vec!["apple/int-91*".into()],
                context: ContextId::default(),
            }],
        )
        .unwrap()
        .with_generation(digest('3')),
        evaluator: "sha256:e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192"
            .parse()
            .unwrap(),
    }
}

fn agent_delete(resource: &str) -> Question {
    Question {
        principal: "agent:claude/session-3f9a".parse().unwrap(),
        delegation: Some(Delegation {
            for_person: "example@mac".parse().unwrap(),
            ceiling: "machines-own-ticket".into(),
            expires: "2026-11-03T18:00:00Z".parse().unwrap(),
            granted_by: "dec_01JBQ9D1F3H5K7M9P1R3T5V7X9".parse().unwrap(),
            proxy: None,
            compute_allowance: None,
        }),
        action: "machine.delete.v1".into(),
        effect_class: Some(EffectClass::ReconcilableWrite),
        resources: vec![resource.into()],
        destination: None,
        facts: BTreeMap::new(),
        intent: Some(IntentRef {
            parent: None,
            key: IntentKey::new("agent-3f9a-delete-int-9299").unwrap(),
        }),
        context: ContextId::default(),
    }
}

fn apple() -> Vec<ModuleFacts> {
    vec![ModuleFacts {
        source: "provider:apple".into(),
        facts: BTreeMap::from([("retained_snapshots".to_owned(), json!(2))]),
    }]
}

fn now() -> Timestamp {
    "2026-11-03T15:40:10Z".parse().unwrap()
}

fn id() -> DecisionId {
    "dec_01JBQ9E4G6J870N2Q4S688W0Y2".parse().unwrap()
}

#[test]
fn the_trace_is_exactly_the_fixtures() {
    let decision = evaluate(
        &agent_delete("apple/int-9299"),
        &apple(),
        &fixture_policy(),
        id(),
        now(),
    );
    assert_eq!(decision.outcome, Effect::Ask);
    let mut fixture: Value = serde_json::from_str(TRACE).unwrap();
    fixture.as_object_mut().unwrap().remove("_note");
    let trace = serde_json::to_value(&decision.trace).unwrap();
    assert_eq!(trace, fixture);
    insta::assert_snapshot!(
        "decision_trace",
        serde_json::to_string_pretty(&trace).unwrap()
    );
    let ask = decision.ask.unwrap();
    assert_eq!(
        ask.offered.unwrap().to_string(),
        "machine.delete.* for agent:claude/* on apple/int-9299"
    );
}

#[test]
fn a_saved_approval_turns_the_ask_into_allow_at_or_below_its_scope() {
    let mut policy = fixture_policy();
    let question = agent_delete("apple/int-9299");
    let asked = evaluate(&question, &apple(), &policy, id(), now());
    let offered = asked.ask.unwrap().offered.unwrap();
    policy.saved = policy.saved.with(offered.clone()).unwrap();
    let allowed = evaluate(&question, &apple(), &policy, id(), now());
    assert_eq!(allowed.outcome, Effect::Allow);
    assert_eq!(allowed.saved, std::slice::from_ref(&offered));
    assert_ne!(
        allowed.generation, asked.generation,
        "the saved file is read"
    );

    // Saved for the default layer only: the user layer's ask is above it.
    let mut low = offered;
    low.scope = LayerName::Default;
    policy.saved = Saved::new("approvals", vec![low]).unwrap();
    let still = evaluate(&question, &apple(), &policy, id(), now());
    assert_eq!(still.outcome, Effect::Ask);
    let TraceRows::Saved { candidates } = &still.trace.layers.last().unwrap().rows else {
        panic!("the last row is the saved layer");
    };
    assert_eq!(
        candidates[0].detail.as_deref(),
        Some("saved for default, below the user layer's ask")
    );
}

#[test]
fn a_final_organisation_ask_is_never_satisfied_by_a_save() {
    let mut policy = fixture_policy();
    policy.layers[1] = layer(
        "managed",
        "layer: organisation\nversion: 1\nstatements:\n  - id: org-asks\n    final: true\n    when: {action: 'machine.delete.*'}\n    effect: ask\n    ask: {replies: [once, reject], deadline: 1h, on_expiry: deny}\n",
    );
    policy.saved = Saved::new(
        "approvals",
        vec![SavedPattern {
            scope: LayerName::Workspace,
            principal: "agent:*".into(),
            action: "machine.*".into(),
            resources: vec!["*".into()],
            context: ContextId::default(),
        }],
    )
    .unwrap();
    let decision = evaluate(&agent_delete("apple/int-9299"), &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Ask);
    let ask = decision.ask.unwrap();
    assert!(
        !ask.replies.contains(&Reply::Always),
        "nothing can be saved"
    );
    assert_eq!(ask.save_pattern, None);
}

#[test]
fn a_question_outside_the_ceiling_is_denied_before_any_layer_is_read() {
    let policy = fixture_policy();
    let decision = evaluate(&agent_delete("apple/int-9300"), &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Deny);
    assert!(decision.trace.layers.is_empty());
    assert!(!decision.trace.ceiling_check.unwrap().within);

    let mut unknown = agent_delete("apple/int-9299");
    if let Some(d) = &mut unknown.delegation {
        d.ceiling = "no-such-ceiling".into();
    }
    let decision = evaluate(&unknown, &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Deny);
    assert_eq!(
        decision.trace.ceiling_check.unwrap().detail,
        "no ceiling is named no-such-ceiling"
    );
}

#[test]
fn a_deny_anywhere_wins_and_nothing_matching_is_a_deny() {
    let policy = fixture_policy();
    let mut base = agent_delete("apple/base");
    base.delegation = None;
    let decision = evaluate(&base, &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Deny, "agents-never-touch-base");

    let mut person = agent_delete("apple/int-9299");
    person.principal = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    person.delegation = None;
    person.action = "machine.frobnicate.v1".into();
    let decision = evaluate(&person, &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Deny, "a final none is deny");
    assert_eq!(decision.denied_for.as_deref(), Some("apple/int-9299"));
}

#[test]
fn several_resources_are_decided_one_by_one_and_joined() {
    let mut policy = fixture_policy();
    policy.ceilings.clear();
    let mut question = agent_delete("apple/int-9299");
    question.delegation = None;
    question.resources = vec!["apple/int-9299".into(), "apple/base".into()];
    let decision = evaluate(&question, &[], &policy, id(), now());
    assert_eq!(decision.outcome, Effect::Deny);
    let TraceRows::Rules { matched, .. } = &decision.trace.layers[2].rows else {
        panic!("the user layer is a rule file");
    };
    let base = matched
        .iter()
        .find(|m| m.id == "agents-never-touch-base")
        .unwrap();
    assert_eq!(base.resources, ["apple/base"]);
}

#[test]
fn modules_that_disagree_about_a_fact_join_deny() {
    let policy = fixture_policy();
    let mut modules = apple();
    modules.push(ModuleFacts {
        source: "provider:other".into(),
        facts: BTreeMap::from([("retained_snapshots".to_owned(), json!(3))]),
    });
    let decision = evaluate(
        &agent_delete("apple/int-9299"),
        &modules,
        &policy,
        id(),
        now(),
    );
    assert_eq!(decision.outcome, Effect::Deny);
    assert_eq!(
        decision.trace.question.facts["retained_snapshots"],
        json!(2)
    );
}

#[test]
fn a_secret_never_transfers_to_a_model_provider() {
    let policy = fixture_policy();
    let mut question = agent_delete("doc:1");
    question.delegation = None;
    question.action = "information.transfer".into();
    question.effect_class = Some(EffectClass::RepeatableRead);
    question.destination = Some("model:claude".into());
    let secret = vec![ModuleFacts {
        source: "provider:docs".into(),
        facts: BTreeMap::from([("content_class".to_owned(), json!("secret"))]),
    }];
    assert_eq!(
        evaluate(&question, &secret, &policy, id(), now()).outcome,
        Effect::Deny
    );
    assert_eq!(
        evaluate(&question, &[], &policy, id(), now()).outcome,
        Effect::Allow
    );
}

/// A wake another daemon carried here for the person under a proxy with their login.
fn proxied_wake(login: Option<&str>, action: &str) -> Question {
    Question {
        principal: "example@mac".parse().unwrap(),
        delegation: Some(Delegation {
            for_person: "example@mac".parse().unwrap(),
            ceiling: sw_kernel_types::principal::PROXY_CEILING.into(),
            expires: "2026-11-03T18:00:00Z".parse().unwrap(),
            granted_by: id(),
            proxy: Some(Box::new(sw_kernel_types::principal::Proxied {
                audience: "dmn_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap(),
                via: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".parse().unwrap(),
                record: "op_01M6P17C88ZSDZED5SGBPVX9AV".parse().unwrap(),
                scope: sw_kernel_types::principal::ProxyScope {
                    action: action.into(),
                    resources: Vec::new(),
                    destination: None,
                    parent: None,
                    key: Some(IntentKey::new("wake-7536").unwrap()),
                    payload_digest: None,
                },
                login: login.map(str::to_owned),
            })),
            compute_allowance: None,
        }),
        action: "machine.start.v1".into(),
        effect_class: Some(EffectClass::ReconcilableWrite),
        resources: vec!["firecracker/int-7536".into()],
        destination: None,
        facts: BTreeMap::new(),
        intent: None,
        context: ContextId::default(),
    }
}

#[test]
fn a_proxy_carries_only_its_one_action_and_a_login_glob_matches_only_its_login() {
    let rules = "layer: user\nversion: 1\nstatements:\n  - {id: by-login, when: {principal: 'login:person@example.com', action: 'machine.*'}, effect: allow}\n";
    let policy = Policy {
        layers: vec![layer("policy.yaml", rules)],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: digest('e').to_string().parse().unwrap(),
    };
    let carried = evaluate(
        &proxied_wake(Some("person@example.com"), "machine.start.v1"),
        &[],
        &policy,
        id(),
        now(),
    );
    assert_eq!(carried.outcome, Effect::Allow);
    assert!(carried.trace.ceiling_check.as_ref().unwrap().within);
    let other = evaluate(
        &proxied_wake(Some("someone@example.com"), "machine.start.v1"),
        &[],
        &policy,
        id(),
        now(),
    );
    assert_eq!(other.outcome, Effect::Deny);
    let mut local = proxied_wake(None, "machine.start.v1");
    local.delegation = None;
    assert_eq!(
        evaluate(&local, &[], &policy, id(), now()).outcome,
        Effect::Deny
    );
    let wider = evaluate(
        &proxied_wake(Some("person@example.com"), "machine.delete.v1"),
        &[],
        &policy,
        id(),
        now(),
    );
    assert_eq!(wider.outcome, Effect::Deny);
    assert!(!wider.trace.ceiling_check.unwrap().within);
}

#[test]
fn a_proxied_ask_offers_the_approval_by_login_at_the_daemon_that_asked() {
    let policy = Policy {
        layers: vec![Layer::shipped("0.32.0").unwrap()],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: digest('e').to_string().parse().unwrap(),
    };
    let asked = evaluate(
        &proxied_wake(Some("person@example.com"), "machine.start.v1"),
        &[],
        &policy,
        id(),
        now(),
    );
    assert_eq!(asked.outcome, Effect::Ask);
    let ask = asked.ask.unwrap();
    assert_eq!(ask.to.to_string(), "example@mac");
    assert_eq!(ask.offered.unwrap().principal, "login:person@example.com");
    assert!(
        ask.save_pattern
            .unwrap()
            .ends_with(" at dmn_01M6FYH37WM416B4G08RYAJBBG")
    );
}

/// K4: a provider bundle's class is a person's to raise. The shipped layer denies an agent run
/// even under a delegation, and asks a person each time with no `always` to save; a daemon's
/// own request matches nothing and is denied.
#[test]
fn a_module_class_is_raised_only_by_a_person_who_answers_each_time() {
    let policy = Policy {
        layers: vec![Layer::shipped("0.32.0").unwrap()],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: digest('e').to_string().parse().unwrap(),
    };
    let mut question = agent_delete("acme-cloud");
    question.action = "module.class.v1".into();
    question.effect_class = Some(EffectClass::IdempotentWrite);
    let agent = evaluate(&question, &[], &policy, id(), now());
    assert_eq!(agent.outcome, Effect::Deny);
    question.principal = "example@mac".parse().unwrap();
    question.delegation = None;
    let person = evaluate(&question, &[], &policy, id(), now());
    assert_eq!(person.outcome, Effect::Ask);
    let ask = person.ask.unwrap();
    assert_eq!(ask.statement, "a-person-raises-a-module-class");
    assert!(!ask.replies.contains(&Reply::Always), "{:?}", ask.replies);
    assert!(ask.offered.is_none());
    question.principal = "dmn_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap();
    assert_eq!(
        evaluate(&question, &[], &policy, id(), now()).outcome,
        Effect::Deny
    );
}

#[test]
fn external_ingress_shares_are_denied_to_agents_and_ask_people_each_time() {
    let policy = Policy {
        layers: vec![Layer::shipped("0.32.0").unwrap()],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: digest('e').to_string().parse().unwrap(),
    };
    for action in ["ingress.share.v1", "ingress.fork-share.v1"] {
        let mut question = agent_delete("docker/web-1");
        question.action = action.into();
        question.effect_class = Some(EffectClass::IdempotentWrite);
        let agent = evaluate(&question, &[], &policy, id(), now());
        assert_eq!(agent.outcome, Effect::Deny, "{action} denied to agent");
        question.principal = "example@mac".parse().unwrap();
        question.delegation = None;
        let person = evaluate(&question, &[], &policy, id(), now());
        assert_eq!(person.outcome, Effect::Ask, "{action} asks person");
        let ask = person.ask.unwrap();
        assert_eq!(
            ask.statement,
            "a-person-approves-each-external-ingress-share"
        );
        assert!(!ask.replies.contains(&Reply::Always), "{:?}", ask.replies);
        assert!(ask.offered.is_none());
        question.principal = "dmn_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap();
        assert_eq!(
            evaluate(&question, &[], &policy, id(), now()).outcome,
            Effect::Deny,
            "{action} denied to daemon"
        );
    }
}

// Property tests over a small vocabulary, so statements match often.

const PRINCIPALS: [&str; 3] = ["example@mac", "agent:claude/run-1", "agent:codex/run-2"];
const ACTIONS: [&str; 3] = ["machine.start.v1", "machine.delete.v1", "build.run.v1"];
const RESOURCES: [&str; 3] = ["apple/int-1", "apple/base", "fc/int-2"];

fn statement_strategy(n: usize) -> impl Strategy<Value = Statement> {
    (
        prop::option::of(prop::sample::select(
            &["*@*", "agent:*", "agent:claude/*"][..],
        )),
        prop::option::of(prop::sample::select(
            &["machine.*", "machine.delete.*", "*"][..],
        )),
        prop::option::of(prop::sample::select(&["apple/*", "apple/base", "fc/*"][..])),
        prop::sample::select(&[Effect::Allow, Effect::Ask, Effect::Deny][..]),
    )
        .prop_map(move |(principal, action, resources, effect)| Statement {
            id: format!("s{n}"),
            when: Selector {
                principal: principal.map(Patterns::one),
                action: action.map(Patterns::one),
                resources: resources.map(Patterns::one),
                ..Selector::default()
            },
            effect,
            ask: (effect == Effect::Ask).then(|| AskRule {
                replies: vec![Reply::Once, Reply::Always, Reply::Reject],
                deadline: jiff::SignedDuration::from_mins(20),
                on_expiry: OnExpiry::Deny,
                escalate_to: None,
            }),
            reason: None,
            is_final: false,
        })
}

fn layer_text(name: LayerName, statements: &[Statement]) -> String {
    serde_json::to_string(&json!({"layer": name, "version": 1, "statements": statements})).unwrap()
}

fn policy_of(layers: &[(LayerName, Vec<Statement>)], saved: Vec<SavedPattern>) -> Policy {
    Policy {
        layers: layers
            .iter()
            .map(|(name, statements)| layer(name.as_str(), &layer_text(*name, statements)))
            .collect(),
        ceilings: BTreeMap::new(),
        saved: Saved::new("saved", saved).unwrap(),
        evaluator: sw_digest::digest::<Fold>("{}").unwrap(),
    }
}

fn layers_strategy() -> impl Strategy<Value = Vec<(LayerName, Vec<Statement>)>> {
    let names = [
        LayerName::Default,
        LayerName::Organisation,
        LayerName::User,
        LayerName::Workspace,
    ];
    (0..4usize)
        .prop_flat_map(|_| {
            (
                prop::collection::vec(statement_strategy(0), 0..3),
                prop::collection::vec(statement_strategy(1), 0..3),
                prop::collection::vec(statement_strategy(2), 0..3),
                prop::collection::vec(statement_strategy(3), 0..3),
            )
        })
        .prop_map(move |(a, b, c, d)| {
            [a, b, c, d]
                .into_iter()
                .zip(names)
                .map(|(mut statements, name)| {
                    for (i, s) in statements.iter_mut().enumerate() {
                        s.id = format!("{name}-{i}");
                    }
                    (name, statements)
                })
                .collect()
        })
}

fn question_strategy() -> impl Strategy<Value = Question> {
    (
        prop::sample::select(&PRINCIPALS[..]),
        prop::sample::select(&ACTIONS[..]),
        prop::sample::subsequence(&RESOURCES[..], 0..3),
    )
        .prop_map(|(principal, action, resources)| Question {
            principal: principal.parse().unwrap(),
            delegation: None,
            action: action.into(),
            effect_class: Some(EffectClass::IdempotentWrite),
            resources: resources.into_iter().map(str::to_owned).collect(),
            destination: None,
            facts: BTreeMap::new(),
            intent: None,
            context: ContextId::default(),
        })
}

fn saved_strategy() -> impl Strategy<Value = Vec<SavedPattern>> {
    prop::collection::vec(
        (
            prop::sample::select(&[LayerName::Default, LayerName::User, LayerName::Workspace][..]),
            prop::sample::select(&["agent:*", "*@*", "*"][..]),
            prop::sample::select(&["machine.*", "*"][..]),
        )
            .prop_map(|(scope, principal, action)| SavedPattern {
                scope,
                principal: principal.into(),
                action: action.into(),
                resources: vec!["*".into()],
                context: ContextId::default(),
            }),
        0..3,
    )
}

// ast-grep-ignore: proptest-names-an-invariant -- ok(invariant): policy evaluation, a pure function of the layers and the question
proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    /// Adding a statement never lowers the join. (A final `none` reads as deny, so an
    /// allow where nothing matched is the one way a statement turns a deny into an allow:
    /// it is the grant.)
    #[test]
    fn adding_a_statement_never_lowers_the_join(
        layers in layers_strategy(),
        extra in statement_strategy(9),
        at in 0..4usize,
        question in question_strategy(),
    ) {
        let join = |layers: &[(LayerName, Vec<Statement>)]| {
            let decision = evaluate(&question, &[], &policy_of(layers, vec![]), id(), now());
            decision.trace.layers.last().map(|l| l.running_outcome)
        };
        let before = join(&layers);
        let mut more = layers.clone();
        more[at].1.push(extra);
        let after = join(&more);
        prop_assert!(after >= before, "{before:?} then {after:?}");
    }

    /// Removing the saved approvals never lowers the outcome.
    #[test]
    fn removing_saved_approvals_never_lowers_the_outcome(
        layers in layers_strategy(),
        saved in saved_strategy(),
        question in question_strategy(),
    ) {
        let with = evaluate(&question, &[], &policy_of(&layers, saved), id(), now()).outcome;
        let without = evaluate(&question, &[], &policy_of(&layers, vec![]), id(), now()).outcome;
        prop_assert!(without >= with, "{with} with the saves, {without} without");
    }

    /// Reordering layers never changes the outcome.
    #[test]
    fn reordering_layers_never_changes_the_outcome(
        layers in layers_strategy(),
        saved in saved_strategy(),
        question in question_strategy(),
        shuffle in Just(vec![0usize, 1, 2, 3]).prop_shuffle(),
    ) {
        let first = evaluate(&question, &[], &policy_of(&layers, saved.clone()), id(), now());
        let reordered: Vec<_> = shuffle.iter().map(|&i| layers[i].clone()).collect();
        let second = evaluate(&question, &[], &policy_of(&reordered, saved), id(), now());
        prop_assert_eq!(first.outcome, second.outcome);
    }

    /// A question outside its ceiling is deny whatever the statements say.
    #[test]
    fn outside_the_ceiling_is_deny_regardless_of_statements(
        layers in layers_strategy(),
        saved in saved_strategy(),
        question in question_strategy(),
    ) {
        let mut policy = policy_of(&layers, saved);
        policy.ceilings.insert(
            "nothing".into(),
            layer("c", "layer: ceiling\nversion: 1\nstatements:\n  - {id: none, effect: deny}\n"),
        );
        let mut question = question;
        question.delegation = Some(Delegation {
            for_person: "example@mac".parse().unwrap(),
            ceiling: "nothing".into(),
            expires: now(),
            granted_by: id(),
            proxy: None,
            compute_allowance: None,
        });
        let decision = evaluate(&question, &[], &policy, id(), now());
        prop_assert_eq!(decision.outcome, Effect::Deny);
        prop_assert!(decision.trace.layers.is_empty());
    }
}
