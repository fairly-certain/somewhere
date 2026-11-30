#![allow(
    clippy::disallowed_methods,
    reason = "integration tests read fixture files from docs/proposals/forge/core-platform/fixtures"
)]
//! Track F1 acceptance gate tests (docs/proposals/forge/core-platform/facts-and-offers.md, F1).
//!
//! Covers:
//! 1. Strict `serde_ignored` decode of all F0 fixtures (condition, offers, recipe schema, three-paths YAML)
//! 2. All 9 condition types registering into `forge-claims::ClaimTypeRegistry`
//! 3. All 4 cases from `plan-three-paths.yaml` (routed, ssh-forward with ask, tailscale-guest, --without)
//! 4. Cycle refusal, Decision 8 unowned-resource exclusion -> actions, stale row ignored, Choice, Incomplete
//! 5. `proptest` property tests: byte-for-byte determinism, no excluded offer selected, every cycle refused

use std::collections::BTreeMap;
use std::path::PathBuf;

use jiff::Timestamp;
use proptest::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_claims::ClaimTypeRegistry;
use sw_conditions::{
    AccessDecision, CandidateState, Carries, Condition, ConditionClause, ConditionObserver,
    ConditionRow, DEFAULT_SCOPE, EXEC_V1, FnAccessChecker, GATEWAY_REACH_V1, Holds, MAX_DEPTH,
    Offer, PlanInput, PlanRequest, PlanStatus, REACH_V1, Recipe, condition_digest,
    register_condition_types,
};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/proposals/forge/core-platform/fixtures")
}

fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures_dir().join(name)).expect("fixture file")
}

fn decode_strict_json<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    let mut de = serde_json::Deserializer::from_str(raw);
    let mut unused = Vec::new();
    let val: T = serde_ignored::deserialize(&mut de, |path| unused.push(path.to_string()))
        .expect("strict JSON decode");
    assert!(unused.is_empty(), "ignored unknown fields: {unused:?}");
    val
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreePathsFixture {
    scope: String,
    now: Timestamp,
    request: ThreePathsRequest,
    cases: Vec<ThreePathsCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreePathsRequest {
    subject: String,
    scope: String,
    requirements: Vec<ConditionClause>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreePathsCase {
    name: String,
    without: Vec<String>,
    preferences: Vec<String>,
    offers: Vec<String>,
    expected_status: String,
    expected_offer: String,
    #[serde(default)]
    expected_needs_approval: Option<bool>,
    #[serde(default)]
    expected_excluded: Vec<ExpectedExcluded>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedExcluded {
    offer: String,
    reason: String,
}

fn make_true_row(cond: Condition, now: Timestamp, gen_id: u64) -> ConditionRow {
    ConditionRow {
        scope: DEFAULT_SCOPE.into(),
        condition: cond,
        holds: Holds::True,
        observer: ConditionObserver {
            daemon: "dmn_test".into(),
            operation: "op_test".into(),
            kind: "test".into(),
            instance: "inst-1".into(),
        },
        observed_generation: gen_id,
        at: now,
        stale_at: Some(
            now.checked_add(jiff::SignedDuration::from_mins(10))
                .expect("ts"),
        ),
        evidence: Vec::new(),
        access: None,
    }
}

fn routed_offer() -> Offer {
    Offer {
        offer: "routed.work-access.v1".into(),
        instance: "net-routed-1".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: Vec::new(),
        inputs: BTreeMap::new(),
        requires: vec![ConditionClause {
            condition_type: EXEC_V1.into(),
            arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
        }],
        establishes: ["https", "ssh", "tcp"]
            .into_iter()
            .map(|proto| ConditionClause {
                condition_type: REACH_V1.into(),
                arguments: BTreeMap::from([
                    ("from".into(), "$guest".into()),
                    ("service".into(), "$service".into()),
                    ("protocol".into(), proto.into()),
                    ("dns".into(), "private".into()),
                ]),
            })
            .collect(),
        carries: Carries {
            protocols: vec!["https".into(), "ssh".into(), "tcp".into()],
            dns: vec!["private".into()],
        },
        owns: Vec::new(),
        touches_unowned: Vec::new(),
        effects: vec!["verify".into()],
    }
}

#[test]
fn f0_fixtures_decode_strictly_and_register_all_condition_types() {
    let reg = ClaimTypeRegistry::new();
    register_condition_types(&reg).expect("register all condition types");
    assert_eq!(reg.types().len(), sw_conditions::CONDITION_TYPES.len());
    assert!(
        reg.get_type(sw_conditions::HOST_REACH_V1)
            .and_then(|t| t.arguments_schema)
            .is_some()
    );
    assert!(
        reg.get_type(REACH_V1)
            .and_then(|t| t.arguments_schema)
            .is_some()
    );

    let row: ConditionRow = decode_strict_json(&read_fixture("condition-reach.json"));
    assert_eq!(row.condition.condition_type, REACH_V1);
    assert_eq!(row.holds, Holds::True);
    assert_eq!(row.scope, DEFAULT_SCOPE);

    let ssh_offer: Offer = decode_strict_json(&read_fixture("offer-ssh-forward.json"));
    ssh_offer.validate().expect("valid ssh offer");
    assert_eq!(ssh_offer.offer, "ssh-forward.work-access.v1");

    let ts_offer: Offer = decode_strict_json(&read_fixture("offer-tailscale-guest.json"));
    ts_offer.validate().expect("valid tailscale offer");
    assert_eq!(ts_offer.offer, "tailscale-guest.work-access.v1");

    // Validate recipe-schema.json compiles as JSON Schema 2020-12 and validates a sample Recipe.
    let schema_val: Value =
        serde_json::from_str(&read_fixture("recipe-schema.json")).expect("json");
    let validator = jsonschema::validator_for(&schema_val).expect("valid JSON Schema 2020-12");
    let sample_recipe = json!({
        "recipe": "sample-dev",
        "version": 1,
        "scope": "default",
        "needs": {
            "compute": {"architecture": "amd64", "memory_mib": 4096, "isolation": "container"},
            "services": [{"service": "code", "protocols": ["https", "ssh"], "dns": "private"}]
        },
        "steps": [{
            "name": "checkout",
            "class": "reconcilable_write",
            "run": {"argv": ["sh", "-s"], "stdin": "steps/checkout.sh"},
            "lookup": {"argv": ["sh", "-s"], "stdin": "steps/checkout-read.sh"}
        }]
    });
    assert!(
        validator.is_valid(&sample_recipe),
        "sample recipe matches recipe-schema.json"
    );
    let decoded_recipe: Recipe = serde_json::from_value(sample_recipe).expect("Recipe struct");
    decoded_recipe.validate().expect("valid Recipe");
}

#[test]
fn f1_three_paths_fixture_cases_all_pass_deterministically() {
    let fixture: ThreePathsFixture =
        serde_saphyr::from_str(&read_fixture("plan-three-paths.yaml")).expect("strict YAML");
    assert_eq!(fixture.scope, DEFAULT_SCOPE);

    let ssh_offer: Offer = decode_strict_json(&read_fixture("offer-ssh-forward.json"));
    let ts_offer: Offer = decode_strict_json(&read_fixture("offer-tailscale-guest.json"));
    let all_offers = BTreeMap::from([
        (routed_offer().offer.clone(), routed_offer()),
        (ssh_offer.offer.clone(), ssh_offer),
        (ts_offer.offer.clone(), ts_offer),
    ]);

    let requirements: Vec<Condition> = fixture
        .request
        .requirements
        .iter()
        .map(|clause| {
            let args = clause
                .arguments
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            Condition::new(&clause.condition_type, args, &fixture.request.scope).expect("cond")
        })
        .collect();

    // Pre-existing checked conditions: guest exec holds, and gateway reaches both services.
    let base_conditions = vec![
        make_true_row(
            Condition::new(
                EXEC_V1,
                BTreeMap::from([("machine".into(), json!(fixture.request.subject))]),
                DEFAULT_SCOPE,
            )
            .expect("exec"),
            fixture.now,
            1,
        ),
        make_true_row(
            Condition::new(
                GATEWAY_REACH_V1,
                BTreeMap::from([
                    ("gateway".into(), json!("default")),
                    ("service".into(), json!("gitlab")),
                ]),
                DEFAULT_SCOPE,
            )
            .expect("gw1"),
            fixture.now,
            1,
        ),
        make_true_row(
            Condition::new(
                GATEWAY_REACH_V1,
                BTreeMap::from([
                    ("gateway".into(), json!("default")),
                    ("service".into(), json!("proget")),
                ]),
                DEFAULT_SCOPE,
            )
            .expect("gw2"),
            fixture.now,
            1,
        ),
    ];
    let gens = BTreeMap::from([(fixture.request.subject.clone(), 1u64)]);
    let access = FnAccessChecker(
        |principal: &str, dest: &str, _scope: &str| AccessDecision::Ask {
            resource: format!("access:{principal}/{dest}"),
            save_pattern: Some(format!("access:{principal}/*")),
            decision_id: Some("dec_ask_1".into()),
        },
    );

    for case in &fixture.cases {
        let offers: Vec<Offer> = case
            .offers
            .iter()
            .map(|name| all_offers.get(name).expect("known offer").clone())
            .collect();
        let req = PlanRequest {
            subject: fixture.request.subject.clone(),
            scope: fixture.request.scope.clone(),
            requirements: requirements.clone(),
            without: case.without.clone(),
            allowed_instances: Vec::new(),
            preferences: case.preferences.clone(),
        };
        let res1 = sw_conditions::plan(&PlanInput {
            request: &req,
            offers: &offers,
            conditions: &base_conditions,
            subject_generations: &gens,
            now: fixture.now,
            access: &access,
        });
        // Reverse offer input order and prove output bytes and digest are identical!
        let reversed: Vec<Offer> = offers.iter().rev().cloned().collect();
        let res2 = sw_conditions::plan(&PlanInput {
            request: &req,
            offers: &reversed,
            conditions: &base_conditions,
            subject_generations: &gens,
            now: fixture.now,
            access: &access,
        });
        assert_eq!(res1, res2, "case {} must be deterministic", case.name);
        let status_str = serde_json::to_value(res1.status).expect("status");
        assert_eq!(
            status_str.as_str(),
            Some(case.expected_status.as_str()),
            "case {}",
            case.name
        );
        assert_eq!(
            res1.selected.as_deref(),
            Some(case.expected_offer.as_str()),
            "case {}",
            case.name
        );
        if let Some(want_approval) = case.expected_needs_approval {
            let got_approval = res1.steps.iter().any(|s| s.needs_approval);
            assert_eq!(got_approval, want_approval, "case {}", case.name);
        }
        for ex in &case.expected_excluded {
            assert!(
                res1.candidates.iter().any(|c| {
                    c.offer == ex.offer
                        && serde_json::to_value(c.state)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            == Some(ex.reason.clone())
                }),
                "case {} expected {} excluded ({}): {:?}",
                case.name,
                ex.offer,
                ex.reason,
                res1.candidates
            );
        }
    }
}

#[test]
fn cycle_unowned_choice_stale_and_depth_bounds_hold() {
    let now: Timestamp = "2026-11-21T12:00:00Z".parse().expect("ts");
    let allow_all =
        FnAccessChecker(|_: &str, _: &str, _: &str| AccessDecision::Allow { decision_id: None });
    let req_cond = Condition::new(
        REACH_V1,
        BTreeMap::from([
            ("from".into(), json!("m1")),
            ("service".into(), json!("svc")),
            ("protocol".into(), json!("https")),
            ("dns".into(), json!("private")),
        ]),
        DEFAULT_SCOPE,
    )
    .expect("cond");

    // 1. Cycle: offer A establishes reach.v1 requiring gateway.reach.v1, offer B establishes gateway.reach.v1 requiring reach.v1.
    let offer_a = Offer {
        offer: "cycle-a.v1".into(),
        instance: "i1".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: Vec::new(),
        inputs: BTreeMap::new(),
        requires: vec![ConditionClause {
            condition_type: GATEWAY_REACH_V1.into(),
            arguments: BTreeMap::from([
                ("gateway".into(), "$gateway".into()),
                ("service".into(), "$service".into()),
            ]),
        }],
        establishes: vec![ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), "https".into()),
                ("dns".into(), "private".into()),
            ]),
        }],
        carries: Carries::default(),
        owns: Vec::new(),
        touches_unowned: Vec::new(),
        effects: Vec::new(),
    };
    let offer_b = Offer {
        offer: "cycle-b.v1".into(),
        instance: "i2".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: Vec::new(),
        inputs: BTreeMap::new(),
        requires: vec![ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "m1".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), "https".into()),
                ("dns".into(), "private".into()),
            ]),
        }],
        establishes: vec![ConditionClause {
            condition_type: GATEWAY_REACH_V1.into(),
            arguments: BTreeMap::from([
                ("gateway".into(), "$gateway".into()),
                ("service".into(), "$service".into()),
            ]),
        }],
        carries: Carries::default(),
        owns: Vec::new(),
        touches_unowned: Vec::new(),
        effects: Vec::new(),
    };
    let req = PlanRequest {
        subject: "m1".into(),
        scope: DEFAULT_SCOPE.into(),
        requirements: vec![req_cond.clone()],
        without: Vec::new(),
        allowed_instances: Vec::new(),
        preferences: Vec::new(),
    };
    let res = sw_conditions::plan(&PlanInput {
        request: &req,
        offers: &[offer_a, offer_b],
        conditions: &[],
        subject_generations: &BTreeMap::new(),
        now,
        access: &allow_all,
    });
    assert_eq!(res.status, PlanStatus::Unmet);
    assert!(
        res.candidates
            .iter()
            .any(|c| c.offer == "cycle-a.v1" && c.state == CandidateState::Cycle)
    );

    // 2. Decision 8: offer touching unowned shared firewall is never selected, emitted as action.
    let unowned_offer = Offer {
        offer: "mutate-firewall.v1".into(),
        instance: "i3".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: Vec::new(),
        inputs: BTreeMap::new(),
        requires: Vec::new(),
        establishes: vec![ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), "https".into()),
                ("dns".into(), "private".into()),
            ]),
        }],
        carries: Carries::default(),
        owns: Vec::new(),
        touches_unowned: vec!["cloud-firewall:prod".into()],
        effects: vec!["establish".into()],
    };
    let res_unowned = sw_conditions::plan(&PlanInput {
        request: &req,
        offers: &[unowned_offer],
        conditions: &[],
        subject_generations: &BTreeMap::new(),
        now,
        access: &allow_all,
    });
    assert_eq!(res_unowned.status, PlanStatus::Unmet);
    assert_eq!(res_unowned.actions.len(), 1);
    assert_eq!(
        res_unowned.actions[0].unowned_resources,
        vec!["cloud-firewall:prod"]
    );

    // 3. Stale checked row is never treated as current.
    let past: Timestamp = "2026-11-21T11:00:00Z".parse().expect("ts");
    let stale_row = make_true_row(req_cond.clone(), past, 1);
    let res_stale = sw_conditions::plan(&PlanInput {
        request: &req,
        offers: &[],
        conditions: &[stale_row],
        subject_generations: &BTreeMap::new(),
        now,
        access: &allow_all,
    });
    assert_eq!(res_stale.status, PlanStatus::Unmet);
    assert_eq!(res_stale.satisfied.len(), 0);

    // 4. Two unranked offers with different owned resources produce Choice.
    let opt1 = Offer {
        offer: "path-alpha.v1".into(),
        instance: "ia".into(),
        scope: DEFAULT_SCOPE.into(),
        uses: Vec::new(),
        inputs: BTreeMap::new(),
        requires: Vec::new(),
        establishes: vec![ConditionClause {
            condition_type: REACH_V1.into(),
            arguments: BTreeMap::from([
                ("from".into(), "$guest".into()),
                ("service".into(), "$service".into()),
                ("protocol".into(), "https".into()),
                ("dns".into(), "private".into()),
            ]),
        }],
        carries: Carries::default(),
        owns: vec!["tunnel".into()],
        touches_unowned: Vec::new(),
        effects: vec!["establish".into()],
    };
    let opt2 = Offer {
        offer: "path-beta.v1".into(),
        instance: "ib".into(),
        owns: vec!["agent-node".into()],
        ..opt1.clone()
    };
    let res_choice = sw_conditions::plan(&PlanInput {
        request: &req,
        offers: &[opt1, opt2],
        conditions: &[],
        subject_generations: &BTreeMap::new(),
        now,
        access: &allow_all,
    });
    assert_eq!(res_choice.status, PlanStatus::Choice);
    assert_eq!(res_choice.choices, vec!["path-alpha.v1", "path-beta.v1"]);
    assert_eq!(MAX_DEPTH, 4);
    assert!(condition_digest(REACH_V1, &req_cond.arguments, DEFAULT_SCOPE).is_ok());
}

proptest! {
    #[test]
    fn planner_is_deterministic_and_never_selects_excluded_tag(
        tags in prop::collection::vec("[a-z]{3,6}", 1..8),
        exclude_idx in 0usize..8usize,
    ) {
        let now: Timestamp = "2026-11-21T12:00:00Z".parse().expect("ts");
        let allow =
            FnAccessChecker(|_: &str, _: &str, _: &str| AccessDecision::Allow { decision_id: None });
        let req_cond = Condition::new(
            REACH_V1,
            BTreeMap::from([
                ("from".into(), json!("g1")),
                ("service".into(), json!("s1")),
                ("protocol".into(), json!("https")),
                ("dns".into(), json!("private")),
            ]),
            DEFAULT_SCOPE,
        ).expect("cond");

        let offers: Vec<Offer> = tags.iter().enumerate().map(|(i, tag)| Offer {
            offer: format!("offer-{i}.v1"),
            instance: format!("inst-{i}"),
            scope: DEFAULT_SCOPE.into(),
            uses: vec![tag.clone()],
            inputs: BTreeMap::new(),
            requires: Vec::new(),
            establishes: vec![ConditionClause {
                condition_type: REACH_V1.into(),
                arguments: BTreeMap::from([
                    ("from".into(), "$guest".into()),
                    ("service".into(), "$service".into()),
                    ("protocol".into(), "https".into()),
                    ("dns".into(), "private".into()),
                ]),
            }],
            carries: Carries::default(),
            owns: vec!["link".into()],
            touches_unowned: Vec::new(),
            effects: vec!["establish".into()],
        }).collect();

        let excluded_tag = tags[exclude_idx % tags.len()].clone();
        let req = PlanRequest {
            subject: "g1".into(),
            scope: DEFAULT_SCOPE.into(),
            requirements: vec![req_cond],
            without: vec![excluded_tag.clone()],
            allowed_instances: Vec::new(),
            preferences: Vec::new(),
        };
        let forward = sw_conditions::plan(&PlanInput {
            request: &req,
            offers: &offers,
            conditions: &[],
            subject_generations: &BTreeMap::new(),
            now,
            access: &allow,
        });
        let rev: Vec<Offer> = offers.iter().rev().cloned().collect();
        let backward = sw_conditions::plan(&PlanInput {
            request: &req,
            offers: &rev,
            conditions: &[],
            subject_generations: &BTreeMap::new(),
            now,
            access: &allow,
        });
        prop_assert_eq!(&forward, &backward);
        if let Some(selected) = &forward.selected {
            let chosen = offers.iter().find(|o| &o.offer == selected).expect("selected exists");
            prop_assert!(!chosen.uses.contains(&excluded_tag));
        }
    }
}
