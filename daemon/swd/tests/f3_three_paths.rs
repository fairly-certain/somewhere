//! F3 end-to-end gate: three network paths (`routed`, `ssh-forward`, `tailscale-guest`) answer
//! the exact same request JSON through real `forge-core::Driver` compositions with `conditions`
//! and `plans` Views, gateway asks + saved approvals, `--without` constraints, staleness,
//! access revocation, and Decision 8 unowned-resource actions.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_bundle::network_role::{GuestRunner, NetworkKind};
use sw_claims::ClaimTypeRegistry;
use sw_compute::{Clock, ManualClock, ProviderError, RunOutput};
use sw_conditions::{
    AccessChecker, AccessDecision, CandidateState, Condition, ConditionEvidence, ConditionObserver,
    ConditionRow, DEFAULT_SCOPE, EXEC_V1, GATEWAY_REACH_V1, Holds, Offer, PlanResult, PlanStatus,
    REACH_V1,
};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, DriverConfig};
use sw_family_network::{ConfiguredNetwork, RoutedKind, SshForwardKind, TailscaleGuestKind};
use sw_family_work::{OfferSource, StaticOffers, WorkAccessChecker};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, EffectFuture, Intent, IntentKey, KernelConfig, OperationState, Principal,
    RngIds, TerminalKind, ViewRequest,
};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

#[derive(Debug, Default)]
struct FakeGuestRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl GuestRunner for FakeGuestRunner {
    fn run_in_guest<'a>(
        &'a self,
        guest: &'a str,
        argv: &'a [String],
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>> {
        self.calls
            .lock()
            .expect("calls lock")
            .push((guest.to_owned(), argv.to_vec()));
        Box::pin(async move {
            Ok(RunOutput {
                status: 0,
                stdout: b"ok\n".to_vec(),
                stderr: Vec::new(),
                truncated: false,
            })
        })
    }
}

#[derive(Debug)]
struct PolicyState {
    approved_gateways: Mutex<Vec<String>>,
    revoked: Mutex<bool>,
}

impl PolicyState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            approved_gateways: Mutex::new(Vec::new()),
            revoked: Mutex::new(false),
        })
    }

    fn save_gateway_rule(&self, destination: &str) {
        self.approved_gateways
            .lock()
            .expect("lock")
            .push(destination.to_owned());
    }

    fn revoke(&self) {
        *self.revoked.lock().expect("lock") = true;
    }
}

impl AccessChecker for PolicyState {
    fn check(&self, principal: &str, destination: &str, _scope: &str) -> AccessDecision {
        if *self.revoked.lock().expect("lock") {
            return AccessDecision::Deny {
                reason: "gateway access revoked".into(),
                decision_id: Some("dec_revoked_1".into()),
            };
        }
        if destination.starts_with("gateway:") {
            let approved = self.approved_gateways.lock().expect("lock");
            if approved.iter().any(|d| d == destination) {
                return AccessDecision::Allow {
                    decision_id: Some("dec_saved_gateway".into()),
                };
            }
            return AccessDecision::Ask {
                resource: format!("access:{principal}/{destination}"),
                save_pattern: Some(format!("access:machine:*/{destination}")),
                decision_id: Some("dec_ask_gateway".into()),
            };
        }
        AccessDecision::Allow {
            decision_id: Some("dec_allow_default".into()),
        }
    }
}

fn prereq_rows(guest: &str, now: Timestamp) -> Vec<Value> {
    let make = |cond_type: &str, args: BTreeMap<String, Value>| {
        let cond = Condition::new(cond_type, args, DEFAULT_SCOPE).expect("condition");
        serde_json::to_value(ConditionRow {
            scope: DEFAULT_SCOPE.into(),
            condition: cond,
            holds: Holds::True,
            observer: ConditionObserver {
                daemon: "local".into(),
                operation: "op_seed".into(),
                kind: "seed".into(),
                instance: "local".into(),
            },
            observed_generation: 1,
            at: now,
            stale_at: Some(
                now.checked_add(SignedDuration::from_mins(30))
                    .expect("stale"),
            ),
            evidence: vec![ConditionEvidence {
                kind: "test-seed".into(),
                selector: "seed".into(),
                summary: "seeded".into(),
            }],
            access: None,
        })
        .expect("row json")
    };
    vec![
        make(EXEC_V1, BTreeMap::from([("machine".into(), json!(guest))])),
        make(
            GATEWAY_REACH_V1,
            BTreeMap::from([
                ("gateway".into(), json!("default")),
                ("service".into(), json!("gitlab")),
            ]),
        ),
        make(
            GATEWAY_REACH_V1,
            BTreeMap::from([
                ("gateway".into(), json!("default")),
                ("service".into(), json!("proget")),
            ]),
        ),
    ]
}

fn same_request(guest: &str, without: &[&str], inline_conditions: Vec<Value>) -> Value {
    json!({
        "subject": guest,
        "requirements": [
            {
                "type": REACH_V1,
                "arguments": {
                    "from": guest,
                    "service": "gitlab",
                    "protocol": "https",
                    "dns": "private"
                }
            },
            {
                "type": REACH_V1,
                "arguments": {
                    "from": guest,
                    "service": "gitlab",
                    "protocol": "ssh",
                    "dns": "private"
                }
            },
            {
                "type": REACH_V1,
                "arguments": {
                    "from": guest,
                    "service": "proget",
                    "protocol": "https",
                    "dns": "private"
                }
            }
        ],
        "without": without,
        "conditions": inline_conditions,
    })
}

fn boot_driver(
    paths: BTreeMap<String, ConfiguredNetwork>,
    extra_offers: Vec<Offer>,
    runner: Arc<FakeGuestRunner>,
    access: Arc<dyn WorkAccessChecker>,
    clock: Arc<ManualClock>,
) -> (tempfile::TempDir, Started) {
    let dir = tempfile::tempdir().expect("tempdir");
    let claim_types = ClaimTypeRegistry::new();
    let mut composer = Composer::new();
    let net_settings = sw_family_network::Settings {
        paths,
        claim_types: Some(claim_types.clone()),
        guest_runner: Some(runner),
    };
    let mut offers = net_settings.offers();
    offers.extend(extra_offers);
    let offer_source: Arc<dyn OfferSource> = Arc::new(StaticOffers(offers));
    sw_family_network::register(&mut composer, &net_settings).expect("register network");
    sw_family_work::register(
        &mut composer,
        &sw_family_work::Settings {
            offers: offer_source,
            access,
            claim_types: Some(claim_types),
            ..sw_family_work::Settings::default()
        },
    )
    .expect("register work");
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(7)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");
    (dir, started)
}

async fn run_intent(started: &Started, cap: &str, key: &str, args: Value) -> Value {
    let daemon = &started.daemon;
    let me = Principal::Daemon(daemon.info().id);
    let accepted = daemon
        .submit(Intent {
            principal: me,
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(cap).expect("cap name"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    let mut settled = None;
    for _ in 0..20_000 {
        if let Some(op) = daemon.operation(accepted.operation()).await.expect("op")
            && matches!(op.record.state, OperationState::Settled(_))
        {
            settled = Some(op);
            break;
        }
        tokio::task::yield_now().await;
    }
    let op = settled.expect("operation settled");
    assert!(
        matches!(&op.record.state, OperationState::Settled(t) if t.kind() == TerminalKind::Succeeded),
        "operation {cap} failed: {:?}",
        op.record.state
    );
    Value::Object(op.record.result.expect("result").output)
}

async fn run_plan(started: &Started, key: &str, args: Value, subject: &str) -> PlanResult {
    let _ = run_intent(started, sw_family_work::PLAN, key, args).await;
    let plans_page = started
        .daemon
        .view(ViewRequest {
            view: sw_family_work::PLANS_VIEW.into(),
            ..ViewRequest::default()
        })
        .await
        .expect("plans view");
    let row = plans_page
        .rows
        .iter()
        .find(|r| r["current"]["subject"] == json!(subject))
        .unwrap_or_else(|| panic!("no plans row for {subject} in {:?}", plans_page.rows));
    serde_json::from_value(row["current"].clone()).expect("plan result from plans view")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_request_passes_three_paths_with_explain_asks_constraints_staleness_and_unowned_actions()
 {
    let clock = Arc::new(ManualClock::new(
        "2026-11-21T12:00:00Z".parse().expect("valid timestamp"),
    ));

    // 1. Only `routed` configured -> selects routed.work-access.v1, verifies inside guest,
    //    records reach.v1 rows in `conditions` View, and re-planning reports Satisfied.
    {
        let runner = Arc::new(FakeGuestRunner::default());
        let access = PolicyState::new();
        let mut paths = BTreeMap::new();
        paths.insert(
            "routed-1".into(),
            ConfiguredNetwork::Routed(Arc::new(RoutedKind::new("routed-1"))),
        );
        let (_dir, started) = boot_driver(paths, Vec::new(), runner.clone(), access, clock.clone());

        let plan = run_plan(
            &started,
            "plan-routed-1",
            same_request("res_guest1", &[], prereq_rows("res_guest1", clock.now())),
            "res_guest1",
        )
        .await;
        assert_eq!(plan.status, PlanStatus::Selected);
        assert_eq!(plan.selected.as_deref(), Some("routed.work-access.v1"));

        // Verify inside guest and fold into conditions View.
        let verify_out = run_intent(
            &started,
            sw_family_network::VERIFY,
            "verify-routed-1",
            json!({
                "guest": "res_guest1",
                "path": "routed-1",
                "services": [
                    {"service": "gitlab", "host": "gitlab.internal", "port": 443, "protocol": "https", "dns": "private"},
                    {"service": "gitlab", "host": "gitlab.internal", "port": 22, "protocol": "ssh", "dns": "private"},
                    {"service": "proget", "host": "proget.internal", "port": 443, "protocol": "https", "dns": "private"}
                ]
            }),
        )
        .await;
        assert_eq!(verify_out["all_hold"], json!(true));
        assert_eq!(runner.calls.lock().expect("lock").len(), 3);

        // Next plan reads the `conditions` View directly and sees all requirements satisfied.
        let plan2 = run_plan(
            &started,
            "plan-routed-2",
            same_request("res_guest1", &[], Vec::new()),
            "res_guest1",
        )
        .await;
        assert_eq!(plan2.status, PlanStatus::Satisfied);
        assert_eq!(plan2.satisfied.len(), 3);

        // Advance clock past stale_at (10m) -> stale rows drop out, re-plan selects routed again.
        clock.advance(SignedDuration::from_mins(15));
        let plan3 = run_plan(
            &started,
            "plan-routed-stale",
            same_request("res_guest1", &[], prereq_rows("res_guest1", clock.now())),
            "res_guest1",
        )
        .await;
        assert_eq!(plan3.status, PlanStatus::Selected);
        assert_eq!(plan3.selected.as_deref(), Some("routed.work-access.v1"));
        started.daemon.stop();
    }

    // 2. Only `ssh-forward` configured -> first plan raises gateway access ask; saving the
    //    approval rule suppresses the ask for a second workspace; revoking changes the plan.
    {
        let runner = Arc::new(FakeGuestRunner::default());
        let policy = PolicyState::new();
        let mut paths = BTreeMap::new();
        paths.insert(
            "ssh-1".into(),
            ConfiguredNetwork::SshForward(Arc::new(SshForwardKind::new("ssh-1"))),
        );
        let (_dir, started) = boot_driver(paths, Vec::new(), runner, policy.clone(), clock.clone());

        let plan = run_plan(
            &started,
            "plan-ssh-1",
            same_request("res_guest1", &[], prereq_rows("res_guest1", clock.now())),
            "res_guest1",
        )
        .await;
        assert_eq!(plan.status, PlanStatus::Selected);
        assert_eq!(plan.selected.as_deref(), Some("ssh-forward.work-access.v1"));
        assert!(plan.steps[0].needs_approval);
        assert!(matches!(
            &plan.steps[0].asks[0],
            AccessDecision::Ask { resource, .. } if resource == "access:machine:res_guest1/gateway:default"
        ));

        // Save approval rule -> next workspace on the same gateway raises no ask.
        policy.save_gateway_rule("gateway:default");
        let plan2 = run_plan(
            &started,
            "plan-ssh-2",
            same_request("res_guest2", &[], prereq_rows("res_guest2", clock.now())),
            "res_guest2",
        )
        .await;
        assert_eq!(plan2.status, PlanStatus::Selected);
        assert!(!plan2.steps[0].needs_approval);
        assert!(plan2.steps[0].asks.is_empty());

        // Revoke gateway access -> plan changes to Unmet with AccessDenied.
        policy.revoke();
        let plan3 = run_plan(
            &started,
            "plan-ssh-revoked",
            same_request("res_guest2", &[], prereq_rows("res_guest2", clock.now())),
            "res_guest2",
        )
        .await;
        assert_eq!(plan3.status, PlanStatus::Unmet);
        assert_ne!(plan3.digest, plan2.digest);
        assert_eq!(plan3.candidates[0].state, CandidateState::AccessDenied);
        started.daemon.stop();
    }

    // 3. Only `tailscale-guest` configured -> selects tailscale-guest.work-access.v1.
    {
        let runner = Arc::new(FakeGuestRunner::default());
        let policy = PolicyState::new();
        let mut paths = BTreeMap::new();
        paths.insert(
            "ts-1".into(),
            ConfiguredNetwork::TailscaleGuest(Arc::new(TailscaleGuestKind::new("ts-1"))),
        );
        let (_dir, started) = boot_driver(paths, Vec::new(), runner, policy, clock.clone());

        let plan = run_plan(
            &started,
            "plan-ts-1",
            same_request("res_guest1", &[], prereq_rows("res_guest1", clock.now())),
            "res_guest1",
        )
        .await;
        assert_eq!(plan.status, PlanStatus::Selected);
        assert_eq!(
            plan.selected.as_deref(),
            Some("tailscale-guest.work-access.v1")
        );
        started.daemon.stop();
    }

    // 4. All three configured + `without: ["tailscale"]` + an offer touching an unowned firewall:
    //    `tailscale-guest` is ExcludedByConstraint, the unowned-firewall offer goes into `actions`
    //    (Decision 8) and is never selected, and `plans` View explains every candidate.
    {
        let runner = Arc::new(FakeGuestRunner::default());
        let policy = PolicyState::new();
        let mut paths = BTreeMap::new();
        paths.insert(
            "routed-1".into(),
            ConfiguredNetwork::Routed(Arc::new(RoutedKind::new("routed-1"))),
        );
        paths.insert(
            "ssh-1".into(),
            ConfiguredNetwork::SshForward(Arc::new(SshForwardKind::new("ssh-1"))),
        );
        paths.insert(
            "ts-1".into(),
            ConfiguredNetwork::TailscaleGuest(Arc::new(TailscaleGuestKind::new("ts-1"))),
        );
        let mut unowned_offer = RoutedKind::new("fw-1").describe().offers.remove(0);
        unowned_offer.offer = "shared-firewall.open.v1".into();
        unowned_offer.touches_unowned = vec!["corp-firewall:ingress".into()];

        let (_dir, started) =
            boot_driver(paths, vec![unowned_offer], runner, policy, clock.clone());

        let plan = run_plan(
            &started,
            "plan-all-without-ts",
            same_request(
                "res_guest1",
                &["tailscale"],
                prereq_rows("res_guest1", clock.now()),
            ),
            "res_guest1",
        )
        .await;
        // Unranked: routed and ssh-forward both satisfy the request but differ in owned resources,
        // so Decision 6 returns Choice rather than silently scoring them.
        assert_eq!(plan.status, PlanStatus::Choice);
        assert_eq!(
            plan.choices,
            vec!["routed.work-access.v1", "ssh-forward.work-access.v1"]
        );

        let ts_cand = plan
            .candidates
            .iter()
            .find(|c| c.offer == "tailscale-guest.work-access.v1")
            .expect("tailscale candidate explained");
        assert_eq!(ts_cand.state, CandidateState::ExcludedByConstraint);

        let fw_cand = plan
            .candidates
            .iter()
            .find(|c| c.offer == "shared-firewall.open.v1")
            .expect("unowned firewall candidate explained");
        assert_eq!(fw_cand.state, CandidateState::RequiresExternalAction);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(
            plan.actions[0].unowned_resources,
            vec!["corp-firewall:ingress"]
        );

        // Adding a preference selects routed deterministically.
        let mut with_pref = same_request(
            "res_guest1",
            &["tailscale"],
            prereq_rows("res_guest1", clock.now()),
        );
        with_pref["preferences"] = json!(["routed.work-access.v1"]);
        let ranked = run_plan(
            &started,
            "plan-all-without-ts-ranked",
            with_pref,
            "res_guest1",
        )
        .await;
        assert_eq!(ranked.status, PlanStatus::Selected);
        assert_eq!(ranked.selected.as_deref(), Some("routed.work-access.v1"));
        started.daemon.stop();
    }
}
