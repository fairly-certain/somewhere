//! Lent approvals end to end, under the shipped default policy with nothing saved: an
//! approved `offload.run.v1` that cannot spend pay-as-you-go runs the steps its own plan
//! dispatches without a second ask, and everything else still asks: an offload that may
//! spend pay-as-you-go, one that states no spend fact, a step the lend does not name, and a
//! child Intent a client submits under the approved parent.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    ArgumentsFacts, CapabilityDecl, ChildSpec, Cleanup, Composite, Dispatched, Effect, Intent,
    Kernel, KernelConfig, OperationId, OperationIntent, Planned, Principal, RegistryBuilder, Reply,
    RngIds, SchemaDoc, Submitted, WaitPolicy,
};

use super::support::{Fake, block_on, key, name, operation_of, person};

const OFFLOAD: &str = "offload.run.v1";
const RESERVE: &str = "placement.apply.v1";
const RELEASE: &str = "placement.release.v1";
/// A write the shipped lend does not name.
const UNLISTED: &str = "machine.stop.v1";

fn t(secs: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(1_760_000_000 + secs).expect("ts")
}

/// The shipped default layer alone: every write asks, and nothing is saved.
fn shipped() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    kernel: Kernel,
    reserve: Arc<Fake>,
    release: Arc<Fake>,
    unlisted: Arc<Fake>,
}

/// The offload's plan: reserve, then the unlisted step when the arguments ask for one, then
/// release once the reservation settled.
fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let child = |k: &str, capability: &str| ChildSpec {
        key: Some(key(k)),
        capability: name(capability),
        arguments: json!({}),
        background: false,
        after: Vec::new(),
        authority: None,
    };
    let mut children = vec![child("reserve", RESERVE)];
    if arguments.get("unlisted").and_then(Value::as_bool) == Some(true) {
        children.push(child("unlisted", UNLISTED));
    }
    let reserved = dispatched
        .iter()
        .any(|d| d.key == key("reserve") && d.settled.is_some());
    if reserved {
        children.push(child("release", RELEASE));
    }
    children.into()
}

impl Rig {
    fn new() -> Rig {
        Rig::under(shipped())
    }

    fn under(policy: Policy) -> Rig {
        let dir = tempfile::tempdir().expect("tempdir");
        let (reserve, release, unlisted) = (
            Fake::new("reserve"),
            Fake::new("release"),
            Fake::new("unlisted"),
        );
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let write = |capability: &str, fake: &Arc<Fake>| {
            CapabilityDecl::new(
                name(capability),
                schema.clone(),
                schema.clone(),
                Effect::IdempotentWrite(fake.clone()),
                "test",
            )
        };
        let mut builder = RegistryBuilder::new(1);
        builder.register(write(RESERVE, &reserve)).expect("reserve");
        builder.register(write(RELEASE, &release)).expect("release");
        builder
            .register(write(UNLISTED, &unlisted))
            .expect("unlisted");
        let mut offload = write(OFFLOAD, &Fake::new("offload"));
        offload.interruptible = true;
        // The compute family's offload refuses a steer; this one takes it, to show that what
        // an offload lends follows the arguments it runs with now.
        offload.when_busy = sw_kernel::WhenBusy::Steer;
        offload.steerable = vec!["allow_payg".into()];
        offload.composite = Some(Composite {
            plan: Arc::new(plan),
            policy: WaitPolicy::AllSettled,
            cleanup: Some(Arc::new(|c: &sw_kernel::Cancelled<'_>| {
                if c.children.iter().any(|ch| ch.key.as_str() == "cleanup") {
                    Cleanup::Done {
                        output: Map::new(),
                        summary: "released".into(),
                    }
                } else {
                    Cleanup::Child(ChildSpec {
                        key: None,
                        capability: name(RELEASE),
                        arguments: json!({}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    })
                }
            })),
        });
        // The spend fact as the compute family would state it: allow_payg, false unless the
        // arguments say true. `no_fact` stands for a capability that states none.
        offload.policy_facts = Some(ArgumentsFacts(Arc::new(|arguments: &Value| {
            if arguments.get("no_fact").and_then(Value::as_bool) == Some(true) {
                return BTreeMap::new();
            }
            let allow = arguments
                .get("allow_payg")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            BTreeMap::from([("allow_payg".to_owned(), json!(allow))])
        })));
        builder.register(offload).expect("offload");
        let (kernel, _) = Kernel::open(
            &dir.path().join("lent.sqlite"),
            builder.build().expect("registry"),
            policy,
            KernelConfig::default(),
            Box::new(RngIds::seeded(7)),
            t(0),
        )
        .expect("open");
        Rig {
            _dir: dir,
            kernel,
            reserve,
            release,
            unlisted,
        }
    }

    /// Steps until nothing more runs, holding back the effects of `hold`.
    fn drive(&mut self, at: i64, hold: Option<&str>) -> Vec<sw_kernel::EffectRequest> {
        let mut held = Vec::new();
        for _ in 0..64 {
            let step = self.kernel.step(t(at)).expect("step");
            let idle = step.effects.is_empty() && step.published.is_empty();
            for request in step.effects {
                if hold == Some(request.capability.as_str()) {
                    held.push(request);
                } else {
                    let done = block_on(request.run());
                    self.kernel.effect_done(done, t(at)).expect("effect_done");
                }
            }
            if idle || step.exit {
                break;
            }
        }
        held
    }

    /// Submits the offload as the person, who is asked once and approves it once.
    fn approved_offload(&mut self, k: &str, arguments: Value) -> OperationId {
        let submitted = self
            .kernel
            .submit(person(OFFLOAD, k, arguments), t(1))
            .expect("submit");
        assert!(
            matches!(submitted, Submitted::Asked { .. }),
            "the offload itself asks: {submitted:?}"
        );
        let offload = operation_of(&submitted);
        self.approve(offload);
        offload
    }

    fn approve(&mut self, operation: OperationId) {
        let me: Principal = "example@mac".parse().expect("principal");
        self.kernel
            .deliver(
                operation,
                OperationIntent::Answer {
                    key: key("attempt-1"),
                    reply: Some(Reply::Once),
                    code: None,
                },
                &me,
                t(2),
            )
            .expect("answer");
    }

    fn child(&self, parent: OperationId, k: &str) -> OperationId {
        self.kernel
            .operation(parent)
            .expect("parent")
            .children
            .iter()
            .find(|c| c.key == key(k))
            .and_then(|c| c.id)
            .unwrap_or_else(|| panic!("no child {k}"))
    }

    fn state(&self, operation: OperationId) -> &'static str {
        self.kernel
            .operation(operation)
            .expect("record")
            .state
            .as_str()
    }

    /// The ask an Operation waits on, as its wait journals it.
    fn ask(&self, operation: OperationId) -> Option<Value> {
        self.kernel
            .journal(operation)
            .iter()
            .find_map(|e| match &e.body {
                sw_kernel::Body::Admitted(sw_kernel::Admitted::Wait { ask, .. }) => ask.clone(),
                _ => None,
            })
    }

    /// The lent row of the Decision an Operation was accepted on, if it has one.
    fn lent(&self, operation: OperationId) -> Option<Value> {
        let decisions = self.kernel.decisions(operation).expect("decisions");
        let trace = self
            .kernel
            .decision_trace(*decisions.first().expect("a decision"))
            .expect("trace")
            .expect("a trace");
        trace["layers"].as_array().and_then(|layers| {
            layers
                .iter()
                .find(|l| l["source"].as_str().is_some_and(|s| s.starts_with("lent:")))
                .cloned()
        })
    }
}

#[test]
fn an_approved_non_payg_offload_runs_its_steps_without_a_second_ask() {
    let mut rig = Rig::new();
    let offload = rig.approved_offload("offload-1", json!({"command": ["true"]}));
    rig.drive(3, None);

    assert_eq!(rig.state(offload), "succeeded");
    assert_eq!(rig.reserve.runs().len(), 1, "the reservation ran, unasked");
    assert_eq!(rig.release.runs().len(), 1, "the release ran, unasked");
    for step in ["reserve", "release"] {
        let child = rig.child(offload, step);
        assert_eq!(rig.state(child), "succeeded", "{step}");
        assert!(rig.ask(child).is_none(), "{step} raised no ask");
        // The child has a Decision of its own, and its trace says what was lent and by whom.
        let lent = rig.lent(child).expect("a lent row");
        assert_eq!(lent["source"], json!(format!("lent:{offload}")));
        assert_eq!(lent["running_outcome"], json!("allow"));
        assert_eq!(
            lent["candidates"][0]["pattern"],
            json!(format!(
                "an-approved-offload-lends-its-approval-to-its-placement lent by {OFFLOAD}"
            ))
        );
    }
    // The offload's own Decision names no lender: it was asked, and a person answered.
    assert!(rig.ask(offload).is_some());
    assert!(rig.lent(offload).is_none());
}

#[test]
fn a_payg_offload_or_one_that_states_no_spend_fact_lends_nothing_and_each_step_asks() {
    for (case, arguments) in [
        ("payg", json!({"allow_payg": true})),
        ("no fact", json!({"no_fact": true})),
    ] {
        let mut rig = Rig::new();
        let offload = rig.approved_offload("offload-1", arguments);
        rig.drive(3, None);

        let reserve = rig.child(offload, "reserve");
        assert_eq!(
            rig.state(reserve),
            "waiting",
            "{case}: the reservation asks"
        );
        assert_eq!(rig.state(offload), "waiting", "{case}");
        assert!(rig.reserve.runs().is_empty(), "{case}: nothing ran unasked");
        let ask = rig.ask(reserve).expect("the reservation's own ask");
        assert_eq!(ask["statement"], json!("writes-ask"), "{case}");
        assert_eq!(ask["to"], json!("example@mac"), "{case}");
        let lent = rig.lent(reserve).expect("the lends were judged");
        assert_eq!(lent["running_outcome"], json!("ask"), "{case}");
        assert_eq!(
            lent["candidates"][0]["failed_on"],
            json!("parent_facts"),
            "{case}"
        );

        // The person answers the step's own ask, and only then does it run.
        rig.approve(reserve);
        rig.drive(4, None);
        assert_eq!(rig.reserve.runs().len(), 1, "{case}");
        assert_eq!(rig.state(reserve), "succeeded", "{case}");
        let release = rig.child(offload, "release");
        assert_eq!(
            rig.state(release),
            "waiting",
            "{case}: the release asks too"
        );
        assert!(rig.release.runs().is_empty(), "{case}");
    }
}

#[test]
fn a_step_the_lend_does_not_name_still_asks() {
    let mut rig = Rig::new();
    let offload = rig.approved_offload("offload-1", json!({"unlisted": true}));
    rig.drive(3, None);

    assert_eq!(rig.reserve.runs().len(), 1, "the named step ran");
    let unlisted = rig.child(offload, "unlisted");
    assert_eq!(rig.state(unlisted), "waiting");
    assert!(
        rig.unlisted.runs().is_empty(),
        "the unnamed step did not run"
    );
    assert_eq!(
        rig.ask(unlisted).expect("its ask")["statement"],
        json!("writes-ask")
    );
    assert_eq!(
        rig.lent(unlisted).expect("judged")["candidates"][0]["failed_on"],
        json!("children")
    );
}

#[test]
fn a_child_a_client_submits_under_the_approved_offload_is_never_lent_to() {
    let mut rig = Rig::new();
    let offload = rig.approved_offload("offload-1", json!({}));
    // The reservation is held running, so the approved offload is live.
    let held = rig.drive(3, Some(RESERVE));
    assert_eq!(held.len(), 1);
    assert_eq!(rig.state(offload), "waiting");
    let reserve = rig.child(offload, "reserve");

    // The same person submits their own reservation under the offload: it has a Decision of
    // its own with no lender, so it asks as any write does.
    let forged = Intent {
        parent: Some(offload),
        ..person(RESERVE, "forged", json!({"instance": "payg-cloud"}))
    };
    let submitted = rig.kernel.submit(forged, t(4)).expect("submit");
    assert!(
        matches!(submitted, Submitted::Asked { .. }),
        "a client's child asks: {submitted:?}"
    );
    let forged = operation_of(&submitted);
    assert_ne!(forged, reserve);
    assert_eq!(rig.state(forged), "waiting");
    assert!(
        rig.lent(forged).is_none(),
        "no lender was named to its Decision"
    );
    assert_eq!(
        rig.ask(forged).expect("its ask")["statement"],
        json!("writes-ask")
    );

    // Under the key the plan's own child took, a client's Intent is that child, not a new
    // one: nothing is decided again and nothing more runs.
    let again = Intent {
        parent: Some(offload),
        ..person(RESERVE, "reserve", json!({}))
    };
    match rig.kernel.submit(again, t(4)) {
        Ok(Submitted::Existing { operation }) => assert_eq!(operation, reserve),
        Ok(other) => panic!("the plan's key named another Operation: {other:?}"),
        Err(refused) => assert!(
            matches!(refused, sw_kernel::KernelError::Refused(_)),
            "{refused:?}"
        ),
    }
    assert_eq!(rig.kernel.decisions(reserve).expect("decisions").len(), 1);

    for request in held {
        let done = block_on(request.run());
        rig.kernel.effect_done(done, t(5)).expect("effect_done");
    }
    rig.drive(5, None);
    assert_eq!(
        rig.reserve.runs().len(),
        1,
        "only the plan's reservation ran"
    );
}

#[test]
fn a_cancelled_offloads_cleanup_is_lent_to_like_its_plan() {
    for (case, arguments, asks) in [
        ("non-payg", json!({}), false),
        ("payg", json!({"allow_payg": true}), true),
    ] {
        let mut rig = Rig::new();
        let offload = rig.approved_offload("offload-1", arguments);
        // The offload is live when it is cancelled: its reservation is held running, or
        // waits on its own ask.
        let held = rig.drive(3, (!asks).then_some(RESERVE));
        assert_eq!(held.len(), usize::from(!asks), "{case}");
        let me: Principal = "example@mac".parse().expect("principal");
        rig.kernel
            .deliver(
                offload,
                OperationIntent::Cancel { key: key("c1") },
                &me,
                t(4),
            )
            .expect("cancel");
        rig.drive(4, Some(RESERVE));
        // The cleanup is dispatched once the reservation has drained.
        for request in held {
            let done = block_on(request.run());
            rig.kernel.effect_done(done, t(5)).expect("effect_done");
        }
        rig.drive(5, None);

        let cleanup = rig.child(offload, "cleanup");
        if asks {
            assert_eq!(rig.state(cleanup), "waiting", "{case}: the cleanup asks");
            assert!(rig.release.runs().is_empty(), "{case}");
            assert!(rig.ask(cleanup).is_some(), "{case}");
        } else {
            assert_eq!(rig.state(cleanup), "succeeded", "{case}: lent, so it ran");
            assert_eq!(rig.release.runs().len(), 1, "{case}");
            assert!(rig.ask(cleanup).is_none(), "{case}");
            assert_eq!(
                rig.lent(cleanup).expect("a lent row")["running_outcome"],
                json!("allow"),
                "{case}"
            );
        }
    }
}

#[test]
fn an_offload_a_saved_approval_allowed_lends_as_one_a_person_answered() {
    // The person saved an approval for the offload alone: it is allowed with no ask, and its
    // reservation, for which nothing is saved, is lent to.
    let mut policy = shipped();
    policy.saved = Saved::new(
        "approvals",
        vec![sw_kernel::policy::SavedPattern {
            scope: sw_kernel::policy::LayerName::User,
            principal: "example@mac".into(),
            action: OFFLOAD.into(),
            resources: Vec::new(),
            context: Default::default(),
        }],
    )
    .expect("saved");
    let mut rig = Rig::under(policy);
    let submitted = rig
        .kernel
        .submit(person(OFFLOAD, "offload-1", json!({})), t(1))
        .expect("submit");
    assert!(
        matches!(submitted, Submitted::Accepted { .. }),
        "{submitted:?}"
    );
    let offload = operation_of(&submitted);
    rig.drive(2, None);
    assert_eq!(rig.state(offload), "succeeded");
    assert_eq!(rig.reserve.runs().len(), 1);
    assert_eq!(rig.release.runs().len(), 1);
    let reserve = rig.child(offload, "reserve");
    assert!(rig.ask(reserve).is_none());
    assert_eq!(
        rig.lent(reserve).expect("a lent row")["running_outcome"],
        json!("allow")
    );
}

#[test]
fn an_offload_still_waiting_on_its_own_ask_lends_nothing_when_it_is_cancelled() {
    let mut rig = Rig::new();
    // Nobody answers the offload's ask: it was never approved.
    let submitted = rig
        .kernel
        .submit(person(OFFLOAD, "offload-1", json!({})), t(1))
        .expect("submit");
    assert!(matches!(submitted, Submitted::Asked { .. }));
    let offload = operation_of(&submitted);
    let me: Principal = "example@mac".parse().expect("principal");
    rig.kernel
        .deliver(
            offload,
            OperationIntent::Cancel { key: key("c1") },
            &me,
            t(2),
        )
        .expect("cancel");
    rig.drive(3, None);

    assert!(rig.reserve.runs().is_empty(), "nothing of its plan ran");
    assert!(
        rig.release.runs().is_empty(),
        "an unapproved offload's cleanup ran nothing unasked"
    );
    // The cancel still dispatched the offload's cleanup, which was decided with no lender:
    // it asks, as it did before approvals could be lent.
    let cleanup = rig.child(offload, "cleanup");
    assert_eq!(rig.state(cleanup), "waiting");
    assert!(rig.lent(cleanup).is_none(), "no lender was named");
    assert_eq!(
        rig.ask(cleanup).expect("its own ask")["statement"],
        json!("writes-ask")
    );
}

#[test]
fn a_steer_that_lets_the_offload_spend_payg_stops_it_lending() {
    let mut rig = Rig::new();
    let offload = rig.approved_offload("offload-1", json!({}));
    // The reservation was lent to and is held running when the person steers the offload.
    let held = rig.drive(3, Some(RESERVE));
    assert_eq!(held.len(), 1);
    let me: Principal = "example@mac".parse().expect("principal");
    rig.kernel
        .deliver(
            offload,
            OperationIntent::Steer {
                key: key("steer-payg"),
                arguments: json!({"allow_payg": true}),
            },
            &me,
            t(4),
        )
        .expect("steered");
    rig.drive(4, Some(RESERVE));
    for request in held {
        let done = block_on(request.run());
        rig.kernel.effect_done(done, t(5)).expect("effect_done");
    }
    rig.drive(5, None);

    // The next step is dispatched from arguments that now allow pay-as-you-go: nothing is
    // lent to it, and it asks.
    assert_eq!(rig.reserve.runs().len(), 1);
    let release = rig.child(offload, "release");
    assert_eq!(rig.state(release), "waiting");
    assert!(rig.release.runs().is_empty());
    assert_eq!(
        rig.lent(release).expect("judged")["candidates"][0]["failed_on"],
        json!("parent_facts")
    );
    assert_eq!(
        rig.ask(release).expect("its ask")["statement"],
        json!("writes-ask")
    );
}
