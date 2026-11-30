//! Kernel unit tests for `Planned::wait_for` on owned (`background: false`) composite children:
//! - child failure advancing to teardown then reaching `Compose`,
//! - F192 `OutcomeUnknown` child still running teardown then settling parent `OutcomeUnknown`,
//! - daemon restart / `reattach` mid-wait,
//! - parent `cancel` draining a live owned `wait_for` child before `CleanupPlan` runs,
//! - composite waiting on a non-child sibling (`after`) still cancelling via `waited_on_a_failure`.

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ChildSpec, Cleanup, Code, Composite, Dispatched, Effect,
    EffectCall, EffectError, EffectFuture, Execute, IntentKey, Kernel, KernelConfig,
    OperationIntent, OperationState, Planned, Principal, Receipt, RegistryBuilder, RngIds,
    SchemaDoc, Terminal, TerminalKind, WaitPolicy,
};

use super::support::{Fake, block_on, key, name, operation_of, person};

fn t(secs: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(1_760_000_000 + secs).expect("ts")
}

fn allow_all() -> sw_kernel::policy::Policy {
    let allow = sw_kernel::policy::Layer::parse(
        "test-allow",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, effect: allow}\n",
    )
    .expect("allow layer");
    sw_kernel::policy::Policy {
        layers: vec![allow],
        ceilings: std::collections::BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

type SeenChildren = Arc<Mutex<Vec<Vec<(String, TerminalKind)>>>>;

#[derive(Debug)]
struct RecordCompose {
    seen_children: SeenChildren,
    fail_on_failed_child: bool,
}

impl Execute for RecordCompose {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let summary_children: Vec<(String, TerminalKind)> = call
            .children
            .iter()
            .map(|c| (c.key.to_string(), c.state))
            .collect();
        self.seen_children
            .lock()
            .expect("seen_children")
            .push(summary_children.clone());
        let failed = self.fail_on_failed_child
            && call
                .children
                .iter()
                .any(|c| c.state != TerminalKind::Succeeded);
        let res = if failed {
            Err(EffectError::new(
                Code::Failed,
                sw_kernel::Reason::new("SW_TEST_COMPOSED_FAIL"),
                "compose saw failed child after teardown",
            ))
        } else {
            let mut output = Map::new();
            output.insert(
                "children".into(),
                json!(
                    summary_children
                        .iter()
                        .map(|(k, s)| json!({"key": k, "state": s.as_str()}))
                        .collect::<Vec<_>>()
                ),
            );
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "composed ok".into(),
                resource_generation: None,
            })
        };
        Box::pin(async move { res })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    work: Arc<Fake>,
    teardown: Arc<Fake>,
    cleanup: Arc<Fake>,
    compose_seen: SeenChildren,
    work_non_replayable: bool,
    fail_on_failed_child: bool,
    seed: u64,
}

impl Rig {
    fn new(work_non_replayable: bool, fail_on_failed_child: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("wait-for.sqlite");
        Self {
            _dir: dir,
            path,
            work: Fake::new("work"),
            teardown: Fake::new("teardown"),
            cleanup: Fake::new("cleanup"),
            compose_seen: Arc::new(Mutex::new(Vec::new())),
            work_non_replayable,
            fail_on_failed_child,
            seed: 400,
        }
    }

    fn registry(&self) -> sw_kernel::Registry {
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let mut b = RegistryBuilder::new(1);
        let work_effect = if self.work_non_replayable {
            Effect::NonReplayable(self.work.clone())
        } else {
            Effect::IdempotentWrite(self.work.clone())
        };
        b.register(CapabilityDecl::new(
            name("test.work.v1"),
            schema.clone(),
            schema.clone(),
            work_effect,
            "work",
        ))
        .expect("work");
        b.register(CapabilityDecl::new(
            name("test.teardown.v1"),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(self.teardown.clone()),
            "teardown",
        ))
        .expect("teardown");
        b.register(CapabilityDecl::new(
            name("test.cleanup.v1"),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(self.cleanup.clone()),
            "cleanup",
        ))
        .expect("cleanup");

        let compose_handler = Arc::new(RecordCompose {
            seen_children: self.compose_seen.clone(),
            fail_on_failed_child: self.fail_on_failed_child,
        });
        let mut parent = CapabilityDecl::new(
            name("test.parent.v1"),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(compose_handler),
            "test",
        );
        parent.composite = Some(Composite {
            plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
                let k_work = key("work");
                let k_teardown = key("teardown");
                let work = dispatched.iter().find(|d| d.key == k_work);
                let td = dispatched.iter().find(|d| d.key == k_teardown);
                match (work, td) {
                    (None, _) => Planned {
                        children: vec![ChildSpec {
                            key: Some(k_work.clone()),
                            capability: name("test.work.v1"),
                            arguments: json!({"machine": "m1"}),
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        }],
                        stages: None,
                        wait_for: vec![k_work],
                    },
                    (Some(w), _) if w.settled.is_none() => Planned {
                        children: Vec::new(),
                        stages: None,
                        wait_for: vec![k_work],
                    },
                    (Some(_), None) => Planned {
                        children: vec![ChildSpec {
                            key: Some(k_teardown.clone()),
                            capability: name("test.teardown.v1"),
                            arguments: json!({"machine": "m1"}),
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        }],
                        stages: None,
                        wait_for: vec![k_work, k_teardown],
                    },
                    (Some(_), Some(_)) => Planned {
                        children: Vec::new(),
                        stages: None,
                        wait_for: vec![k_work, k_teardown],
                    },
                }
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: Some(Arc::new(|c: &sw_kernel::Cancelled<'_>| {
                if c.children.iter().any(|ch| ch.key.as_str() == "cleanup") {
                    Cleanup::Done {
                        output: Map::new(),
                        summary: "cleaned up".into(),
                    }
                } else {
                    Cleanup::Child(ChildSpec {
                        key: Some(key("cleanup")),
                        capability: name("test.cleanup.v1"),
                        arguments: json!({"machine": "m1"}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    })
                }
            })),
        });
        b.register(parent).expect("parent");

        // Wrapper composite with child `a` followed by composite child `b` (`after: ["a"]`).
        let mut wrapper = CapabilityDecl::new(
            name("test.wrapper.v1"),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(RecordCompose {
                seen_children: Arc::new(Mutex::new(Vec::new())),
                fail_on_failed_child: false,
            })),
            "test",
        );
        wrapper.composite = Some(Composite {
            plan: Arc::new(|_args: &Value, dispatched: &[Dispatched]| {
                if !dispatched.is_empty() {
                    return Planned::default();
                }
                vec![
                    ChildSpec {
                        key: Some(key("a")),
                        capability: name("test.work.v1"),
                        arguments: json!({"machine": "m1"}),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    },
                    ChildSpec {
                        key: Some(key("b")),
                        capability: name("test.parent.v1"),
                        arguments: json!({"machine": "m1"}),
                        background: false,
                        after: vec![key("a")],
                        authority: None,
                    },
                ]
                .into()
            }),
            policy: WaitPolicy::AllSettled,
            cleanup: None,
        });
        b.register(wrapper).expect("wrapper");
        b.build().expect("build")
    }

    fn open(&mut self, at: i64) -> Kernel {
        self.seed += 1;
        let (k, _) = Kernel::open(
            &self.path,
            self.registry(),
            allow_all(),
            KernelConfig::default(),
            Box::new(RngIds::seeded(self.seed)),
            t(at),
        )
        .expect("open");
        k
    }
}

fn drive_all(
    kernel: &mut Kernel,
    at: i64,
    hold_cap: Option<&str>,
) -> Vec<sw_kernel::EffectRequest> {
    let mut held = Vec::new();
    for _ in 0..64 {
        let step = kernel.step(t(at)).expect("step");
        let idle = step.effects.is_empty() && step.published.is_empty();
        for req in step.effects {
            if hold_cap == Some(req.capability.as_str()) {
                held.push(req);
            } else {
                let done = block_on(req.run());
                kernel.effect_done(done, t(at)).expect("effect_done");
            }
        }
        if idle || step.exit {
            break;
        }
    }
    held
}

#[test]
fn wait_for_owned_child_failure_runs_teardown_then_compose() {
    let mut rig = Rig::new(false, true);
    rig.work.fail();
    let mut k = rig.open(0);

    let op = operation_of(
        &k.submit(person("test.parent.v1", "k-fail", json!({})), t(1))
            .expect("submit"),
    );
    drive_all(&mut k, 1, None);

    assert_eq!(rig.work.runs().len(), 1, "work child must run once");
    assert_eq!(
        rig.teardown.runs().len(),
        1,
        "teardown child must run even though owned work child failed"
    );
    let seen = rig.compose_seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1, "Compose must run after teardown settles");
    assert_eq!(
        seen[0],
        vec![
            ("work".into(), TerminalKind::Failed),
            ("teardown".into(), TerminalKind::Succeeded),
        ]
    );
    let rec = k.operation(op).expect("parent record");
    assert_eq!(
        rec.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
            "SW_TEST_COMPOSED_FAIL"
        )))
    );
}

#[test]
fn wait_for_outcome_unknown_runs_teardown_then_preserves_f192() {
    let mut rig = Rig::new(true, false);
    rig.work.lose_answers();
    let mut k = rig.open(0);

    let op = operation_of(
        &k.submit(person("test.parent.v1", "k-unk", json!({})), t(1))
            .expect("submit"),
    );
    drive_all(&mut k, 1, None);

    assert_eq!(rig.work.runs().len(), 1);
    assert_eq!(
        rig.teardown.runs().len(),
        1,
        "teardown must still run before F192 OutcomeUnknown settles parent"
    );
    assert!(
        rig.compose_seen.lock().expect("seen").is_empty(),
        "Compose must NOT override F192 OutcomeUnknown"
    );
    let rec = k.operation(op).expect("parent record");
    assert!(
        rec.outcome_unknown(),
        "F192 outcome_unknown must hold on parent"
    );
    let res = rec.result.as_ref().expect("result");
    assert_eq!(res.state, TerminalKind::Failed);
    assert_eq!(res.error.as_ref().expect("err").code, Code::OutcomeUnknown);
}

#[test]
fn wait_for_reattach_survives_daemon_restart() {
    let mut rig = Rig::new(false, true);
    rig.work.fail();
    let mut k = rig.open(0);

    let op = operation_of(
        &k.submit(person("test.parent.v1", "k-reattach", json!({})), t(1))
            .expect("submit"),
    );
    // Hold `test.work.v1` in flight, then drop the kernel to simulate daemon restart mid-wait.
    let held = drive_all(&mut k, 1, Some("test.work.v1"));
    assert_eq!(held.len(), 1, "work child must be in flight before crash");
    drop(held);
    drop(k);

    // Reopen: interrupted idempotent `work` reruns, fails, `teardown` runs, Compose settles parent.
    let mut k2 = rig.open(5);
    drive_all(&mut k2, 5, None);
    assert_eq!(rig.work.runs().len(), 1);
    assert_eq!(rig.teardown.runs().len(), 1);
    let rec = k2.operation(op).expect("parent record after restart");
    assert_eq!(
        rec.state,
        OperationState::Settled(Terminal::Failed(sw_kernel::Reason::new(
            "SW_TEST_COMPOSED_FAIL"
        )))
    );
}

#[test]
fn wait_for_owned_child_drains_on_parent_cancel_before_cleanup_plan() {
    let mut rig = Rig::new(false, false);
    let mut k = rig.open(0);
    let me: Principal = "example@mac".parse().expect("principal");

    let op = operation_of(
        &k.submit(person("test.parent.v1", "k-drain", json!({})), t(1))
            .expect("submit"),
    );
    let held = drive_all(&mut k, 1, Some("test.work.v1"));
    assert_eq!(held.len(), 1, "work child must be live");

    // Deliver parent cancel while owned (`background: false`) `work` child is still in flight.
    k.deliver(op, OperationIntent::Cancel { key: key("c1") }, &me, t(2))
        .expect("deliver cancel");
    let more = drive_all(&mut k, 2, Some("test.work.v1"));
    assert!(more.is_empty());
    assert_eq!(
        rig.cleanup.runs().len(),
        0,
        "CleanupPlan MUST NOT dispatch while owned wait_for child is still live (Draining)"
    );
    assert!(
        !k.operation(op).expect("parent").settled(),
        "parent must remain draining until owned work child settles"
    );

    // Now finish the held `work` child -> CleanupPlan runs and parent settles Cancelled.
    for req in held {
        let done = block_on(req.run());
        k.effect_done(done, t(3)).expect("work done");
    }
    drive_all(&mut k, 3, None);
    assert_eq!(
        rig.cleanup.runs().len(),
        1,
        "CleanupPlan must run once owned work child finishes draining"
    );
    let rec = k.operation(op).expect("parent settled");
    assert_eq!(rec.state, OperationState::Settled(Terminal::Cancelled));
}

#[test]
fn composite_waiting_on_non_child_sibling_still_cancels_on_failure() {
    let mut rig = Rig::new(false, false);
    rig.work.fail();
    let mut k = rig.open(0);

    let wrapper_op = operation_of(
        &k.submit(person("test.wrapper.v1", "k-wrap", json!({})), t(1))
            .expect("submit wrapper"),
    );
    drive_all(&mut k, 1, None);

    let wrapper = k.operation(wrapper_op).expect("wrapper");
    let child_b_id = wrapper
        .children
        .iter()
        .find(|c| c.key == IntentKey::new("b").expect("key"))
        .and_then(|c| c.id)
        .expect("child b id");
    let child_b = k.operation(child_b_id).expect("child b");
    assert_eq!(
        child_b.state,
        OperationState::Settled(Terminal::Cancelled),
        "composite waiting on failed non-child sibling `a` must still cancel via waited_on_a_failure"
    );
    assert!(
        rig.compose_seen.lock().expect("seen").is_empty(),
        "cancelled composite child `b` must not run Compose"
    );
    let _ = CapabilityName::new("test.wrapper.v1").expect("cap");
}
