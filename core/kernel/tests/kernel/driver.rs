//! The driver pieces the scenario runner needed (rust-workspace.md, "Built in R1 commit
//! 10"): a lost worker, a staged composite whose children wait on siblings, the children a
//! restart reattaches, wakes told by the step after their subject happened, and the
//! owned effect future.

use serde_json::json;
use sw_kernel::{
    Admitted, Body, EntryKind, KernelError, OperationId, ResourceKind, RestartCount, reason,
};

use super::support::*;

fn busy_fence(w: &mut World, op: OperationId) -> Option<u64> {
    w.kernel()
        .leases()
        .holder(ResourceKind::Busy, &op.to_string())
        .map(|l| l.fence.to_string().parse().expect("a fence"))
}

#[test]
fn a_lost_worker_is_fenced_and_its_operation_resumes_by_its_class() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let op = operation_of(
        &w.submit(person("build.run.v1", "b", json!({"machine": "apple/b"})))
            .expect("admitted"),
    );
    w.drive();
    let lost = w.held.remove(0);
    let fence = busy_fence(&mut w, op).expect("a busy claim");
    w.kernel()
        .effect_lost(lost.attempt)
        .expect("the loss is taken");
    assert_eq!(
        busy_fence(&mut w, op),
        None,
        "the lost worker's claim is gone"
    );
    let again = w.kernel().effect_lost(lost.attempt);
    assert!(
        matches!(again, Err(KernelError::Refused(ref r)) if r.reason == reason::SW_EFFECT_STALE),
        "{again:?}"
    );
    w.drive();
    let resumed = w.held.remove(0);
    assert_eq!(resumed.attempt.restart, RestartCount::new(1));
    assert!(
        resumed
            .attempt
            .fence
            .to_string()
            .parse::<u64>()
            .expect("a fence")
            > fence,
        "the resume presents a newer fence"
    );
    let late = block_on(lost.clone().start());
    let now = w.now;
    assert!(
        w.kernel().effect_done(late, now).is_err(),
        "the lost worker's late answer names a stale attempt"
    );
    let done = block_on(resumed.start());
    w.kernel()
        .effect_done(done, now)
        .expect("the resume's answer");
    w.drive();
    let record = w.operation(op);
    assert_eq!(record.state.as_str(), "succeeded");
    assert_eq!(record.restarts, RestartCount::new(1));
}

#[test]
fn a_staged_composite_dispatches_later_children_and_a_dependent_waits_on_its_sibling() {
    let mut w = World::new();
    let parent = operation_of(
        &w.submit(person(
            "machine.stage.v1",
            "stage",
            json!({"machine": "apple/s"}),
        ))
        .expect("admitted"),
    );
    let keys = |w: &mut World| -> Vec<String> {
        w.operation(parent)
            .children
            .iter()
            .map(|c| c.key.as_str().to_owned())
            .collect()
    };
    assert_eq!(keys(&mut w), ["prepare"], "the first stage only");
    w.drive();
    assert_eq!(keys(&mut w), ["prepare", "build", "start"]);
    assert_eq!(w.state(parent), "succeeded");
    let children = w.operation(parent).children;
    let build = children[1].id.expect("build");
    let start = children[2].id.expect("start");
    let journal = w.kernel().journal(start).to_vec();
    assert!(journal.iter().any(|e| matches!(&e.body,
        Body::Admitted(Admitted::Wait { subjects, .. })
            if subjects.contains(&sw_kernel::WaitSubject::OperationSettled(build)))));
    let settled = w
        .kernel()
        .journal(build)
        .iter()
        .find(|e| e.kind() == EntryKind::Settled)
        .map(|e| e.seq)
        .expect("build settled");
    let begun = journal
        .iter()
        .find(|e| e.kind() == EntryKind::EffectBegun)
        .map(|e| e.seq)
        .expect("start ran");
    assert!(
        begun > settled,
        "the dependent ran after its sibling settled"
    );
    let woken = journal
        .iter()
        .find(|e| matches!(&e.body, Body::Admitted(Admitted::Event { .. })))
        .map(|e| e.seq)
        .expect("woken");
    assert!(woken > settled, "the wake is the step after the settlement");
}

#[test]
fn a_restart_reattaches_a_live_composites_children_by_key() {
    let mut w = World::new();
    w.hold = vec!["build.run.v1".into()];
    let parent = operation_of(
        &w.submit(person(
            "machine.provision.v1",
            "prov",
            json!({"machine": "apple/r"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let before: Vec<Option<OperationId>> =
        w.operation(parent).children.iter().map(|c| c.id).collect();
    w.crash();
    w.hold.clear();
    let recovery = w.open();
    let ids: Vec<OperationId> = before.iter().flatten().copied().collect();
    assert_eq!(recovery.reattached, ids);
    let reattached = w
        .kernel()
        .journal(parent)
        .iter()
        .filter(
            |e| matches!(&e.body, Body::Admitted(Admitted::Child { child }) if child.id.is_some()),
        )
        .count();
    assert_eq!(
        reattached, 4,
        "each child recorded at dispatch and again at the restart"
    );
    w.drive();
    assert_eq!(w.state(parent), "succeeded");
    let children: Vec<Option<OperationId>> =
        w.operation(parent).children.iter().map(|c| c.id).collect();
    assert_eq!(children, before, "nothing dispatched twice");
}

#[test]
fn capability_resource_settled_wakes_waiters_and_handles_in_flight_race() {
    use std::collections::BTreeMap;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use jiff::{SignedDuration, Timestamp};
    use serde_json::Map;
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{
        Await, CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture,
        Execute, Interacted, InteractionReply, Kernel, KernelConfig, Receipt, RegistryBuilder,
        RngIds, SchemaDoc, WaitSubject,
    };

    const ANY: &str = r#"{"type":"object"}"#;

    struct Waiter {
        calls: AtomicUsize,
    }
    impl Execute for Waiter {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "probe".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "done".into(),
                    resource_generation: None,
                })
            })
        }

        fn interact<'a>(
            &'a self,
            call: EffectCall<'a>,
            _latest: Option<&'a InteractionReply>,
        ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let until: Timestamp = call.arguments["until"]
                .as_str()
                .expect("until")
                .parse()
                .expect("timestamp");
            let subject: WaitSubject = format!(
                "capability:probe.return.v1:{}:settled",
                call.attempt.operation
            )
            .parse()
            .expect("subject");
            Box::pin(async move {
                if n == 0 {
                    Ok(Interacted::Await(Await {
                        on: subject,
                        until,
                        purpose: None,
                    }))
                } else {
                    Ok(Interacted::Done(Receipt {
                        provider: "probe".into(),
                        native: json!({}),
                        output: Map::new(),
                        summary: "settled after return".into(),
                        resource_generation: None,
                    }))
                }
            })
        }
    }

    struct Returner;
    impl Execute for Returner {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let fail = call.arguments["fail"].as_bool().unwrap_or(false);
            Box::pin(async move {
                if fail {
                    Err(EffectError::new(
                        Code::Failed,
                        reason::SW_EFFECT_FAILED,
                        "failed return",
                    ))
                } else {
                    Ok(Receipt {
                        provider: "probe".into(),
                        native: json!({}),
                        output: Map::new(),
                        summary: "returned".into(),
                        resource_generation: None,
                    })
                }
            })
        }
    }

    let make_registry = |waiter: Arc<Waiter>| {
        let mut reg = RegistryBuilder::new(1);
        reg.register(CapabilityDecl::new(
            CapabilityName::new("probe.borrow.v1").expect("name"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::IdempotentWrite(waiter),
            "probe",
        ))
        .expect("register borrow");
        let mut ret = CapabilityDecl::new(
            CapabilityName::new("probe.return.v1").expect("name"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::IdempotentWrite(Arc::new(Returner)),
            "probe",
        );
        ret.resource = Some("/borrow".into());
        reg.register(ret).expect("register return");
        reg.build().expect("registry")
    };

    let policy = Policy {
        layers: vec![
            Layer::parse(
                "allow",
                "layer: user\nversion: 1\nstatements:\n  - {id: all, when: {action: '*'}, effect: allow}\n",
            )
            .expect("layer"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new("empty", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#""probe-eval""#).expect("digest"),
    };

    let dir = tempfile::tempdir().expect("dir");
    let now: Timestamp = "2026-11-14T09:00:00Z".parse().expect("now");
    let until = now + SignedDuration::from_hours(1);

    // Case 1: waiter awaits first, then failed return & wrong-resource return do not wake it,
    // then matching succeeded return wakes it immediately at the same timestamp.
    let waiter = Arc::new(Waiter {
        calls: AtomicUsize::new(0),
    });
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("case1.db"),
        make_registry(waiter.clone()),
        policy.clone(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(71)),
        now,
    )
    .expect("open");

    let borrow = operation_of(
        &kernel
            .submit(
                person("probe.borrow.v1", "b1", json!({"until": until.to_string()})),
                now,
            )
            .expect("submit borrow"),
    );
    let step = checked_step(&mut kernel, now);
    assert_eq!(step.effects.len(), 1);
    let done = block_on(step.effects[0].run());
    kernel.effect_done(done, now).expect("await recorded");
    assert_eq!(
        kernel.operation(borrow).expect("op").state.as_str(),
        "waiting"
    );

    // Failed return for the same borrow does not wake it.
    let failed_ret = operation_of(
        &kernel
            .submit(
                person(
                    "probe.return.v1",
                    "r-fail",
                    json!({"borrow": borrow.to_string(), "fail": true}),
                ),
                now,
            )
            .expect("submit failed return"),
    );
    let step = checked_step(&mut kernel, now);
    for effect in step.effects {
        let done = block_on(effect.run());
        kernel.effect_done(done, now).expect("effect done");
    }
    assert_eq!(
        kernel.operation(failed_ret).expect("op").state.as_str(),
        "failed"
    );
    assert_eq!(
        kernel.operation(borrow).expect("op").state.as_str(),
        "waiting"
    );
    assert_eq!(waiter.calls.load(Ordering::SeqCst), 1);

    // Succeeded return for another borrow does not wake it.
    let other_ret = operation_of(
        &kernel
            .submit(
                person("probe.return.v1", "r-other", json!({"borrow": "op_other"})),
                now,
            )
            .expect("submit other return"),
    );
    let step = checked_step(&mut kernel, now);
    for effect in step.effects {
        let done = block_on(effect.run());
        kernel.effect_done(done, now).expect("effect done");
    }
    assert_eq!(
        kernel.operation(other_ret).expect("op").state.as_str(),
        "succeeded"
    );
    assert_eq!(
        kernel.operation(borrow).expect("op").state.as_str(),
        "waiting"
    );

    // Matching succeeded return wakes it immediately (clock never advanced).
    let good_ret = operation_of(
        &kernel
            .submit(
                person(
                    "probe.return.v1",
                    "r-good",
                    json!({"borrow": borrow.to_string()}),
                ),
                now,
            )
            .expect("submit good return"),
    );
    let step = checked_step(&mut kernel, now);
    for effect in step.effects {
        let done = block_on(effect.run());
        kernel.effect_done(done, now).expect("effect done");
    }
    assert_eq!(
        kernel.operation(good_ret).expect("op").state.as_str(),
        "succeeded"
    );
    let step = checked_step(&mut kernel, now);
    assert_eq!(step.effects.len(), 1, "borrow woke immediately on return");
    let done = block_on(step.effects[0].run());
    kernel.effect_done(done, now).expect("borrow settles");
    assert_eq!(
        kernel.operation(borrow).expect("op").state.as_str(),
        "succeeded"
    );

    // Case 2: race condition — return settles while borrow's first step is still in flight
    // (after EffectBegun, before effect_done(Awaited)).
    let waiter2 = Arc::new(Waiter {
        calls: AtomicUsize::new(0),
    });
    let (mut kernel2, _) = Kernel::open(
        &dir.path().join("case2.db"),
        make_registry(waiter2.clone()),
        policy,
        KernelConfig::default(),
        Box::new(RngIds::seeded(72)),
        now,
    )
    .expect("open");

    let borrow2 = operation_of(
        &kernel2
            .submit(
                person("probe.borrow.v1", "b2", json!({"until": until.to_string()})),
                now,
            )
            .expect("submit borrow2"),
    );
    let step = checked_step(&mut kernel2, now);
    assert_eq!(step.effects.len(), 1);
    // Run the borrow's first step, producing Awaited, but hold its answer back while return runs.
    let borrow2_await = block_on(step.effects[0].run());

    let ret2 = operation_of(
        &kernel2
            .submit(
                person(
                    "probe.return.v1",
                    "r2",
                    json!({"borrow": borrow2.to_string()}),
                ),
                now,
            )
            .expect("submit ret2"),
    );
    let step = checked_step(&mut kernel2, now);
    assert_eq!(step.effects.len(), 1);
    let done = block_on(step.effects[0].run());
    kernel2.effect_done(done, now).expect("ret2 settles");
    assert_eq!(
        kernel2.operation(ret2).expect("op").state.as_str(),
        "succeeded"
    );

    // Now the in-flight borrow's Awaited arrives after ret2 already settled.
    kernel2
        .effect_done(borrow2_await, now)
        .expect("borrow2 await recorded with immediate wake");
    let step = checked_step(&mut kernel2, now);
    assert_eq!(
        step.effects.len(),
        1,
        "borrow2 woke immediately despite return settling mid-step"
    );
    let done = block_on(step.effects[0].run());
    kernel2.effect_done(done, now).expect("borrow2 settles");
    assert_eq!(
        kernel2.operation(borrow2).expect("op").state.as_str(),
        "succeeded"
    );
}

#[cfg(feature = "faults")]
mod faults {
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use sw_kernel::KernelError;
    use sw_kernel::faults::{Boundary, FaultAction, FaultHook, Faults};

    use super::super::support::*;

    #[derive(Debug)]
    struct KillAt {
        after: sw_kernel::EntryKind,
        seen: Arc<Mutex<Vec<Boundary>>>,
    }

    impl FaultHook for KillAt {
        fn at(&mut self, boundary: &Boundary) -> FaultAction {
            self.seen.lock().expect("seen").push(boundary.clone());
            if boundary.after == self.after && boundary.key.as_str() == "k" {
                FaultAction::Kill
            } else {
                FaultAction::Continue
            }
        }
    }

    #[test]
    fn the_hook_sees_every_boundary_and_a_kill_leaves_the_transaction_durable() {
        static SEEN: Mutex<Option<Arc<Mutex<Vec<Boundary>>>>> = Mutex::new(None);
        fn config() -> sw_kernel::KernelConfig {
            let seen = SEEN.lock().expect("seen").clone().unwrap_or_default();
            sw_kernel::KernelConfig {
                faults: Faults {
                    hook: Some(Box::new(KillAt {
                        after: sw_kernel::EntryKind::Intent,
                        seen,
                    })),
                    planted: Default::default(),
                    history: None,
                    on_breach: Default::default(),
                },
                ..sw_kernel::KernelConfig::default()
            }
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        *SEEN.lock().expect("seen") = Some(Arc::clone(&seen));
        let mut w = World::with_config(config);
        let lifetime: Vec<_> = seen.lock().expect("seen").iter().map(|b| b.after).collect();
        assert_eq!(lifetime.len(), 3, "the lifetime's three entries at open");
        let submitted = w.submit(person(
            "machine.start.v1",
            "k",
            json!({"machine": "apple/k", "resource_generation": 3}),
        ));
        let Err(KernelError::Killed(boundary)) = submitted else {
            panic!("{submitted:?}");
        };
        assert_eq!(boundary.after, sw_kernel::EntryKind::Intent);
        w.crash();
        w.open();
        let by_key = w.kernel().by_key(
            &sw_kernel::Scope::root("example@mac".parse().expect("principal")),
            &key("k"),
        );
        assert_eq!(
            by_key,
            Some(boundary.operation),
            "the killed transaction is durable"
        );
    }

    #[test]
    fn lost_commit_acknowledgement_replays_idempotently_and_rejects_payload_mismatch() {
        #[derive(Debug)]
        struct KillOnce {
            killed: Arc<Mutex<bool>>,
        }

        impl FaultHook for KillOnce {
            fn at(&mut self, boundary: &Boundary) -> FaultAction {
                if boundary.after == sw_kernel::EntryKind::Intent
                    && boundary.key.as_str() == "k-ack-lost"
                {
                    let mut killed = self.killed.lock().expect("killed");
                    if !*killed {
                        *killed = true;
                        return FaultAction::Kill;
                    }
                }
                FaultAction::Continue
            }
        }

        static KILLED: Mutex<Option<Arc<Mutex<bool>>>> = Mutex::new(None);
        fn config() -> sw_kernel::KernelConfig {
            let killed = KILLED
                .lock()
                .expect("killed")
                .clone()
                .unwrap_or_else(|| Arc::new(Mutex::new(false)));
            sw_kernel::KernelConfig {
                faults: Faults {
                    hook: Some(Box::new(KillOnce { killed })),
                    planted: Default::default(),
                    history: None,
                    on_breach: Default::default(),
                },
                ..sw_kernel::KernelConfig::default()
            }
        }

        *KILLED.lock().expect("killed") = Some(Arc::new(Mutex::new(false)));
        let mut w = World::with_config(config);

        let payload_a = json!({"machine": "apple/k-ack-lost", "resource_generation": 3});
        let submitted = w.submit(person("machine.start.v1", "k-ack-lost", payload_a.clone()));
        let Err(KernelError::Killed(boundary)) = submitted else {
            panic!("expected simulated lost commit acknowledgement (Killed), got {submitted:?}");
        };

        w.crash();
        w.open();

        // Caller never saw the commit acknowledgement and retries the exact same intent.
        let retry = w
            .submit(person("machine.start.v1", "k-ack-lost", payload_a))
            .expect("identical retry after lost commit acknowledgement must resolve idempotently");
        assert_eq!(
            retry,
            sw_kernel::Submitted::Existing {
                operation: boundary.operation,
            }
        );

        // Retrying the same key with a different payload must refuse as a conflict.
        let mismatch = w
            .submit(person(
                "machine.start.v1",
                "k-ack-lost",
                json!({"machine": "apple/different", "resource_generation": 3}),
            ))
            .expect_err("payload mismatch after lost commit acknowledgement must refuse");
        assert!(
            matches!(
                mismatch,
                KernelError::Refused(ref r) if r.code == sw_kernel::Code::IntentConflict
            ),
            "expected IntentConflict refusal, got {mismatch:?}"
        );
    }
}
