//! Tests for schedule exponential backoff, enriched `FailingSchedule` metadata/sorting,
//! and failed scheduled whole-poll coverage marking (live, replica, and SQLite reopen).

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};

use crate::EffectError;
use crate::attempt::Attempt;
use crate::bucket::Rate;
use crate::context::ContextId;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::error::Code;
use crate::fold::Budget;
use crate::id::RngIds;
use crate::intent::{Intent, OperationIntent};
use crate::kernel::{Kernel, KernelConfig, ViewRequest};
use crate::policy::{Layer, Policy, Saved};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, RegistryBuilder};
use crate::schedule::{
    FAILING_SCHEDULE_THRESHOLD, MAX_FAILING_BACKOFF_SECS, ReadCause, Recurrence, SourceBudget,
    WhileFailing,
};
use crate::schema::SchemaDoc;
use crate::state::Retention;

pub(super) fn t(secs: i64) -> Timestamp {
    Timestamp::from_second(1_760_000_000 + secs).unwrap()
}

struct NoopExecute;

impl Execute for NoopExecute {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

pub(super) fn allow_all() -> Policy {
    let allow = Layer::parse(
        "user",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-test, when: {action: '*'}, effect: allow}\n",
    )
    .unwrap();
    Policy {
        layers: vec![allow],
        ceilings: BTreeMap::new(),
        saved: Saved::new("saved", Vec::new()).unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    }
}

pub(super) fn intent(principal: Principal, key: &str, cap: &str, arguments: Value) -> Intent {
    Intent {
        principal,
        delegation: None,
        parent: None,
        key: IntentKey::new(key).unwrap(),
        capability: CapabilityName::new(cap).unwrap(),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: ContextId::default(),
    }
}

pub(super) fn view_req(view: &str) -> ViewRequest {
    ViewRequest {
        view: view.into(),
        operation: None,
        budget: Budget::default(),
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::new(),
        context: ContextId::default(),
    }
}

pub(super) fn next_effect(kernel: &mut Kernel, at: Timestamp) -> crate::effect::EffectRequest {
    for _ in 0..4 {
        let step = kernel.step(at).unwrap();
        if let Some(req) = step.effects.into_iter().next() {
            return req;
        }
    }
    panic!("expected recurring read effect to become due at {at}");
}

pub(super) fn fail_effect(kernel: &mut Kernel, attempt: Attempt, msg: &str, now: Timestamp) {
    kernel
        .effect_done(
            EffectDone {
                attempt,
                outcome: EffectOutcome::Ran(Err(EffectError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message: msg.into(),
                    chain: Vec::new(),
                    retryable: true,
                })),
            },
            now,
        )
        .unwrap();
}

#[test]
fn schedule_exponential_backoff_caps_resets_and_allows_manual_trigger() {
    let dir = tempfile::tempdir().unwrap();
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut reg = RegistryBuilder::new(1);
    let mut poll = CapabilityDecl::new(
        CapabilityName::new("inventory.poll.v1").unwrap(),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    poll.retention = Retention::LatestOnly;
    poll.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(0),
        while_failing: None,
        source: Arc::new(|args| {
            Ok(args
                .get("instance")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .into())
        }),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(poll).unwrap();

    let mut now = t(0);
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("state.db"),
        reg.build().unwrap(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(7)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);
    let op = kernel
        .submit(
            intent(
                principal.clone(),
                "poll-modal",
                "inventory.poll.v1",
                json!({"instance": "modal"}),
            ),
            now,
        )
        .unwrap()
        .operation();

    // Expected wait intervals for failures 1..=7 (base 60s, jitter 0s):
    // failures 1,2: 60s; 3: 120s; 4: 240s; 5: 480s; 6: 900s (capped); 7: 900s (capped).
    let expected = [60i64, 60, 120, 240, 480, 900, 900];
    for (idx, exp_secs) in expected.iter().enumerate() {
        let req = next_effect(&mut kernel, now);
        let msg = format!("boom {idx}");
        fail_effect(&mut kernel, req.attempt, &msg, now);
        let sched = kernel.operation(op).unwrap().schedule.clone().unwrap();
        let next_at = sched.next_at.unwrap();
        let wait = next_at.duration_since(now).as_secs();
        assert_eq!(wait, *exp_secs, "failure {} wait mismatch", idx + 1);
        assert_eq!(sched.cause, Some(ReadCause::Scheduled));
        if idx + 1 >= FAILING_SCHEDULE_THRESHOLD as usize {
            let failing = kernel.failing_schedules();
            assert_eq!(failing.len(), 1);
            assert_eq!(failing[0].instance.as_deref(), Some("modal"));
            assert_eq!(failing[0].last_message.as_deref(), Some(msg.as_str()));
        }
        now = next_at;
    }

    // Manual trigger fires immediately even while backed off for 900s.
    let req = next_effect(&mut kernel, now);
    fail_effect(&mut kernel, req.attempt, "still down", now);
    let backed_off_until = kernel
        .operation(op)
        .unwrap()
        .schedule
        .as_ref()
        .unwrap()
        .next_at
        .unwrap();
    assert_eq!(
        backed_off_until.duration_since(now).as_secs(),
        i64::from(MAX_FAILING_BACKOFF_SECS)
    );
    let trigger_at = now + SignedDuration::from_secs(5);
    kernel
        .deliver(
            op,
            OperationIntent::Trigger {
                key: IntentKey::new("manual-trigger").unwrap(),
            },
            &principal,
            trigger_at,
        )
        .unwrap();
    let triggered_req = next_effect(&mut kernel, trigger_at);
    // First succeeded read resets consecutive_failures and restores normal 60s cadence.
    kernel
        .effect_done(
            EffectDone {
                attempt: triggered_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "modal".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            trigger_at,
        )
        .unwrap();
    let sched = kernel.operation(op).unwrap().schedule.clone().unwrap();
    assert_eq!(sched.consecutive_failures, 0);
    assert_eq!(
        sched.next_at.unwrap().duration_since(trigger_at).as_secs(),
        60
    );
    assert!(kernel.failing_schedules().is_empty());
}

#[test]
fn succeeded_read_with_holds_false_keeps_while_failing_cadence_and_long_interval_not_shortened() {
    let dir = tempfile::tempdir().unwrap();
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut reg = RegistryBuilder::new(1);

    let mut check = CapabilityDecl::new(
        CapabilityName::new("ready.check.v1").unwrap(),
        schema.clone(),
        schema.clone(),
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    check.retention = Retention::LatestOnly;
    check.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(300),
        jitter: SignedDuration::from_secs(0),
        while_failing: Some(WhileFailing {
            interval: SignedDuration::from_secs(30),
            holds: Some(Arc::new(|o| o.get("holds") == Some(&Value::Bool(true)))),
        }),
        source: Arc::new(|_| Ok("ready".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(check).unwrap();

    let mut slow = CapabilityDecl::new(
        CapabilityName::new("slow.poll.v1").unwrap(),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    slow.retention = Retention::LatestOnly;
    slow.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(1800),
        jitter: SignedDuration::from_secs(0),
        while_failing: None,
        source: Arc::new(|_| Ok("slow".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(slow).unwrap();

    let mut now = t(0);
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("state.db"),
        reg.build().unwrap(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(9)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);
    let op_ready = kernel
        .submit(
            intent(principal.clone(), "ready", "ready.check.v1", json!({})),
            now,
        )
        .unwrap()
        .operation();

    // 5 consecutive SUCCEEDED reads with holds=false must stay at 30s (no exponential backoff).
    for _ in 0..5 {
        let req = next_effect(&mut kernel, now);
        let mut output = Map::new();
        output.insert("holds".into(), Value::Bool(false));
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output,
                        summary: "not ready".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .unwrap();
        let sched = kernel
            .operation(op_ready)
            .unwrap()
            .schedule
            .clone()
            .unwrap();
        assert_eq!(sched.consecutive_failures, 0);
        assert_eq!(sched.cause, Some(ReadCause::WhileFailing));
        assert_eq!(sched.next_at.unwrap().duration_since(now).as_secs(), 30);
        now = sched.next_at.unwrap();
    }

    // A schedule whose normal interval (1800s) exceeds MAX_FAILING_BACKOFF_SECS (900s)
    // must never be shortened on backoff.
    let op_slow = kernel
        .submit(intent(principal, "slow", "slow.poll.v1", json!({})), now)
        .unwrap()
        .operation();
    for _ in 0..4 {
        let mut found = None;
        for _ in 0..4 {
            let step = kernel.step(now).unwrap();
            if let Some(req) = step
                .effects
                .into_iter()
                .find(|r| r.attempt.operation == op_slow)
            {
                found = Some(req);
                break;
            }
        }
        let req = found.unwrap_or_else(|| panic!("expected slow.poll.v1 effect at {now}"));
        fail_effect(&mut kernel, req.attempt, "slow err", now);
        let sched = kernel.operation(op_slow).unwrap().schedule.clone().unwrap();
        assert_eq!(sched.next_at.unwrap().duration_since(now).as_secs(), 1800);
        now = sched.next_at.unwrap();
    }
}

#[test]
fn failing_schedules_sort_by_capability_instance_operation() {
    let dir = tempfile::tempdir().unwrap();
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut reg = RegistryBuilder::new(1);
    let mut poll = CapabilityDecl::new(
        CapabilityName::new("inventory.poll.v1").unwrap(),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    poll.retention = Retention::LatestOnly;
    poll.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::from_secs(0),
        while_failing: None,
        source: Arc::new(|args| {
            Ok(args
                .get("instance")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .into())
        }),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(poll).unwrap();

    let mut now = t(0);
    let (mut kernel, _) = Kernel::open(
        &dir.path().join("state.db"),
        reg.build().unwrap(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(11)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);
    for (k, inst) in [("p-modal", "modal"), ("p-apple", "local")] {
        kernel
            .submit(
                intent(
                    principal.clone(),
                    k,
                    "inventory.poll.v1",
                    json!({"instance": inst}),
                ),
                now,
            )
            .unwrap();
    }

    for _ in 0..FAILING_SCHEDULE_THRESHOLD {
        let mut effects = kernel.step(now).unwrap().effects;
        if effects.is_empty() {
            effects = kernel.step(now).unwrap().effects;
        }
        for req in effects {
            fail_effect(&mut kernel, req.attempt, "down", now);
        }
        now += SignedDuration::from_secs(121);
    }

    let failing = kernel.failing_schedules();
    assert_eq!(failing.len(), 2);
    assert_eq!(failing[0].instance.as_deref(), Some("local"));
    assert_eq!(failing[1].instance.as_deref(), Some("modal"));
}

#[test]
fn compaction_and_sqlite_reopen_preserve_capped_backoff_interval() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("state.db");
    let build_reg = || {
        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        let mut reg = RegistryBuilder::new(1);
        let mut poll = CapabilityDecl::new(
            CapabilityName::new("inventory.poll.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(NoopExecute)),
            "local",
        );
        poll.retention = Retention::LatestOnly;
        poll.schedule = Some(Recurrence {
            interval: SignedDuration::from_secs(60),
            jitter: SignedDuration::from_secs(0),
            while_failing: None,
            source: Arc::new(|_| Ok("modal".into())),
            budget: SourceBudget {
                capacity: 100,
                refill: Rate {
                    tokens_per_hour: 3600.0,
                },
            },
        });
        reg.register(poll).unwrap();
        reg.build().unwrap()
    };

    let mut now = t(0);
    let (mut kernel, _) = Kernel::open(
        &db,
        build_reg(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(17)),
        now,
    )
    .unwrap();
    let principal = Principal::Daemon(kernel.daemon().0);
    let op = kernel
        .submit(
            intent(
                principal,
                "poll-modal",
                "inventory.poll.v1",
                json!({"instance": "modal"}),
            ),
            now,
        )
        .unwrap()
        .operation();

    // Reach the 900s cap (base 60s: 60, 60, 120, 240, 480, 900).
    for _ in 0..6 {
        let req = next_effect(&mut kernel, now);
        fail_effect(&mut kernel, req.attempt, "still down", now);
        now = kernel
            .operation(op)
            .unwrap()
            .schedule
            .as_ref()
            .unwrap()
            .next_at
            .unwrap();
    }

    // One more failure at cap, then compact and reopen SQLite.
    let req = next_effect(&mut kernel, now);
    fail_effect(&mut kernel, req.attempt, "still down at cap", now);
    let cap_next = kernel
        .operation(op)
        .unwrap()
        .schedule
        .as_ref()
        .unwrap()
        .next_at
        .unwrap();
    assert_eq!(
        cap_next.duration_since(now).as_secs(),
        i64::from(MAX_FAILING_BACKOFF_SECS)
    );

    let rec = kernel.operation(op).unwrap().clone();
    let plan = crate::compact::plan(&rec, kernel.journal(op)).expect("compactable plan");
    let Kernel { store, core } = &mut kernel;
    let journals_copy = core.records.journals_map().clone();
    store
        .full(|tx| {
            crate::compact::delete(
                tx,
                &mut core.writer,
                std::slice::from_ref(&plan),
                &|id| journals_copy.get(&id).cloned().unwrap_or_default(),
                now + SignedDuration::from_secs(1),
            )
            .map_err(|e| match e {
                crate::compact::CompactError::Store(s) => s,
                crate::compact::CompactError::TooLarge(l) => panic!("too large: {l}"),
            })
        })
        .unwrap();
    drop(kernel);

    let (mut reopened, _) = Kernel::open(
        &db,
        build_reg(),
        allow_all(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(17)),
        cap_next,
    )
    .unwrap();
    let next_req = next_effect(&mut reopened, cap_next);
    fail_effect(
        &mut reopened,
        next_req.attempt,
        "still down after reopen",
        cap_next,
    );
    let after_reopen_next = reopened
        .operation(op)
        .unwrap()
        .schedule
        .as_ref()
        .unwrap()
        .next_at
        .unwrap();
    assert_eq!(
        after_reopen_next.duration_since(cap_next).as_secs(),
        i64::from(MAX_FAILING_BACKOFF_SECS),
        "reopened compacted schedule must stay at 900s cap, never dropping back to 240s"
    );
}
