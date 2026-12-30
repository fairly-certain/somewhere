//! Tests for Phase 0/1/2 kernel observability, decisions index, causal lineage, flight-recorder
//! evidence capture, failing schedule tracking, notification row caps, and F202 multi-context
//! retention.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};

use crate::EffectError;
use crate::cursor::{Cursor, Epoch, Seq};
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::error::{Code, KernelError};
use crate::fold::Budget;
use crate::id::RngIds;
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig, Submitted, ViewRequest};
use crate::notify::{Clause, NotificationRule, Predicate, Router, RuleSource, Side};
use crate::policy::{Layer, Policy, Saved};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, RegistryBuilder};
use crate::schedule::{FAILING_SCHEDULE_THRESHOLD, Recurrence, SourceBudget};
use crate::schema::SchemaDoc;
use crate::state::Retention;
use crate::{
    CausalLineage, ContextId, FlightEvent, FlightRecorder, MAX_NOTIFICATION_ROWS, Rate,
    fault_signature,
};

fn t(secs: i64) -> Timestamp {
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

fn allow_all() -> Policy {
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

fn open_test_kernel(path: &std::path::Path, config: KernelConfig, now: Timestamp) -> Kernel {
    let mut reg = RegistryBuilder::new(1);
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    reg.register(CapabilityDecl::new(
        CapabilityName::new("test.work.v1").unwrap(),
        schema.clone(),
        schema.clone(),
        Effect::IdempotentWrite(Arc::new(NoopExecute)),
        "test",
    ))
    .unwrap();
    let mut recurring = CapabilityDecl::new(
        CapabilityName::new("test.poll.v1").unwrap(),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    recurring.retention = Retention::LatestOnly;
    recurring.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(60),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("test".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    reg.register(recurring).unwrap();
    let registry = reg.build().unwrap();
    let (kernel, _) = Kernel::open(
        path,
        registry,
        allow_all(),
        config,
        Box::new(RngIds::seeded(42)),
        now,
    )
    .unwrap();
    kernel
}

fn work_intent(key: &str, value: u64, context: ContextId) -> Intent {
    Intent {
        principal: "example@mac".parse().unwrap(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).unwrap(),
        capability: CapabilityName::new("test.work.v1").unwrap(),
        arguments: json!({"v": value}),
        expires: None,
        preconditions: Vec::new(),
        context,
    }
}

#[test]
fn decisions_operation_index_avoids_full_table_scan() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forge.sqlite");
    let now = t(0);
    let mut kernel = open_test_kernel(&path, KernelConfig::default(), now);
    let op = kernel
        .submit(work_intent("idx-1", 1, ContextId::default()), now)
        .unwrap()
        .operation();
    let decisions = kernel.decisions(op).unwrap();
    assert_eq!(decisions.len(), 1);

    let reader = sw_store::Reader::inspect(&path).unwrap();
    let mut stmt = reader
        .prepare("EXPLAIN QUERY PLAN SELECT id FROM decisions WHERE operation = ?1 ORDER BY rowid")
        .unwrap();
    let details: Vec<String> = stmt
        .query_map([op.to_string()], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let joined = details.join(" | ");
    assert!(
        joined.contains("decisions_operation"),
        "expected decisions_operation index in query plan, got: {joined}"
    );
    assert!(
        !joined.contains("SCAN decisions"),
        "expected no full table scan on decisions, got: {joined}"
    );
}

#[test]
fn f202_200_intents_multi_context_evicts_and_dedupes_via_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forge.sqlite");
    let now = t(0);
    let config = KernelConfig {
        settled_limit: Some(16),
        ..KernelConfig::default()
    };
    let mut kernel = open_test_kernel(&path, config, now);
    let work_ctx: ContextId = "work".parse().unwrap();

    let mut first_default = None;
    let mut first_work = None;
    for i in 0..100u64 {
        for (ctx_idx, ctx) in [ContextId::default(), work_ctx.clone()]
            .into_iter()
            .enumerate()
        {
            let key = format!("op-{i}");
            let step_now = t((i as i64) * 2 + ctx_idx as i64);
            let op = kernel
                .submit(work_intent(&key, i, ctx.clone()), step_now)
                .unwrap()
                .operation();
            if i == 0 && ctx_idx == 0 {
                first_default = Some(op);
            }
            if i == 0 && ctx_idx == 1 {
                first_work = Some(op);
            }
            let step = kernel.step(step_now).unwrap();
            assert_eq!(step.effects.len(), 1);
            let req = step.effects.into_iter().next().unwrap();
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "test".into(),
                            native: json!({"ok": true}),
                            output: Map::new(),
                            summary: format!("done {i}"),
                            resource_generation: None,
                        })),
                    },
                    step_now,
                )
                .unwrap();
            kernel.step(step_now).unwrap();
        }
    }

    assert!(
        kernel.settled_in_memory() <= 16,
        "expected <= 16 settled records in memory, got {}",
        kernel.settled_in_memory()
    );
    assert!(
        kernel
            .core
            .records
            .journals_map()
            .keys()
            .all(|id| *id == kernel.lifetime()),
        "settled journals should be dropped immediately (only lifetime remains)"
    );

    let first_default = first_default.unwrap();
    let first_work = first_work.unwrap();
    assert_ne!(first_default, first_work);

    // Export reconstructs evicted Operations transparently from SQLite.
    let exported = kernel
        .export(first_default)
        .expect("export should reconstruct evicted Operation from SQLite");
    assert!(exported.operations.iter().any(|o| o.id == first_default));
    assert!(!exported.entries.is_empty());
    let exported_work = kernel
        .export(first_work)
        .expect("export should reconstruct evicted work-context Operation from SQLite");
    assert!(exported_work.operations.iter().any(|o| o.id == first_work));

    // Retrying Intent #0 in both contexts hits SQLite intent_keys: same payload -> Existing,
    // different payload -> IntentConflict.
    for (ctx, expected_op) in [
        (ContextId::default(), first_default),
        (work_ctx, first_work),
    ] {
        let retry = kernel
            .submit(work_intent("op-0", 0, ctx.clone()), t(500))
            .unwrap();
        assert_eq!(
            retry,
            Submitted::Existing {
                operation: expected_op
            }
        );
        let conflict = kernel.submit(work_intent("op-0", 999, ctx), t(500));
        match conflict {
            Err(KernelError::Refused(refusal)) => {
                assert_eq!(refusal.code, Code::IntentConflict);
            }
            other => panic!("expected IntentConflict, got {other:?}"),
        }
    }
}

#[test]
fn failed_operation_attaches_fault_signature_and_redacted_flight_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forge.sqlite");
    let now = t(0);
    let recorder = Arc::new(FlightRecorder::new(64, 32 * 1024));
    let config = KernelConfig {
        flight_recorder: Some(recorder.clone()),
        ..KernelConfig::default()
    };
    let mut kernel = open_test_kernel(&path, config, now);

    let op = kernel
        .submit(work_intent("fail-1", 1, ContextId::default()), now)
        .unwrap()
        .operation();
    let step = kernel.step(now).unwrap();
    let req = step.effects.into_iter().next().unwrap();

    // Record synthetic sensitive strings into the flight recorder before failure.
    let bearer_val = ["super-secret", "jwt-12345"].join("-");
    let pat_val = ["glpat", "topsecret999"].join("-");
    let api_val = ["sk", "livekey1234567890"].join("-");
    recorder.record(FlightEvent {
        at: Some(now),
        level: "DEBUG".into(),
        target: "forge_test".into(),
        operation: Some(op),
        message: format!(
            "Authorization: Bearer {bearer_val} Private-Token: {pat_val} X-Api-Key: {api_val}"
        ),
    });

    let err = EffectError {
        code: Code::Failed,
        reason: reason::SW_EFFECT_FAILED,
        message: "provider boom".into(),
        chain: Vec::new(),
        retryable: false,
    };
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Err(err)),
            },
            t(5),
        )
        .unwrap();
    kernel.step(t(5)).unwrap();

    let page = kernel
        .view(
            ViewRequest {
                view: "operation".into(),
                operation: Some(op),
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: ContextId::default(),
            },
            t(6),
        )
        .unwrap();
    let row = page.rows.first().unwrap();
    let sig = row
        .get("fault_signature")
        .and_then(Value::as_str)
        .expect("fault_signature should be present on failed operation View row");
    assert!(sig.starts_with("sha256:"));
    let expected_stage = kernel
        .operation(op)
        .unwrap()
        .result
        .as_ref()
        .and_then(|r| r.last_entry.map(|e| e.kind.as_str()))
        .unwrap_or("failed");
    assert_eq!(
        sig,
        fault_signature(
            &CapabilityName::new("test.work.v1").unwrap(),
            &reason::SW_EFFECT_FAILED,
            expected_stage,
            None
        )
    );

    let evidence_ref = row
        .get("evidence")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(|v| v.get("ref"))
        .and_then(Value::as_str)
        .expect("flight recorder EvidenceRef should be attached to failed operation");

    // Read the flight-recorder artifact via the evidence View.
    let ev_page = kernel
        .read(
            ViewRequest {
                view: crate::evidence::VIEW.into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: Some("example@mac".parse().unwrap()),
                delegation: None,
                arguments: BTreeMap::from([("ref".into(), evidence_ref.to_owned())]),
                context: ContextId::default(),
            },
            t(7),
        )
        .unwrap();
    let serialized = serde_json::to_string(&ev_page.rows).unwrap();
    assert!(serialized.contains("flight_recorder"));
    assert!(serialized.contains("[REDACTED]"));
    assert!(!serialized.contains(&bearer_val));
    assert!(!serialized.contains(&pat_val));
    assert!(!serialized.contains(&api_val));
}

#[test]
fn causal_lineage_persists_and_enforces_hop_bound() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forge.sqlite");
    let now = t(0);
    let mut kernel = open_test_kernel(&path, KernelConfig::default(), now);
    let (daemon, _) = kernel.daemon();
    let cursor = Cursor {
        authority: daemon,
        epoch: Epoch::FIRST,
        seq: Seq::new(1),
    };

    let op = kernel
        .submit_with_cause(
            work_intent("cause-ok", 1, ContextId::default()),
            CausalLineage {
                cause_cursor: cursor,
                hops: 2,
            },
            now,
        )
        .unwrap()
        .operation();
    let record = kernel.operation(op).unwrap();
    assert_eq!(
        record.cause,
        Some(CausalLineage {
            cause_cursor: cursor,
            hops: 2,
        })
    );

    let page = kernel
        .view(
            ViewRequest {
                view: "operation".into(),
                operation: Some(op),
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: ContextId::default(),
            },
            now,
        )
        .unwrap();
    let row = page.rows.first().unwrap();
    assert_eq!(
        row.get("cause_cursor").and_then(Value::as_str),
        Some(cursor.to_string().as_str())
    );
    assert_eq!(row.get("hops").and_then(Value::as_u64), Some(2));

    // hops == 3 must be refused.
    let refused = kernel.submit_with_cause(
        work_intent("cause-loop", 2, ContextId::default()),
        CausalLineage {
            cause_cursor: cursor,
            hops: 3,
        },
        now,
    );
    match refused {
        Err(KernelError::Refused(r)) => assert_eq!(r.reason, reason::SW_ARGUMENTS_INVALID),
        other => panic!("expected refusal for hops == 3, got {other:?}"),
    }
}

#[test]
fn recurring_schedule_tracks_consecutive_failures_and_clears_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forge.sqlite");
    let mut now = t(0);
    let mut kernel = open_test_kernel(&path, KernelConfig::default(), now);

    let op = kernel
        .submit(
            Intent {
                principal: Principal::Daemon(kernel.daemon().0),
                delegation: None,
                parent: None,
                key: IntentKey::new("poll-1").unwrap(),
                capability: CapabilityName::new("test.poll.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            now,
        )
        .unwrap()
        .operation();

    let next_effect = |kernel: &mut Kernel, at: Timestamp| {
        for _ in 0..4 {
            let step = kernel.step(at).unwrap();
            if let Some(req) = step.effects.into_iter().next() {
                return req;
            }
        }
        panic!("expected recurring read effect to become due at {at}");
    };

    for attempt_idx in 1..=FAILING_SCHEDULE_THRESHOLD {
        let req = next_effect(&mut kernel, now);
        let err = EffectError {
            code: Code::Failed,
            reason: reason::SW_EFFECT_FAILED,
            message: format!("transient failure {attempt_idx}"),
            chain: Vec::new(),
            retryable: true,
        };
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Err(err)),
                },
                now,
            )
            .unwrap();
        let next_wait = if attempt_idx < FAILING_SCHEDULE_THRESHOLD {
            assert!(kernel.failing_schedules().is_empty());
            SignedDuration::from_secs(61)
        } else {
            let failing = kernel.failing_schedules();
            assert_eq!(failing.len(), 1);
            assert_eq!(failing[0].operation, op);
            assert_eq!(failing[0].consecutive_failures, FAILING_SCHEDULE_THRESHOLD);
            assert_eq!(failing[0].last_reason, Some(reason::SW_EFFECT_FAILED));
            assert_eq!(failing[0].last_failure_at, Some(now));
            assert!(failing[0].next_at.is_some());
            failing[0].next_at.unwrap().duration_since(now)
        };
        now += next_wait;
    }

    // Recovery read clears consecutive failures.
    let req = next_effect(&mut kernel, now);
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({"ok": true}),
                    output: Map::new(),
                    summary: "recovered".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
    assert!(kernel.failing_schedules().is_empty());
    let record = kernel.operation(op).unwrap();
    assert_eq!(record.schedule.as_ref().unwrap().consecutive_failures, 0);
}

#[test]
fn notification_router_caps_rows_at_max_notification_rows() {
    let cap = CapabilityName::new("test.poll.v1").unwrap();
    let rule = NotificationRule {
        id: "r1".into(),
        source: RuleSource::Capability(cap.clone()),
        key: "item:{id}".into(),
        rows: "/items".into(),
        alert_when: Predicate(vec![Clause::Exists(Side::Previous)]),
        keep: vec!["status".into()],
        show: Vec::new(),
        retain: None,
        message: None,
        refetch: None,
    };
    let mut router = Router::new(vec![rule]).unwrap();
    let op = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let ok = crate::entry::ResultRecorded {
        state: crate::state::TerminalKind::Succeeded,
        summary: String::new(),
        artifacts: Vec::new(),
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: Map::new(),
    };
    let total = MAX_NOTIFICATION_ROWS + 200;
    let items: Vec<Value> = (0..total)
        .map(|i| json!({"id": i, "status": "ok"}))
        .collect();
    router.result(op, &cap, &ok, &|_| items.clone(), t(10));
    assert_eq!(router.fold.len(), MAX_NOTIFICATION_ROWS);
}
