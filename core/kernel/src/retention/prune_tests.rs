//! Unit tests for effect-class-bounded `intent_keys` pruning (Bug #12).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use serde_json::json;

use crate::EffectError;
use crate::context::ContextId;
use crate::effect::{
    Disposition, Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    Reconcilable,
};
use crate::error::Code;
use crate::id::{OperationId, RngIds};
use crate::intent::{Intent, Scope};
use crate::kernel::{Kernel, KernelConfig, Submitted};
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::registry::{CapabilityDecl, RegistryBuilder};
use crate::schema::SchemaDoc;
use crate::{EffectClass, reason};

struct NoopHandler;

impl Execute for NoopHandler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Default::default(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

impl Reconcilable for NoopHandler {
    fn reconcile<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: crate::effect::Observation {
                    provider: "test".into(),
                    native: json!({}),
                },
            })
        })
    }
}

fn open(path: &Path, now: Timestamp, settled_limit: usize) -> Kernel {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("test.read.v1").unwrap(),
            schema.clone(),
            schema.clone(),
            Effect::RepeatableRead(Arc::new(NoopHandler)),
            "test",
        ))
        .unwrap();
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("test.write.v1").unwrap(),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(Arc::new(NoopHandler)),
            "test",
        ))
        .unwrap();
    let mut rec_decl = CapabilityDecl::new(
        CapabilityName::new("test.reconcile.v1").unwrap(),
        schema.clone(),
        schema.clone(),
        Effect::ReconcilableWrite(Arc::new(NoopHandler)),
        "test",
    );
    rec_decl
        .recovery
        .histories
        .push(crate::InterruptedHistory::own(
            rec_decl.recovery.semantic,
            json!({}),
            crate::DispositionKind::Unknown,
        ));
    rec_decl.recovery.cannot_perform = Some(crate::CannotPerform::ScriptedLookups);
    builder.register(rec_decl).unwrap();
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("test.once.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::NonReplayable(Arc::new(NoopHandler)),
            "test",
        ))
        .unwrap();
    let allow = Layer::parse(
        "user",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: 'test.*'}, effect: allow}\n",
    )
    .unwrap();
    let policy = Policy {
        layers: vec![Layer::shipped("test").unwrap(), allow],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "saved",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    };
    let mut config = KernelConfig {
        settled_limit: Some(settled_limit),
        ..Default::default()
    };
    config.own.compaction = true;
    let (kernel, _) = Kernel::open(
        path,
        builder.build().unwrap(),
        policy,
        config,
        Box::new(RngIds::seeded(17)),
        now,
    )
    .unwrap();
    kernel
}

fn principal() -> Principal {
    Principal::Person("alice@local".into())
}

fn make_intent(cap: &str, key: &str, expires: Option<Timestamp>) -> Intent {
    Intent {
        principal: principal(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).unwrap(),
        capability: CapabilityName::new(cap).unwrap(),
        arguments: json!({}),
        expires,
        preconditions: Vec::new(),
        context: ContextId::default(),
    }
}

fn submit_and_settle(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    expires: Option<Timestamp>,
    now: Timestamp,
) -> OperationId {
    let op = match kernel.submit(make_intent(cap, key, expires), now).unwrap() {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected accepted, got {other:?}"),
    };
    let req = kernel
        .step(now)
        .unwrap()
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == op)
        .expect("effect request");
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Default::default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
    op
}

fn count_key(conn: &Connection, key: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM intent_keys WHERE key = ?1",
        [key],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn compaction_prunes_expired_settled_replayable_classes_and_never_non_replayable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let expiry = now + SignedDuration::from_secs(60);
    let far_future = now + SignedDuration::from_hours(24);
    let mut kernel = open(&path, now, 64);

    // 3 expired + settled prunable classes (kept resident in RAM to verify in-memory sync).
    let read_op = submit_and_settle(&mut kernel, "test.read.v1", "k-read", Some(expiry), now);
    let write_op = submit_and_settle(&mut kernel, "test.write.v1", "k-write", Some(expiry), now);
    let reconcile_op = submit_and_settle(
        &mut kernel,
        "test.reconcile.v1",
        "k-reconcile",
        Some(expiry),
        now,
    );
    // Expired + settled non-replayable: MUST NEVER be pruned.
    let once_op = submit_and_settle(&mut kernel, "test.once.v1", "k-once", Some(expiry), now);
    // Unexpired prunable: MUST NOT be pruned.
    let _future_op = submit_and_settle(
        &mut kernel,
        "test.write.v1",
        "k-future",
        Some(far_future),
        now,
    );
    // Expired but UNSETTLED prunable: MUST NOT be pruned.
    let live_op = kernel
        .submit(make_intent("test.write.v1", "k-live", Some(expiry)), now)
        .unwrap()
        .operation();
    let _ = kernel.step(now).unwrap();

    // Advance well past expiry + compaction interval (600..=660s) and run compaction.
    let after = now + SignedDuration::from_secs(720);
    for step_s in [700, 710, 720] {
        let _ = kernel
            .step(now + SignedDuration::from_secs(step_s))
            .unwrap();
    }

    let scope = Scope::root(principal());
    for (label, k, op) in [
        ("read", "k-read", read_op),
        ("write", "k-write", write_op),
        ("reconcile", "k-reconcile", reconcile_op),
    ] {
        assert!(
            kernel.core.records.contains_key(&op),
            "{label} op stayed resident"
        );
        assert!(
            kernel
                .core
                .records
                .key(&scope, &IntentKey::new(k).unwrap())
                .is_none(),
            "{label} key must be removed from in-memory keys index on compaction commit"
        );
    }
    assert_eq!(
        kernel
            .core
            .records
            .key(&scope, &IntentKey::new("k-once").unwrap()),
        Some(once_op),
        "non-replayable key must stay in in-memory index"
    );
    assert!(kernel.core.records.contains_key(&live_op));

    // Verify SQLite state directly.
    let conn = Connection::open(&path).unwrap();
    assert_eq!(count_key(&conn, "k-read"), 0);
    assert_eq!(count_key(&conn, "k-write"), 0);
    assert_eq!(count_key(&conn, "k-reconcile"), 0);
    assert_eq!(count_key(&conn, "k-once"), 1);
    assert_eq!(count_key(&conn, "k-future"), 1);
    assert_eq!(count_key(&conn, "k-live"), 1);

    // Retrying the expired non-replayable key MUST still be refused SW_INTENT_EXPIRED even
    // far past expiry.
    let err = kernel
        .submit(
            make_intent("test.once.v1", "k-once", Some(expiry)),
            after + SignedDuration::from_hours(24 * 365),
        )
        .unwrap_err();
    match err {
        crate::KernelError::Refused(r) => {
            assert_eq!(r.code, Code::OutcomeUnknown);
            assert_eq!(r.reason, reason::SW_INTENT_EXPIRED);
        }
        other => panic!("expected SW_INTENT_EXPIRED, got {other:?}"),
    }
    // Retrying a pruned idempotent-write key admits a fresh Operation.
    let retry = kernel
        .submit(
            make_intent("test.write.v1", "k-write", Some(far_future)),
            after,
        )
        .unwrap();
    assert!(matches!(retry, Submitted::Accepted { operation, .. } if operation != write_op));
}

#[test]
fn existing_intent_keys_without_effect_class_upgrades_and_backfills_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let expiry = now + SignedDuration::from_secs(60);

    {
        let mut kernel = open(&path, now, 64);
        submit_and_settle(
            &mut kernel,
            "test.read.v1",
            "legacy-read",
            Some(expiry),
            now,
        );
        submit_and_settle(
            &mut kernel,
            "test.once.v1",
            "legacy-once",
            Some(expiry),
            now,
        );
    }

    // Simulate a pre-Bug-#12 store: intent_keys exists with meta marker set, but lacks
    // the `effect_class` column and `intent_keys_expires_at` index.
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE intent_keys_old (
                scope TEXT NOT NULL,
                key TEXT NOT NULL,
                operation TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                expires_at TEXT,
                PRIMARY KEY (scope, key)
            ) STRICT;
            INSERT INTO intent_keys_old SELECT scope, key, operation, payload_digest, expires_at FROM intent_keys;
            DROP TABLE intent_keys;
            ALTER TABLE intent_keys_old RENAME TO intent_keys;
            CREATE INDEX intent_keys_operation ON intent_keys (operation);",
        )
        .unwrap();
    }

    // Reopen must add effect_class, backfill from entries, and create partial index.
    let mut kernel = open(&path, now + SignedDuration::from_secs(10), 64);
    {
        let conn = Connection::open(&path).unwrap();
        let read_class: String = conn
            .query_row(
                "SELECT effect_class FROM intent_keys WHERE key = 'legacy-read'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let once_class: String = conn
            .query_row(
                "SELECT effect_class FROM intent_keys WHERE key = 'legacy-once'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(read_class, EffectClass::RepeatableRead.as_str());
        assert_eq!(once_class, EffectClass::NonReplayable.as_str());
    }

    // Compaction after upgrade prunes legacy-read and retains legacy-once.
    for step_s in [700, 710, 720] {
        let _ = kernel
            .step(now + SignedDuration::from_secs(step_s))
            .unwrap();
    }
    let conn = Connection::open(&path).unwrap();
    assert_eq!(count_key(&conn, "legacy-read"), 0);
    assert_eq!(count_key(&conn, "legacy-once"), 1);
}

#[test]
fn reopen_does_not_resurrect_pruned_intent_keys_and_preserves_surviving_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let expiry = now + SignedDuration::from_secs(60);
    let far_future = now + SignedDuration::from_hours(24);
    let after = now + SignedDuration::from_secs(720);

    let (write_op, future_op, once_op) = {
        let mut kernel = open(&path, now, 64);
        let write_op =
            submit_and_settle(&mut kernel, "test.write.v1", "k-write", Some(expiry), now);
        let future_op = submit_and_settle(
            &mut kernel,
            "test.write.v1",
            "k-future",
            Some(far_future),
            now,
        );
        let once_op = submit_and_settle(&mut kernel, "test.once.v1", "k-once", Some(expiry), now);
        for step_s in [700, 710, 720] {
            let _ = kernel
                .step(now + SignedDuration::from_secs(step_s))
                .unwrap();
        }
        let conn = Connection::open(&path).unwrap();
        assert_eq!(count_key(&conn, "k-write"), 0);
        assert_eq!(count_key(&conn, "k-future"), 1);
        assert_eq!(count_key(&conn, "k-once"), 1);
        (write_op, future_op, once_op)
    };

    // Reopen on the same DB while the pruned settled op is still within settled_limit.
    let mut kernel = open(&path, after, 64);
    let scope = Scope::root(principal());
    assert!(
        kernel.core.records.contains_key(&write_op),
        "pruned op remains resident after reopen"
    );
    assert!(
        kernel
            .core
            .records
            .key(&scope, &IntentKey::new("k-write").unwrap())
            .is_none(),
        "reopen must not resurrect pruned key in memory"
    );
    assert_eq!(
        kernel
            .core
            .records
            .key(&scope, &IntentKey::new("k-future").unwrap()),
        Some(future_op)
    );
    assert_eq!(
        kernel
            .core
            .records
            .key(&scope, &IntentKey::new("k-once").unwrap()),
        Some(once_op)
    );

    // Resubmitting the pruned key with a fresh expiry admits a brand new Operation.
    let retry = kernel
        .submit(
            make_intent("test.write.v1", "k-write", Some(far_future)),
            after,
        )
        .unwrap();
    assert!(matches!(retry, Submitted::Accepted { operation, .. } if operation != write_op));

    // Unexpired key still deduplicates to the existing Operation.
    let dup = kernel
        .submit(
            make_intent("test.write.v1", "k-future", Some(far_future)),
            after,
        )
        .unwrap();
    assert!(matches!(dup, Submitted::Existing { operation, .. } if operation == future_op));

    // Expired non_replayable key still refuses with SW_INTENT_EXPIRED.
    let err = kernel
        .submit(make_intent("test.once.v1", "k-once", Some(expiry)), after)
        .unwrap_err();
    match err {
        crate::KernelError::Refused(r) => {
            assert_eq!(r.code, Code::OutcomeUnknown);
            assert_eq!(r.reason, reason::SW_INTENT_EXPIRED);
        }
        other => panic!("expected SW_INTENT_EXPIRED, got {other:?}"),
    }
}

#[test]
fn reopen_backfills_null_effect_class_rows_even_when_column_and_index_exist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
    let expiry = now + SignedDuration::from_secs(60);

    {
        let mut kernel = open(&path, now, 64);
        submit_and_settle(&mut kernel, "test.read.v1", "rb-read", Some(expiry), now);
        submit_and_settle(&mut kernel, "test.once.v1", "rb-once", Some(expiry), now);
    }

    // Simulate a downgrade writing rows with NULL effect_class into an already-upgraded table.
    {
        let conn = Connection::open(&path).unwrap();
        let changed = conn
            .execute(
                "UPDATE intent_keys SET effect_class = NULL WHERE key IN ('rb-read', 'rb-once')",
                [],
            )
            .unwrap();
        assert_eq!(changed, 2);
    }

    let mut kernel = open(&path, now + SignedDuration::from_secs(10), 64);
    {
        let conn = Connection::open(&path).unwrap();
        let read_class: String = conn
            .query_row(
                "SELECT effect_class FROM intent_keys WHERE key = 'rb-read'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let once_class: String = conn
            .query_row(
                "SELECT effect_class FROM intent_keys WHERE key = 'rb-once'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(read_class, EffectClass::RepeatableRead.as_str());
        assert_eq!(once_class, EffectClass::NonReplayable.as_str());
    }

    for step_s in [700, 710, 720] {
        let _ = kernel
            .step(now + SignedDuration::from_secs(step_s))
            .unwrap();
    }
    let conn = Connection::open(&path).unwrap();
    assert_eq!(count_key(&conn, "rb-read"), 0);
    assert_eq!(count_key(&conn, "rb-once"), 1);
}
