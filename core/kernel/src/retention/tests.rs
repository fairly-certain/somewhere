use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use rusqlite::Connection;
use serde_json::json;

use crate::EffectError;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::entry::{Body, EntryKind};
use crate::error::{Code, KernelError};
use crate::id::{OperationId, RngIds};
use crate::intent::{Intent, OperationIntent, Scope};
use crate::kernel::{Kernel, KernelConfig, Submitted, ViewRequest};
use crate::operation::fold;
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, RegistryBuilder};
use crate::retention::{DEFAULT_SETTLED_WINDOW, INTENT_KEYS_TABLE};
use crate::schema::SchemaDoc;

const TEST_CAP: &str = "test.write.v1";

struct NoopExecute;

impl Execute for NoopExecute {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "fake".into(),
                native: json!({}),
                output: Default::default(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn test_policy() -> Policy {
    let allow = Layer::parse(
        "user",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-test, when: {action: 'test.*'}, effect: allow}\n",
    )
    .unwrap();
    Policy {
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
    }
}

fn test_registry() -> crate::registry::Registry {
    let mut builder = RegistryBuilder::new(1);
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new(TEST_CAP).unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(NoopExecute)),
            "fake",
        ))
        .unwrap();
    builder.build().unwrap()
}

fn open(path: &Path, seed: u64, now: Timestamp) -> Kernel {
    let (kernel, _) = Kernel::open(
        path,
        test_registry(),
        test_policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(seed)),
        now,
    )
    .unwrap();
    kernel
}

fn person() -> Principal {
    Principal::Person("alice@workstation".into())
}

fn intent(key: &str, value: u64, expires: Option<Timestamp>) -> Intent {
    Intent {
        principal: person(),
        delegation: None,
        key: IntentKey::new(key).unwrap(),
        capability: CapabilityName::new(TEST_CAP).unwrap(),
        arguments: json!({"value": value}),
        parent: None,
        expires,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn submit_and_settle(kernel: &mut Kernel, key: &str, value: u64, now: Timestamp) -> OperationId {
    let submitted = kernel.submit(intent(key, value, None), now).unwrap();
    let op = submitted.operation();
    let step = kernel.step(now).unwrap();
    let req = step
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == op)
        .expect("effect started");
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "fake".into(),
                    native: json!({"value": value}),
                    output: serde_json::Map::from_iter([("value".into(), json!(value))]),
                    summary: format!("wrote {value}"),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
    assert!(
        kernel.operation(op).unwrap().settled(),
        "operation {op} settled"
    );
    op
}

fn settled_records_in_memory(kernel: &Kernel) -> usize {
    kernel.core.records.values().filter(|r| r.settled()).count()
}

fn settled_journals_in_memory(kernel: &Kernel) -> usize {
    kernel
        .core
        .records
        .journals_map()
        .keys()
        .filter(|id| kernel.core.records.get(id).is_some_and(|r| r.settled()))
        .count()
}

#[test]
fn settled_journals_drop_immediately_while_reads_serve_full_entries_from_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-11-26T04:00:00Z".parse().unwrap();
    let mut kernel = open(&path, 1, now);

    let op = submit_and_settle(&mut kernel, "job-1", 42, now);

    // 2a: settled journal vector is dropped from RAM immediately upon settling.
    assert!(
        !kernel.core.records.has_journal(&op),
        "settled operation journal must not stay in core.records"
    );

    // Kernel::journal still transparently serves the full entry sequence from SQLite.
    let from_kernel = kernel.journal(op).to_vec();
    let from_store: Vec<_> = kernel
        .reader()
        .unwrap()
        .operation(op)
        .unwrap()
        .into_iter()
        .map(|l| l.entry.unwrap())
        .collect();
    assert_eq!(from_kernel, from_store);
    assert_eq!(
        from_kernel.iter().map(|e| e.kind()).collect::<Vec<_>>(),
        [
            EntryKind::Accepted,
            EntryKind::Intent,
            EntryKind::EffectBegun,
            EntryKind::Receipt,
            EntryKind::Result,
            EntryKind::Published,
            EntryKind::Settled,
        ]
    );
    // Incremental fold matches full fold of the persisted journal.
    assert_eq!(kernel.operation(op).unwrap(), &fold(&from_store).unwrap());

    // Export, operation View and resume View still work transparently.
    let tree = kernel.export(op).unwrap();
    assert_eq!(tree.entries, from_store);
    let op_view = kernel
        .view(
            ViewRequest {
                view: "operation".into(),
                operation: Some(op),
                ..ViewRequest::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(op_view.rows.len(), 1);
    assert_eq!(op_view.rows[0]["id"], json!(op.to_string()));

    // Post-settlement note delivery still works and deduplicates via SQLite journal fallback.
    let note_key = IntentKey::new("note-1").unwrap();
    let delivered = kernel
        .deliver(
            op,
            OperationIntent::Note {
                key: note_key.clone(),
                text: "checked".into(),
                revision: 0,
            },
            &person(),
            now,
        )
        .unwrap();
    assert_eq!(delivered, Submitted::Delivered { operation: op });
    assert!(
        !kernel.core.records.has_journal(&op),
        "post-settlement note must not pin journal in RAM"
    );
    assert_eq!(kernel.journal(op).len(), from_store.len() + 1);
    assert!(matches!(
        kernel.journal(op).last().map(|e| &e.body),
        Some(Body::Note(_))
    ));
    let retry_note = kernel
        .deliver(
            op,
            OperationIntent::Note {
                key: note_key,
                text: "checked".into(),
                revision: 0,
            },
            &person(),
            now,
        )
        .unwrap();
    assert_eq!(retry_note, Submitted::Existing { operation: op });
}

#[test]
fn bounded_settled_window_evicts_records_and_keys_while_preserving_idempotency_conflict_and_reads()
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-11-26T04:00:00Z".parse().unwrap();
    let mut kernel = open(&path, 2, now);
    kernel.core.retention.settled_limit = 4;

    // Keep one active (unsettled) Operation in flight: it must NEVER be evicted.
    let active = kernel
        .submit(intent("active-op", 999, None), now)
        .unwrap()
        .operation();
    let _ = kernel.step(now).unwrap();

    // Settle 12 Operations (3x the settled window).
    let mut settled_ops = Vec::new();
    for i in 0..12u64 {
        let op = submit_and_settle(&mut kernel, &format!("settled-{i}"), i, now);
        settled_ops.push(op);
    }

    assert_eq!(settled_journals_in_memory(&kernel), 0);
    assert!(
        kernel.core.records.has_journal(&active),
        "active operation keeps its journal in RAM"
    );
    assert!(
        kernel.core.records.contains_key(&active),
        "active operation is never evicted"
    );
    assert_eq!(settled_records_in_memory(&kernel), 4);
    // In-memory keys are bounded to active ops (+ lifetime) + settled window.
    assert!(
        kernel.core.records.keys_len() <= 4 + 2,
        "in-memory keys grew unboundedly: {}",
        kernel.core.records.keys_len()
    );

    let oldest = settled_ops[0];
    let oldest_scope = Scope::root(person());
    let oldest_key = IntentKey::new("settled-0").unwrap();
    assert!(
        !kernel.core.records.contains_key(&oldest),
        "oldest settled op must be evicted from core.records"
    );
    assert!(
        kernel
            .core
            .records
            .key(&oldest_scope, &oldest_key)
            .is_none(),
        "oldest settled op key must be evicted from core.records.keys"
    );

    // Late retry of evicted op with SAME payload -> idempotent Existing.
    let retry = kernel.submit(intent("settled-0", 0, None), now).unwrap();
    assert_eq!(retry, Submitted::Existing { operation: oldest });

    // Late retry of evicted op with DIFFERENT payload -> IntentConflict refusal.
    let conflict = kernel
        .submit(intent("settled-0", 12345, None), now)
        .unwrap_err();
    match conflict {
        KernelError::Refused(refusal) => {
            assert_eq!(refusal.code, Code::IntentConflict);
            assert_eq!(refusal.reason, reason::SW_INTENT_PAYLOAD_MISMATCH);
        }
        other => panic!("expected IntentConflict refusal, got {other:?}"),
    }

    // Reading the evicted op's record, journal, key lookup, operation View and export all work.
    assert_eq!(kernel.by_key(&oldest_scope, &oldest_key), Some(oldest));
    let record = kernel.operation(oldest).expect("reconstructed from SQLite");
    assert_eq!(record.id, oldest);
    assert!(record.settled());
    assert_eq!(record.arguments, json!({"value": 0}));
    assert_eq!(kernel.journal(oldest).len(), 7);
    let view = kernel
        .view(
            ViewRequest {
                view: "operation".into(),
                operation: Some(oldest),
                ..ViewRequest::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(view.rows[0]["id"], json!(oldest.to_string()));
    let exported = kernel.export(oldest).unwrap();
    assert_eq!(exported.root().unwrap().id, oldest);
    assert_eq!(exported.entries.len(), 7);

    // Reopen the store: startup replay preserves bounded memory and SQLite idempotency.
    drop(kernel);
    let later = now + SignedDuration::from_mins(1);
    let mut reopened = open(&path, 3, later);
    // All 12 settled ops fit in default 1024, so verify journals are dropped on startup too.
    assert_eq!(settled_journals_in_memory(&reopened), 0);
    assert!(reopened.core.records.contains_key(&active));
    // Shrink window and confirm startup eviction behavior directly via replay.
    reopened.core.retention.settled_limit = 4;
    reopened.core.retire_settled();
    assert_eq!(settled_records_in_memory(&reopened), 4);
    assert_eq!(
        reopened
            .submit(intent("settled-0", 0, None), later)
            .unwrap(),
        Submitted::Existing { operation: oldest }
    );
    let conflict_after_restart = reopened
        .submit(intent("settled-0", 777, None), later)
        .unwrap_err();
    assert!(matches!(
        conflict_after_restart,
        KernelError::Refused(r)
            if r.code == Code::IntentConflict && r.reason == reason::SW_INTENT_PAYLOAD_MISMATCH
    ));
}

#[test]
fn expired_evicted_intent_returns_expired_refusal_from_sqlite_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-11-26T04:00:00Z".parse().unwrap();
    let expires = now + SignedDuration::from_secs(60);
    let mut kernel = open(&path, 4, now);
    kernel.core.retention.settled_limit = 2;

    let first = kernel
        .submit(intent("expiring-0", 1, Some(expires)), now)
        .unwrap()
        .operation();
    let step = kernel.step(now).unwrap();
    let req = step
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == first)
        .unwrap();
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "fake".into(),
                    native: json!({}),
                    output: Default::default(),
                    summary: "done".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();

    // Evict `first` past the window.
    for i in 1..=5u64 {
        submit_and_settle(&mut kernel, &format!("filler-{i}"), i, now);
    }
    assert!(!kernel.core.records.contains_key(&first));

    // Retry after expiry must return OutcomeUnknown / SW_INTENT_EXPIRED.
    let past = expires + SignedDuration::from_secs(1);
    let err = kernel
        .submit(intent("expiring-0", 1, Some(expires)), past)
        .unwrap_err();
    match err {
        KernelError::Refused(refusal) => {
            assert_eq!(refusal.code, Code::OutcomeUnknown);
            assert_eq!(refusal.reason, reason::SW_INTENT_EXPIRED);
        }
        other => panic!("expected SW_INTENT_EXPIRED, got {other:?}"),
    }
}

#[test]
fn existing_store_without_intent_keys_backfills_on_open_and_preserves_idempotency() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-11-26T04:00:00Z".parse().unwrap();
    let first = {
        let mut kernel = open(&path, 5, now);
        let op = submit_and_settle(&mut kernel, "legacy-key", 7, now);
        submit_and_settle(&mut kernel, "legacy-key-2", 8, now);
        op
    };

    // Simulate a pre-F202 store on disk: drop intent_keys and its meta registration.
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "DROP TABLE {INTENT_KEYS_TABLE}; DELETE FROM meta WHERE key = 'auxiliary:{INTENT_KEYS_TABLE}';"
        ))
        .unwrap();
    }

    // Reopening must succeed without setting the store aside, backfill intent_keys, and keep
    // idempotency even after evicting the legacy operation from RAM.
    let later = now + SignedDuration::from_mins(1);
    let mut kernel = open(&path, 6, later);
    kernel.core.retention.settled_limit = 1;
    kernel.core.retire_settled();
    assert!(!kernel.core.records.contains_key(&first));

    let retry = kernel.submit(intent("legacy-key", 7, None), later).unwrap();
    assert_eq!(retry, Submitted::Existing { operation: first });
    let conflict = kernel
        .submit(intent("legacy-key", 99, None), later)
        .unwrap_err();
    assert!(matches!(
        conflict,
        KernelError::Refused(r)
            if r.code == Code::IntentConflict && r.reason == reason::SW_INTENT_PAYLOAD_MISMATCH
    ));
}

#[test]
fn default_1024_window_bounds_memory_past_1024_settled_operations_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-11-26T04:00:00Z".parse().unwrap();
    let total = DEFAULT_SETTLED_WINDOW + 36;
    let mut kernel = open(&path, 7, now);
    assert_eq!(kernel.core.retention.settled_limit, DEFAULT_SETTLED_WINDOW);

    // Batch-submit and settle `total` operations through the real submit/step/effect_done path
    // in waves of 64 so even full-fsync SQLite finishes quickly.
    let mut ops = Vec::with_capacity(total);
    let wave_size = 64usize;
    let mut idx = 0usize;
    while idx < total {
        let end = (idx + wave_size).min(total);
        for i in idx..end {
            let op = kernel
                .submit(intent(&format!("bulk-{i}"), i as u64, None), now)
                .unwrap()
                .operation();
            ops.push(op);
        }
        let step = kernel.step(now).unwrap();
        for req in step.effects {
            let op = req.attempt.operation;
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "fake".into(),
                            native: json!({"op": op.to_string()}),
                            output: Default::default(),
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    now,
                )
                .unwrap();
        }
        idx = end;
    }

    assert_eq!(settled_journals_in_memory(&kernel), 0);
    assert_eq!(settled_records_in_memory(&kernel), DEFAULT_SETTLED_WINDOW);
    assert!(
        kernel.core.records.keys_len() <= DEFAULT_SETTLED_WINDOW + 2,
        "in-memory keys exceeded window: {}",
        kernel.core.records.keys_len()
    );

    let first = ops[0];
    let last = *ops.last().unwrap();
    assert!(!kernel.core.records.contains_key(&first));
    assert!(kernel.core.records.contains_key(&last));

    // Late retry of op #0 deduplicates and detects payload conflicts via SQLite fallback.
    assert_eq!(
        kernel.submit(intent("bulk-0", 0, None), now).unwrap(),
        Submitted::Existing { operation: first }
    );
    assert!(matches!(
        kernel.submit(intent("bulk-0", 999_999, None), now),
        Err(KernelError::Refused(r))
            if r.code == Code::IntentConflict && r.reason == reason::SW_INTENT_PAYLOAD_MISMATCH
    ));
    assert_eq!(kernel.operation(first).unwrap().id, first);
    assert_eq!(kernel.journal(first).len(), 7);

    // Reopen the store: startup replay bounds settled records to DEFAULT_SETTLED_WINDOW too.
    drop(kernel);
    let later = now + SignedDuration::from_mins(2);
    let mut reopened = open(&path, 8, later);
    assert_eq!(settled_journals_in_memory(&reopened), 0);
    assert_eq!(
        settled_records_in_memory(&reopened),
        DEFAULT_SETTLED_WINDOW,
        "startup replay must respect the 1,024 settled window"
    );
    assert!(!reopened.core.records.contains_key(&first));
    assert_eq!(
        reopened.submit(intent("bulk-0", 0, None), later).unwrap(),
        Submitted::Existing { operation: first }
    );
    assert!(matches!(
        reopened.submit(intent("bulk-0", 999_999, None), later),
        Err(KernelError::Refused(r))
            if r.code == Code::IntentConflict && r.reason == reason::SW_INTENT_PAYLOAD_MISMATCH
    ));
    assert_eq!(reopened.operation(first).unwrap().id, first);
    assert_eq!(reopened.journal(first).len(), 7);
}

#[test]
fn dropping_kernel_closes_cached_retention_reader_before_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("close-reader.db");
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().unwrap();

    let mut kernel = open(&path, 4, now);
    let op = match kernel.submit(intent("warm-reader", 1, None), now).unwrap() {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected {other:?}"),
    };
    let step = kernel.step(now).unwrap();
    let attempt = step.effects[0].attempt;
    kernel
        .effect_done(
            EffectDone {
                attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "fake".into(),
                    native: json!({}),
                    output: Default::default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
    // Force the retention reader connection open via a settled journal lookup.
    assert!(!kernel.journal(op).is_empty());
    assert!(
        kernel.core.retention.has_open_reader(),
        "cached reader should be open after fallback lookup"
    );
    // Explicitly verify close_reader() clears it (and Kernel drops `core` before `store`).
    kernel.core.retention.close_reader();
    assert!(!kernel.core.retention.has_open_reader());

    // Re-warm and drop Kernel directly, then immediately reopen the store cleanly.
    assert!(!kernel.journal(op).is_empty());
    assert!(kernel.core.retention.has_open_reader());
    drop(kernel);

    let later = now + SignedDuration::from_secs(5);
    let reopened = open(&path, 4, later);
    assert_eq!(reopened.operation(op).unwrap().id, op);
}

#[test]
fn the_newest_first_window_is_a_bounded_primary_key_search() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.db");
    drop(open(&path, 1, Timestamp::UNIX_EPOCH));
    let conn = Connection::open(&path).unwrap();
    let plan: Vec<String> = conn
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {}",
            crate::retention::keys::ENTRY_WINDOW_BEFORE_SEQ
        ))
        .unwrap()
        .query_map((0_i64, i64::MAX, 1_024_i64), |row| row.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        plan,
        ["SEARCH entries USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)"]
    );
}
