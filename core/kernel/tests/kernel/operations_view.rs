//! Integration tests for the built-in `operations` View:
//! 1. Durable SQLite backlog query past the 1,024-record `Core::records` F202 eviction window,
//!    with `after_seq`, `states`, and `limit` arguments.
//! 2. O(1) in-memory fast path using `Operation.last_seq` with zero SQLite reloads when polling
//!    at or past `evicted_max_seq`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectDone, EffectError,
    EffectFuture, EffectOutcome, Execute, Intent, IntentKey, Kernel, KernelConfig, OperationId,
    Principal, Receipt, RegistryBuilder, RngIds, SchemaDoc, Submitted, ViewRequest, reason,
};

#[derive(Debug)]
struct StaticHandler;

impl Execute for StaticHandler {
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

fn allow_all_policy() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn any_schema() -> SchemaDoc {
    SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema")
}

pub(crate) fn open_kernel(path: &std::path::Path, now: Timestamp) -> Kernel {
    let mut builder = RegistryBuilder::new(1);
    for cap in ["work.ok.v1", "work.fail.v1"] {
        builder
            .register(CapabilityDecl::new(
                CapabilityName::new(cap).expect("cap"),
                any_schema(),
                any_schema(),
                Effect::IdempotentWrite(Arc::new(StaticHandler)),
                "test",
            ))
            .expect("register");
    }
    let registry = builder.build().expect("registry");
    let (kernel, _) = Kernel::open(
        path,
        registry,
        allow_all_policy(),
        KernelConfig::default(),
        Box::new(RngIds::from_system()),
        now,
    )
    .expect("open kernel");
    kernel
}

pub(crate) fn submit_one(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    fail: bool,
    now: Timestamp,
) -> OperationId {
    let operation = accept_one(kernel, cap, key, now);
    let req = kernel
        .step(now)
        .expect("step")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == operation)
        .expect("effect req");
    let outcome = if fail {
        EffectOutcome::Ran(Err(EffectError::new(
            Code::Failed,
            reason::SW_EFFECT_FAILED,
            format!("simulated failure for {key}"),
        )))
    } else {
        EffectOutcome::Ran(Ok(Receipt {
            provider: "test".into(),
            native: json!({}),
            output: Map::new(),
            summary: format!("succeeded {key}"),
            resource_generation: None,
        }))
    };
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome,
            },
            now,
        )
        .expect("effect_done");
    operation
}

/// Submits an Operation and leaves it accepted.
pub(crate) fn accept_one(kernel: &mut Kernel, cap: &str, key: &str, now: Timestamp) -> OperationId {
    let Submitted::Accepted { operation, .. } = kernel
        .submit(
            Intent {
                principal: Principal::Person("example@mac".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).expect("key"),
                capability: CapabilityName::new(cap).expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            now,
        )
        .expect("submit")
    else {
        panic!("expected Accepted for {key}");
    };
    operation
}

#[test]
fn operations_view_reconstructs_evicted_failure_from_sqlite_and_fast_paths_tail_polls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let mut kernel = open_kernel(&db_path, now);

    // 1. Settle 1,100 Operations with an early failed Operation at #5 so #5 is evicted
    //    past the 1,024-record `Core::records` in-memory retention window.
    let mut failed_op = None;
    let mut last_op = None;
    for i in 1..=1_100usize {
        let is_fail = i == 5;
        let cap = if is_fail {
            "work.fail.v1"
        } else {
            "work.ok.v1"
        };
        let op = submit_one(&mut kernel, cap, &format!("op-{i}"), is_fail, now);
        if is_fail {
            failed_op = Some(op);
        }
        last_op = Some(op);
    }
    let failed_op = failed_op.expect("failed op #5");
    let last_op = last_op.expect("last op");
    assert!(
        kernel.settled_in_memory() <= 1_024,
        "retention window must cap in-memory settled records at 1,024, got {}",
        kernel.settled_in_memory()
    );

    // 2. Durable backlog path: `after_seq=0` with `states=failed,faulted,outcome_unknown`
    //    and `limit=64` MUST reconstruct evicted Operation #5 from SQLite with its exact
    //    `seq`, `cursor`, `notes`, and `result.error`.
    let backlog = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), "0".into()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                    ("limit".into(), "64".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("durable backlog operations view");
    assert_eq!(backlog.rows.len(), 1, "expected exactly failed op #5");
    let row = &backlog.rows[0];
    assert_eq!(row["id"].as_str(), Some(failed_op.to_string().as_str()));
    let failed_seq = row["seq"].as_u64().expect("failed seq");
    assert!(failed_seq > 0, "failed seq must be positive");
    assert!(
        row["cursor"]
            .as_str()
            .is_some_and(|c| c.ends_with(&format!(":{failed_seq}"))),
        "cursor must end with :{failed_seq}, got {:?}",
        row["cursor"]
    );
    assert_eq!(row["notes"].as_u64(), Some(0));
    assert_eq!(row["state"].as_str(), Some("failed"));
    assert_eq!(
        row["result"]["error"]["reason"].as_str(),
        Some(reason::SW_EFFECT_FAILED.as_str())
    );
    assert!(
        row["result"]["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("simulated failure for op-5")),
        "unexpected error message: {:?}",
        row["result"]["error"]
    );

    // 3. O(1) fast path: polling at or past the latest seq across 1,024+ settled Operations
    //    returns 0 rows cleanly without needing SQLite.
    let latest_seq = kernel.operation(last_op).expect("last op").last_seq.get();
    let tail = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), latest_seq.to_string()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                    ("limit".into(), "64".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("tail poll");
    assert!(tail.rows.is_empty(), "tail poll must return 0 rows");

    // Polling right after `failed_seq` across 1,095 succeeded Operations also returns 0 failed rows.
    let after_failed = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), failed_seq.to_string()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("after_failed poll");
    assert!(
        after_failed.rows.is_empty(),
        "no failed operations exist after failed op #5"
    );

    // 4. `limit` caps the returned rows in ascending `(last_seq, op_id)` order.
    let limited = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), "0".into()),
                    ("limit".into(), "3".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("limited operations view");
    assert_eq!(limited.rows.len(), 3);
    let seqs: Vec<u64> = limited
        .rows
        .iter()
        .map(|r| r["seq"].as_u64().expect("seq"))
        .collect();
    assert!(seqs[0] < seqs[1] && seqs[1] < seqs[2], "must be ascending");

    // 5. Invalid `states` and `limit` arguments fail closed with SW_ARGUMENTS_INVALID.
    let bad_state = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([("states".into(), "failed,bogus".into())]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect_err("unknown state must be refused");
    assert_eq!(bad_state.reason, reason::SW_ARGUMENTS_INVALID);

    for bad_limit in ["0", "513", "nope"] {
        let err = kernel
            .view(
                ViewRequest {
                    view: "operations".into(),
                    arguments: BTreeMap::from([("limit".into(), bad_limit.into())]),
                    ..ViewRequest::default()
                },
                now,
            )
            .expect_err("invalid limit must be refused");
        assert_eq!(err.reason, reason::SW_ARGUMENTS_INVALID);
    }
}

#[test]
fn operations_view_pk_plan_excludes_prior_lifetime_and_steps_via_scan_seq() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");

    // 1. Settle 2,500 Operations with failures at #5 (evicted) and #1,800 (in-memory/near-tip),
    //    then drop the kernel WITHOUT a clean stop to simulate a crash!
    let (fail_5, fail_1800) = {
        let mut kernel = open_kernel(&db_path, now);
        let mut fail_5 = None;
        let mut fail_1800 = None;
        for i in 1..=2_500usize {
            let is_fail = i == 5 || i == 1_800;
            let cap = if is_fail {
                "work.fail.v1"
            } else {
                "work.ok.v1"
            };
            let op = submit_one(&mut kernel, cap, &format!("w9-op-{i}"), is_fail, now);
            if i == 5 {
                fail_5 = Some(op);
            } else if i == 1_800 {
                fail_1800 = Some(op);
            }
        }
        (fail_5.expect("fail #5"), fail_1800.expect("fail #1800"))
    };

    // 2. Assert SQLite EXPLAIN QUERY PLAN for the bounded durable window uses the primary key
    //    range search with ZERO full-table SCAN and ZERO TEMP B-TREE.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT seq, operation
                 FROM entries
                 WHERE seq > ?1
                 ORDER BY seq ASC
                 LIMIT ?2",
            )
            .expect("prepare explain");
        let details: Vec<String> = stmt
            .query_map((0i64, 1_024i64), |row| row.get::<_, String>(3))
            .expect("query explain")
            .map(|r| r.expect("explain row"))
            .collect();
        let plan = details.join(" | ");
        assert!(
            plan.contains("SEARCH entries USING INTEGER PRIMARY KEY"),
            "durable window query must use INTEGER PRIMARY KEY search, got: {plan}"
        );
        assert!(
            !plan.contains("SCAN"),
            "durable window query must not SCAN table or index, got: {plan}"
        );
        assert!(
            !plan.contains("TEMP B-TREE"),
            "durable window query must not use TEMP B-TREE, got: {plan}"
        );
    }

    // 3. Reopen kernel (unclean restart): prior epoch's `kernel.daemon.lifetime.v1` settles
    //    `failed` with `SW_PROCESS_LOSS`, and must NEVER appear in `operations` View!
    let kernel = open_kernel(&db_path, now);

    // Confirm a prior lifetime Operation really did settle `failed` in the log.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        let lifetime_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entries WHERE kind = 'accepted' AND body LIKE '%kernel.daemon.lifetime.v1%'",
                [],
                |row| row.get(0),
            )
            .expect("count lifetime");
        assert!(
            lifetime_count >= 2,
            "reopen must have recorded at least 2 daemon lifetime epochs, got {lifetime_count}"
        );
    }

    // 4. Step client-style from `after_seq = 0` using `page.arguments["scan_seq"]` while
    //    `page.arguments["has_more"] == true`.
    let mut after_seq = 0u64;
    let mut seen_failed = Vec::new();
    let mut steps = 0usize;
    loop {
        steps += 1;
        assert!(steps <= 64, "bounded window paging must converge quickly");
        let page = kernel
            .view(
                ViewRequest {
                    view: "operations".into(),
                    arguments: BTreeMap::from([
                        ("after_seq".into(), after_seq.to_string()),
                        ("states".into(), "failed,faulted,outcome_unknown".into()),
                        ("limit".into(), "64".into()),
                    ]),
                    ..ViewRequest::default()
                },
                now,
            )
            .expect("stepped operations view");
        for row in &page.rows {
            assert_ne!(
                row["capability"].as_str(),
                Some(sw_kernel::LIFETIME),
                "prior epoch lifetime Operation must be excluded from operations view"
            );
            seen_failed.push(row["id"].as_str().expect("id").to_owned());
        }
        let args = page
            .arguments
            .as_ref()
            .expect("operations view must return watermark arguments");
        let scan_seq = args["scan_seq"].as_u64().expect("scan_seq");
        let scan_cursor = args["scan_cursor"].as_str().expect("scan_cursor");
        let has_more = args["has_more"].as_bool().expect("has_more");
        assert!(
            scan_seq > after_seq,
            "scan_seq must strictly advance from {after_seq}, got {scan_seq}"
        );
        assert!(
            scan_cursor.ends_with(&format!(":{scan_seq}")),
            "scan_cursor must end with :{scan_seq}, got {scan_cursor}"
        );
        after_seq = scan_seq;
        if !has_more {
            break;
        }
    }

    assert_eq!(
        seen_failed,
        vec![fail_5.to_string(), fail_1800.to_string()],
        "stepped scan must find ONLY the two failed user Operations in ascending order"
    );

    // 5. Once `has_more == false`, `scan_seq == latest_seq >= evicted_max_seq`. Move `db_path`
    //    aside to prove 50 steady-state polls at `after_seq = scan_seq` take the O(1) in-memory
    //    fast path with ZERO SQLite opens!
    let moved_db = dir.path().join("store.db.hidden");
    std::fs::rename(&db_path, &moved_db).expect("hide db");
    for _ in 0..50 {
        let steady = kernel
            .view(
                ViewRequest {
                    view: "operations".into(),
                    arguments: BTreeMap::from([
                        ("after_seq".into(), after_seq.to_string()),
                        ("states".into(), "failed,faulted,outcome_unknown".into()),
                        ("limit".into(), "64".into()),
                    ]),
                    ..ViewRequest::default()
                },
                now,
            )
            .expect("steady-state poll must use O(1) in-memory fast path with zero SQLite reads");
        assert!(steady.rows.is_empty());
        let args = steady.arguments.as_ref().expect("args");
        assert_eq!(args["scan_seq"].as_u64(), Some(after_seq));
        assert_eq!(args["has_more"].as_bool(), Some(false));
    }
    std::fs::rename(&moved_db, &db_path).expect("restore db");
}

#[test]
fn operations_view_evicted_multi_window_op_and_all_three_query_plans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("store.db");
    let now: Timestamp = "2026-11-29T00:00:00Z".parse().expect("ts");
    let mut kernel = open_kernel(&db_path, now);

    // 1. Start `op_long` early (seq ~ 5), leaving its effect in flight across window 1.
    let Submitted::Accepted {
        operation: op_long, ..
    } = kernel
        .submit(
            Intent {
                principal: Principal::Person("example@mac".into()),
                delegation: None,
                parent: None,
                key: IntentKey::new("w10-op-long").expect("key"),
                capability: CapabilityName::new("work.fail.v1").expect("cap"),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            now,
        )
        .expect("submit op_long")
    else {
        panic!("expected Accepted for op_long");
    };
    let long_req = kernel
        .step(now)
        .expect("step op_long")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == op_long)
        .expect("op_long effect req");

    // 2. Settle 160 short Operations (> 1,024 entries so window 1 ends at seq 1,024 while
    //    `op_long` is still running, and its final settlement lands in window 2).
    for i in 1..=160usize {
        submit_one(
            &mut kernel,
            "work.ok.v1",
            &format!("w10-pre-{i}"),
            false,
            now,
        );
    }

    // 3. Add a note to `op_long` and settle it failed well past window 1 (`seq > 1,024`).
    let _ = kernel
        .deliver(
            op_long,
            sw_kernel::OperationIntent::Note {
                key: IntentKey::new("w10-op-long-note").expect("key"),
                text: "multi-window diagnostic note".into(),
                revision: 0,
            },
            &Principal::Person("example@mac".into()),
            now,
        )
        .expect("note op_long");
    kernel
        .effect_done(
            EffectDone {
                attempt: long_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::Failed,
                    reason::SW_EFFECT_FAILED,
                    "multi-window long op failure",
                ))),
            },
            now,
        )
        .expect("settle op_long failed");
    let op_long_final_seq = kernel
        .operation(op_long)
        .expect("op_long present before eviction")
        .last_seq
        .get();
    assert!(
        op_long_final_seq > 1_024 && op_long_final_seq <= 2_048,
        "op_long final seq must fall inside window 2 (1024..=2048), got {op_long_final_seq}"
    );

    // 4. Settle 1,100 more short Operations so `op_long` is evicted past the 1,024-record window.
    let mut last_op = None;
    for i in 1..=1_100usize {
        last_op = Some(submit_one(
            &mut kernel,
            "work.ok.v1",
            &format!("w10-post-{i}"),
            false,
            now,
        ));
    }
    assert!(
        kernel.settled_in_memory() <= 1_024,
        "retention window must cap resident settled records at 1,024"
    );
    let latest_seq = kernel
        .operation(last_op.expect("last_op"))
        .expect("last_op")
        .last_seq
        .get();

    // 5. Assert EXPLAIN QUERY PLAN on ALL THREE durable queries uses primary-key / covering-index
    //    SEARCH with zero SCAN and zero TEMP B-TREE.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open sqlite");
        let explain = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> String {
            let mut stmt = conn.prepare(sql).expect("prepare explain");
            stmt.query_map(params, |row| row.get::<_, String>(3))
                .expect("query explain")
                .map(|r| r.expect("explain row"))
                .collect::<Vec<_>>()
                .join(" | ")
        };

        let p1 = explain(
            "EXPLAIN QUERY PLAN
             SELECT seq, operation FROM entries WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
            &[&0i64, &1_024i64],
        );
        assert!(
            p1.contains("SEARCH entries USING INTEGER PRIMARY KEY")
                && !p1.contains("SCAN")
                && !p1.contains("TEMP B-TREE"),
            "window query plan regression: {p1}"
        );

        let op_str = op_long.to_string();
        let p2 = explain(
            "EXPLAIN QUERY PLAN
             SELECT seq FROM entries WHERE operation = ?1 ORDER BY seq DESC LIMIT 1",
            &[&op_str],
        );
        assert!(
            p2.contains("SEARCH entries USING COVERING INDEX entries_operation")
                && !p2.contains("SCAN")
                && !p2.contains("TEMP B-TREE"),
            "operation_last_seq query plan regression: {p2}"
        );

        let p3 = explain(
            "EXPLAIN QUERY PLAN
             SELECT seq, operation, kind, at, body FROM entries WHERE operation = ?1 ORDER BY seq",
            &[&op_str],
        );
        assert!(
            p3.contains("SEARCH entries USING INDEX entries_operation")
                && !p3.contains("SCAN")
                && !p3.contains("TEMP B-TREE"),
            "operation journal query plan regression: {p3}"
        );
    }

    // 6. Window 1 (`after_seq = 0`): `op_long` has entries at seq ~5, but its true `last_seq`
    //    is past window 1 (`op_long_final_seq > 1_024`), so `operation_last_seq_conn` skips
    //    folding it -> 0 rows emitted and `coverage[0].complete == false`!
    let w1 = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), "0".into()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                    ("limit".into(), "64".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("window 1");
    assert!(
        w1.rows.is_empty(),
        "window 1 must emit 0 rows for multi-window op_long settling in window 2, got {:?}",
        w1.rows
    );
    let w1_args = w1.arguments.as_ref().expect("w1 args");
    let w1_scan = w1_args["scan_seq"].as_u64().expect("w1 scan_seq");
    assert!(
        w1_scan < op_long_final_seq,
        "window 1 scan_seq ({w1_scan}) must stop before op_long_final_seq ({op_long_final_seq})"
    );
    assert_eq!(w1_args["has_more"].as_bool(), Some(true));
    assert!(
        !w1.coverage[0].complete,
        "window 1 coverage[0].complete must be false while has_more is true"
    );
    assert!(
        w1.coverage[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains(&format!("after_seq={w1_scan}"))),
        "window 1 coverage[0].detail must guide continuation, got {:?}",
        w1.coverage[0].detail
    );

    // 7. Window 2 (`after_seq = w1_scan`): emits `op_long` ONCE at its true final seq!
    let w2 = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), w1_scan.to_string()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                    ("limit".into(), "64".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("window 2");
    assert_eq!(
        w2.rows.len(),
        1,
        "window 2 must emit op_long once, got {:?}",
        w2.rows
    );
    assert_eq!(
        w2.rows[0]["id"].as_str(),
        Some(op_long.to_string().as_str())
    );
    assert_eq!(w2.rows[0]["seq"].as_u64(), Some(op_long_final_seq));
    assert_eq!(w2.rows[0]["notes"].as_u64(), Some(1));
    let mut after_seq = w2.arguments.as_ref().expect("w2 args")["scan_seq"]
        .as_u64()
        .expect("w2 scan_seq");
    assert_eq!(
        w2.arguments.as_ref().expect("w2 args")["has_more"],
        json!(true)
    );
    assert!(!w2.coverage[0].complete);

    // 8. Step remaining windows to tip: `op_long` must NEVER appear again, and final page has
    //    `has_more == false` and `coverage[0].complete == true`.
    let mut steps = 0usize;
    loop {
        steps += 1;
        assert!(steps <= 64, "stepped scan must converge");
        let page = kernel
            .view(
                ViewRequest {
                    view: "operations".into(),
                    arguments: BTreeMap::from([
                        ("after_seq".into(), after_seq.to_string()),
                        ("states".into(), "failed,faulted,outcome_unknown".into()),
                        ("limit".into(), "64".into()),
                    ]),
                    ..ViewRequest::default()
                },
                now,
            )
            .expect("stepped page");
        assert!(
            page.rows.is_empty(),
            "op_long must not duplicate in later windows, got {:?}",
            page.rows
        );
        let args = page.arguments.as_ref().expect("args");
        after_seq = args["scan_seq"].as_u64().expect("scan_seq");
        let has_more = args["has_more"].as_bool().expect("has_more");
        assert_eq!(page.coverage[0].complete, !has_more);
        if !has_more {
            break;
        }
    }
    assert!(after_seq >= latest_seq);

    // 9. Tip poll at `after_seq == latest_seq` hits O(1) zero-iteration fast path even with
    //    SQLite moved aside, returning `coverage[0].complete == true`.
    let moved_db = dir.path().join("store.db.hidden");
    std::fs::rename(&db_path, &moved_db).expect("hide db");
    let tip = kernel
        .view(
            ViewRequest {
                view: "operations".into(),
                arguments: BTreeMap::from([
                    ("after_seq".into(), latest_seq.to_string()),
                    ("states".into(), "failed,faulted,outcome_unknown".into()),
                    ("limit".into(), "64".into()),
                ]),
                ..ViewRequest::default()
            },
            now,
        )
        .expect("O(1) tip fast path must not touch SQLite");
    assert!(tip.rows.is_empty());
    assert_eq!(
        tip.arguments.as_ref().expect("tip args")["has_more"],
        json!(false)
    );
    assert!(tip.coverage[0].complete);
    std::fs::rename(&moved_db, &db_path).expect("restore db");
}
