//! Tests for epoch-free offline store reclamation (`sw_kernel::reclaim_store_offline`).

use jiff::SignedDuration;
use serde_json::{Map, json};

use super::artifacts_tests::{
    at_hours, base_time, insert_artifact, make_intent, open_kernel, open_kernel_with_recovery,
    run_and_settle, test_registry, test_views,
};
use super::{ArtifactRetention, OUTBOX_RETAIN_ROWS, reclaim_store_offline};
use crate::entry::{Body, NewEntry, ResultRecorded};
use crate::id::{DecisionId, EvidenceId, OperationId};
use crate::kernel::{Kernel, KernelConfig, ViewRequest};
use crate::principal::{CapabilityName, IntentKey};
use crate::state::{EffectClass, Retention, TerminalKind};

fn table_count(path: &std::path::Path, table: &str) -> i64 {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

pub(super) fn artifact_refs(path: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT ref FROM artifacts ORDER BY ref")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

pub(super) fn append_settled_synthetic(
    kernel: &mut Kernel,
    seed: u128,
    key: &str,
    cap: &str,
    effect: EffectClass,
    retention: Retention,
    extra: Vec<Body>,
) -> OperationId {
    let op = OperationId::from_parts(base_time(), seed);
    let mut entries = vec![
        NewEntry::new(
            op,
            base_time(),
            Body::Accepted(Box::new(crate::entry::Accepted {
                decision: DecisionId::from_parts(base_time(), seed),
                pinned: crate::generation::Generations::default(),
                principal: "alice@host".parse().unwrap(),
                delegation: None,
                key: IntentKey::new(key).unwrap(),
                capability: CapabilityName::new(cap).unwrap(),
                payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        )
        .unwrap(),
        NewEntry::new(
            op,
            base_time(),
            Body::Intent(crate::entry::IntentRecorded {
                effect,
                arguments: json!({}),
                parent: None,
                expires: None,
                leases: vec![],
                restart_limit: None,
                retention,
                background: false,
                schedule: None,
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            base_time(),
            Body::EffectBegun(crate::entry::EffectBegun {
                provider: "test".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
    ];
    for body in extra {
        entries.push(NewEntry::new(op, base_time(), body).unwrap());
    }
    entries.push(
        NewEntry::new(
            op,
            base_time(),
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        )
        .unwrap(),
    );
    kernel
        .store
        .full(|tx| kernel.core.writer.append(tx, &entries))
        .unwrap();
    op
}

fn view_request(view: &str) -> ViewRequest {
    ViewRequest {
        view: view.into(),
        operation: None,
        budget: crate::fold::Budget {
            rows: None,
            bytes: None,
        },
        offset: 0,
        principal: None,
        delegation: None,
        arguments: std::collections::BTreeMap::new(),
        context: Default::default(),
    }
}

#[test]
fn offline_reclaim_fails_on_missing_empty_unreadable_or_locked_store() {
    let dir = tempfile::tempdir().unwrap();

    // Missing store: fails cleanly and does NOT create the file.
    let missing = dir.path().join("missing.db");
    let err = reclaim_store_offline(
        &missing,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(100),
        ArtifactRetention::default(),
    )
    .unwrap_err();
    assert!(!missing.exists(), "missing store must not be created");
    assert_eq!(err.reason(), "SW_STORE_FAILED");

    // Empty file: fails cleanly without initializing tables.
    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, []).unwrap();
    let err = reclaim_store_offline(
        &empty,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(100),
        ArtifactRetention::default(),
    )
    .unwrap_err();
    assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);
    assert_eq!(err.reason(), "SW_STORE_FAILED");

    // Unreadable file: fails cleanly and does NOT rename aside.
    let corrupt = dir.path().join("corrupt.db");
    std::fs::write(&corrupt, b"not a sqlite database").unwrap();
    let err = reclaim_store_offline(
        &corrupt,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(100),
        ArtifactRetention::default(),
    )
    .unwrap_err();
    assert!(corrupt.exists(), "unreadable store must not be renamed");
    assert_eq!(err.reason(), "SW_STORE_FAILED");

    // Locked store: fails loudly with SW_STORE_LOCKED.
    let locked = dir.path().join("locked.db");
    let _kernel = open_kernel(&locked, KernelConfig::default(), base_time());
    let err = reclaim_store_offline(
        &locked,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(100),
        ArtifactRetention::default(),
    )
    .unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_LOCKED");
}

#[test]
fn offline_reclaim_protects_live_and_lineage_prunes_and_migrates_without_new_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-offline.db");
    let mut protected = Vec::new();
    let ev_ws;
    let op_open;
    let view_before;

    {
        let mut kernel = open_kernel(
            &path,
            KernelConfig {
                views: test_views(),
                ..KernelConfig::default()
            },
            base_time(),
        );

        // 1. Crashed-in-flight / unsettled operation.
        op_open = kernel
            .submit(make_intent("work.task.run.v1", "crashed"), base_time())
            .unwrap()
            .operation();
        let _ = kernel.step(base_time()).unwrap();
        let ev_open = EvidenceId::from_parts(base_time(), 101);
        insert_artifact(&mut kernel, ev_open, op_open, base_time(), 16 * 1024, None);
        protected.push(ev_open);

        // 2. LatestOnly operation.
        let op_latest = run_and_settle(
            &mut kernel,
            "work.poll.latest.v1",
            "latest",
            Map::new(),
            base_time(),
        );
        let ev_latest = EvidenceId::from_parts(base_time(), 102);
        insert_artifact(
            &mut kernel,
            ev_latest,
            op_latest,
            base_time(),
            16 * 1024,
            None,
        );
        protected.push(ev_latest);

        // 3. F33 derived_from lineage artifact on a settled Full op.
        let op_lineage = run_and_settle(
            &mut kernel,
            "work.task.run.v1",
            "lineage",
            Map::new(),
            base_time(),
        );
        let ev_lineage = EvidenceId::from_parts(base_time(), 103);
        let derived = format!(
            r#"{{"instance":"gitlab","object":"mr/9","access":"sha256:{:064x}"}}"#,
            9
        );
        insert_artifact(
            &mut kernel,
            ev_lineage,
            op_lineage,
            base_time(),
            16 * 1024,
            Some(&derived),
        );
        protected.push(ev_lineage);

        // 4. View-feeding artifact (primary + update).
        let op_view = run_and_settle(
            &mut kernel,
            "view.primary.read.v1",
            "view-pri",
            Map::from_iter([("items".into(), json!([{"id": "v1", "n": 42}]))]),
            base_time(),
        );
        let ev_view = EvidenceId::from_parts(base_time(), 104);
        insert_artifact(&mut kernel, ev_view, op_view, base_time(), 16 * 1024, None);
        protected.push(ev_view);
        view_before = kernel.view(view_request("items"), base_time()).unwrap();

        // 5. Workspace committed step snapshot (valid JSON body so `retained()` decodes it).
        ev_ws = EvidenceId::from_parts(base_time(), 105);
        let op_ws = OperationId::from_parts(base_time(), 9105);
        let ws_body = format!(r#"{{"snap":"{}"}}"#, "x".repeat(16 * 1024));
        let ws_digest = sw_digest::digest::<sw_digest::Payload>(&ws_body).unwrap();
        let owner = kernel.daemon().0.to_string();
        kernel
            .store
            .full(|tx| {
                tx.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                     VALUES (?1, ?2, ?3, 'application/json', ?4, ?5, ?6, ?7, NULL)",
                    rusqlite::params![
                        ev_ws.to_string(),
                        op_ws.to_string(),
                        ws_digest.to_string(),
                        i64::try_from(ws_body.len()).unwrap(),
                        ws_body.as_bytes(),
                        base_time().to_string(),
                        owner,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        append_settled_synthetic(
            &mut kernel,
            9105,
            "ws-step",
            "work.workspace.step.v1",
            EffectClass::IdempotentWrite,
            Retention::Full,
            vec![
                Body::Admitted(crate::entry::Admitted::Step {
                    key: "s1".into(),
                    workspace: "ws-main".into(),
                    generation: 1,
                    touched: vec!["lib.rs".into()],
                    touched_count: 1,
                    snapshot: Some(crate::workspace::SnapshotRef {
                        reference: ev_ws,
                        operation: op_ws,
                        content: ws_digest,
                    }),
                }),
                Body::Result(ResultRecorded {
                    state: TerminalKind::Succeeded,
                    summary: "stepped".into(),
                    artifacts: vec![],
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output: Map::new(),
                }),
            ],
        );
        protected.push(ev_ws);

        // 6. Prunable expired settled Full artifacts (12 x 128 KiB to prove file shrink).
        let op_big = run_and_settle(
            &mut kernel,
            "work.task.run.v1",
            "big",
            Map::new(),
            base_time(),
        );
        for i in 0..12u128 {
            let ev = EvidenceId::from_parts(base_time(), 200 + i);
            insert_artifact(&mut kernel, ev, op_big, base_time(), 128 * 1024, None);
        }

        // Seed excess outbox rows (> OUTBOX_RETAIN_ROWS) with real Note entries on op_big.
        let notes: Vec<NewEntry> = (0..(OUTBOX_RETAIN_ROWS + 50))
            .map(|i| {
                NewEntry::new(
                    op_big,
                    base_time(),
                    Body::Note(crate::entry::Note {
                        by: "alice@host".parse().unwrap(),
                        text: format!("note-{i}"),
                        key: None,
                        revision: None,
                    }),
                )
                .unwrap()
            })
            .collect();
        kernel
            .store
            .full(|tx| kernel.core.writer.append(tx, &notes))
            .unwrap();
    }

    // Convert to legacy auto_vacuum = 0 before running offline reclaim.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")
            .unwrap();
    }
    let epochs_before = table_count(&path, "epochs");
    let entries_before = table_count(&path, "entries");
    let outbox_before = table_count(&path, "outbox");
    assert!(outbox_before > i64::try_from(OUTBOX_RETAIN_ROWS).unwrap());

    let disk_before = {
        let wal = {
            let mut s = path.as_os_str().to_os_string();
            s.push("-wal");
            std::path::PathBuf::from(s)
        };
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
            + std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0)
    };
    let report = reclaim_store_offline(
        &path,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(24 * 10),
        ArtifactRetention {
            max_age: Some(SignedDuration::from_hours(24 * 7)),
            max_bytes: None,
            batch_limit: 1, // ignored offline
        },
    )
    .unwrap();

    assert_eq!(report.reclaim.bytes_before, disk_before);
    assert_eq!(report.artifacts_deleted, 12);
    assert_eq!(report.artifact_bytes_deleted, 12 * 128 * 1024);
    assert_eq!(
        report.outbox_pruned,
        usize::try_from(outbox_before).unwrap() - OUTBOX_RETAIN_ROWS
    );
    assert_eq!(report.reclaim.auto_vacuum_before, 0);
    assert_eq!(report.reclaim.auto_vacuum_after, 2);
    assert!(
        report.reclaim.bytes_after < report.reclaim.bytes_before / 2,
        "expected legacy DB shrink: {report:?}"
    );
    assert_eq!(table_count(&path, "epochs"), epochs_before);
    assert_eq!(table_count(&path, "entries"), entries_before);
    assert_eq!(
        table_count(&path, "outbox"),
        i64::try_from(OUTBOX_RETAIN_ROWS).unwrap()
    );

    let mut expected: Vec<String> = protected.into_iter().map(|e| e.to_string()).collect();
    expected.sort();
    assert_eq!(artifact_refs(&path), expected);

    // Reopen with Kernel::open: views, crashed-in-flight recovery, and workspace snapshot match.
    let (reopened, recovery) = open_kernel_with_recovery(
        &path,
        KernelConfig {
            views: test_views(),
            ..KernelConfig::default()
        },
        at_hours(24 * 10),
    );
    let view_after = reopened
        .view(view_request("items"), at_hours(24 * 10))
        .unwrap();
    assert_eq!(view_after.rows, view_before.rows);
    assert!(
        recovery
            .interrupted
            .iter()
            .any(|(id, class)| *id == op_open && *class == EffectClass::IdempotentWrite),
        "crashed-in-flight op must still be recovered as interrupted: {recovery:?}"
    );
    assert!(
        reopened
            .reader()
            .unwrap()
            .retained(ev_ws)
            .unwrap()
            .is_some(),
        "workspace snapshot artifact must remain readable after reclaim"
    );
}

#[test]
fn offline_reclaim_protects_corrupt_entries_and_rejects_corrupt_step() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("corrupt-entries.db");
    let ev_corrupt_res = EvidenceId::from_parts(base_time(), 301);
    let ev_corrupt_intent = EvidenceId::from_parts(base_time(), 302);
    let ev_corrupt_accepted = EvidenceId::from_parts(base_time(), 303);
    let ev_corrupt_admitted = EvidenceId::from_parts(base_time(), 304);
    let ev_prunable = EvidenceId::from_parts(base_time(), 305);

    {
        let mut kernel = open_kernel(&path, KernelConfig::default(), base_time());
        let mk = |k: &mut Kernel, seed, key, ev, kind: &str| {
            let op = append_settled_synthetic(
                k,
                seed,
                key,
                "work.task.run.v1",
                EffectClass::IdempotentWrite,
                Retention::Full,
                vec![Body::Result(ResultRecorded {
                    state: TerminalKind::Succeeded,
                    summary: "ok".into(),
                    artifacts: vec![],
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output: Map::new(),
                })],
            );
            insert_artifact(k, ev, op, base_time(), 1024, None);
            if kind == "admitted" {
                k.store
                    .full(|tx| {
                        tx.execute(
                            "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (1, ?1, 'admitted', ?2, '{broken')",
                            rusqlite::params![op.to_string(), base_time().to_string()],
                        )?;
                        Ok(())
                    })
                    .unwrap();
            } else if !kind.is_empty() {
                k.store
                    .full(|tx| {
                        tx.execute(
                            "UPDATE entries SET body = '{broken' WHERE operation = ?1 AND kind = ?2",
                            rusqlite::params![op.to_string(), kind],
                        )?;
                        Ok(())
                    })
                    .unwrap();
            }
        };
        mk(&mut kernel, 9201, "cr-res", ev_corrupt_res, "result");
        mk(&mut kernel, 9202, "cr-int", ev_corrupt_intent, "intent");
        mk(&mut kernel, 9203, "cr-acc", ev_corrupt_accepted, "accepted");
        mk(&mut kernel, 9204, "cr-adm", ev_corrupt_admitted, "admitted");
        mk(&mut kernel, 9205, "prunable", ev_prunable, "");
    }

    let report = reclaim_store_offline(
        &path,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(24 * 10),
        ArtifactRetention {
            max_age: Some(SignedDuration::ZERO),
            max_bytes: Some(0),
            batch_limit: 0,
        },
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 1);

    let mut expected = [
        ev_corrupt_res.to_string(),
        ev_corrupt_intent.to_string(),
        ev_corrupt_accepted.to_string(),
        ev_corrupt_admitted.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs(&path), expected);

    // A corrupt admitted entry containing "step" aborts reclaim loudly rather than risking deletion.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (1, 'op_bad', 'admitted', ?1, '{\"intent\":\"step\"')",
        [base_time().to_string()],
    )
    .unwrap();
    drop(conn);
    let err = reclaim_store_offline(
        &path,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(24 * 10),
        ArtifactRetention {
            max_age: Some(SignedDuration::ZERO),
            max_bytes: Some(0),
            batch_limit: 0,
        },
    )
    .unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_FAILED");
}
