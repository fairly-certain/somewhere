//! Tests for context-partitioned folded Views (`conditions`, `access`, `claims`, `plans`)
//! and `notifications`, across live folds, log replay, and snapshot save/reload.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use crate::ContextId;
use crate::EffectError;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::fold::FoldSpec;
use crate::id::{OperationId, RngIds};
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig, ViewDecl, ViewRequest};
use crate::notify::{Clause, NotificationRule, Predicate, RuleSource, Side};
use crate::policy::{Layer, Policy, Saved};
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::{CapabilityDecl, Registry, RegistryBuilder};
use crate::schema::SchemaDoc;

fn t(secs: i64) -> Timestamp {
    Timestamp::from_second(1_760_000_000 + secs).unwrap()
}

#[derive(Debug)]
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
        "test-allow",
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, effect: allow}\n",
    )
    .unwrap();
    Policy {
        layers: vec![allow],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    }
}

fn emit_cap() -> CapabilityName {
    CapabilityName::new("test.conditions.emit.v1").unwrap()
}

fn build_registry() -> Registry {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut reg = RegistryBuilder::new(1);
    let mut c_decl = CapabilityDecl::new(
        emit_cap(),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopExecute)),
        "test",
    );
    c_decl.publishes = vec!["conditions".into(), "operation".into()];
    c_decl.retention = crate::Retention::LatestOnly;
    c_decl.schedule = Some(crate::Recurrence {
        interval: jiff::SignedDuration::from_secs(60),
        jitter: jiff::SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|args: &Value| {
            args.get("source")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| crate::SourceRefused::arguments("missing source"))
        }),
        budget: crate::SourceBudget {
            capacity: 100,
            refill: crate::Rate {
                tokens_per_hour: 1000.0,
            },
        },
    });
    reg.register(c_decl).unwrap();
    reg.build().unwrap()
}

fn build_config() -> KernelConfig {
    KernelConfig {
        views: vec![ViewDecl::new(
            FoldSpec {
                view: "conditions".into(),
                key: "/key".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            emit_cap(),
            "/rows",
        )],
        notifications: vec![NotificationRule {
            id: "cond-alert".into(),
            source: RuleSource::Capability(emit_cap()),
            key: "cond:{key}".into(),
            rows: "/rows".into(),
            alert_when: Predicate(vec![Clause::Exists(Side::Previous)]),
            keep: vec!["status".into()],
            show: Vec::new(),
            retain: None,
            message: None,
            refetch: None,
        }],
        ..KernelConfig::default()
    }
}

fn submit_poll(kernel: &mut Kernel, key: &str, source: &str, ctx: &ContextId) -> OperationId {
    kernel
        .submit(
            Intent {
                principal: "example@mac".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).unwrap(),
                capability: emit_cap(),
                arguments: json!({"source": source}),
                expires: None,
                preconditions: Vec::new(),
                context: ctx.clone(),
            },
            t(1),
        )
        .unwrap()
        .operation()
}

fn drive_tick<F>(kernel: &mut Kernel, secs: i64, mut make_row: F)
where
    F: FnMut(OperationId) -> (&'static str, String),
{
    for _ in 0..8 {
        let step = kernel.step(t(secs)).unwrap();
        let idle = step.effects.is_empty() && step.published.is_empty();
        for req in step.effects {
            let (row_key, status) = make_row(req.attempt.operation);
            let mut output = Map::new();
            output.insert("rows".into(), json!([{"key": row_key, "status": status}]));
            kernel
                .effect_done(
                    EffectDone {
                        attempt: req.attempt,
                        outcome: EffectOutcome::Ran(Ok(Receipt {
                            provider: "test".into(),
                            native: json!({}),
                            output,
                            summary: "ok".into(),
                            resource_generation: None,
                        })),
                    },
                    t(secs),
                )
                .unwrap();
        }
        if idle {
            break;
        }
    }
}

fn compact_and_snapshot(kernel: &mut Kernel, ops: &[OperationId], at: i64) {
    let plans: Vec<_> = ops
        .iter()
        .filter_map(|&id| {
            let rec = kernel.operation(id)?;
            crate::compact::plan(rec, kernel.journal(id))
        })
        .collect();
    assert_eq!(plans.len(), ops.len(), "expected compactable runs");
    let Kernel { store, core } = kernel;
    let journals_copy = core.records.journals_map().clone();
    let (deleted, appended) = store
        .full(|tx| {
            crate::compact::delete(
                tx,
                &mut core.writer,
                &plans,
                &|id| journals_copy.get(&id).cloned().unwrap_or_default(),
                t(at),
            )
            .map_err(|e| match e {
                crate::compact::CompactError::Store(s) => s,
                crate::compact::CompactError::TooLarge(l) => panic!("too large: {l}"),
            })
        })
        .unwrap();
    assert!(deleted.entries > 0, "compaction must delete older entries");
    for (_, entry) in appended {
        core.retention.last_seq = core.retention.last_seq.max(entry.seq);
        let op = entry.operation;
        core.records.journal_entry_mut(op).push(entry);
    }
    let through = core.retention.last_seq;
    store
        .full(|tx| {
            crate::snapshot::save(core, tx, through).map_err(|abort| match abort {
                crate::kernel::Abort::Store(e) => e,
                crate::kernel::Abort::Refused(r) => panic!("unexpected refusal: {r:?}"),
            })
        })
        .unwrap();
}

fn save_snapshot_only(kernel: &mut Kernel) {
    let Kernel { store, core } = kernel;
    let through = core.retention.last_seq;
    store
        .full(|tx| {
            crate::snapshot::save(core, tx, through).map_err(|abort| match abort {
                crate::kernel::Abort::Store(e) => e,
                crate::kernel::Abort::Refused(r) => panic!("unexpected refusal: {r:?}"),
            })
        })
        .unwrap();
}

fn strip_ctx_salt_from_all_rows(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn.prepare("SELECT name, body FROM views").unwrap();
    let rows: Vec<(String, Value)> = stmt
        .query_map([], |r| {
            let n: String = r.get(0)?;
            let b: String = r.get(1)?;
            Ok((n, serde_json::from_str::<Value>(&b).unwrap()))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(stmt);
    for (name, mut body) in rows {
        if let Some(fold) = body.get("fold").and_then(Value::as_str)
            && let Some(unsalted) = fold.strip_suffix(":ctx-v1")
        {
            body["fold"] = Value::String(unsalted.to_owned());
            conn.execute(
                "UPDATE views SET body = ?1 WHERE name = ?2",
                (serde_json::to_string(&body).unwrap(), name),
            )
            .unwrap();
        }
    }
}

fn collapse_to_legacy_unsalted(path: &Path, inject_previous: Option<(&str, Value)>) {
    let conn = rusqlite::Connection::open(path).unwrap();
    for base_name in ["conditions", crate::notify::VIEW] {
        let mut stmt = conn
            .prepare("SELECT name, body FROM views WHERE name = ?1 OR name LIKE ?2")
            .unwrap();
        let pattern = format!("{base_name}@ctx:%");
        let mut rows: Vec<(String, Value)> = stmt
            .query_map((base_name, pattern), |r| {
                let n: String = r.get(0)?;
                let b: String = r.get(1)?;
                Ok((n, serde_json::from_str::<Value>(&b).unwrap()))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        drop(stmt);
        let mut merged = rows
            .iter()
            .find(|(n, _)| n == base_name)
            .map(|(_, v)| v.clone())
            .unwrap();
        if let Some(fold) = merged.get("fold").and_then(Value::as_str)
            && let Some(unsalted) = fold.strip_suffix(":ctx-v1")
        {
            merged["fold"] = Value::String(unsalted.to_owned());
        }
        for (n, v) in rows.drain(..) {
            if n == base_name {
                continue;
            }
            if let (Some(dst_rows), Some(src_rows)) = (
                merged
                    .pointer_mut("/state/rows")
                    .and_then(Value::as_object_mut),
                v.pointer("/state/rows").and_then(Value::as_object),
            ) {
                for (k, val) in src_rows {
                    dst_rows.insert(k.clone(), val.clone());
                }
            }
            if let (Some(dst_src), Some(src_src)) = (
                merged
                    .pointer_mut("/state/sources")
                    .and_then(Value::as_array_mut),
                v.pointer("/state/sources").and_then(Value::as_array),
            ) {
                dst_src.extend(src_src.iter().cloned());
            }
        }
        if let Some((key, ref prev_val)) = inject_previous
            && let Some(dst_rows) = merged
                .pointer_mut("/state/rows")
                .and_then(Value::as_object_mut)
        {
            let target_key = if base_name == crate::notify::VIEW {
                format!("cond:{key}")
            } else {
                key.to_owned()
            };
            if let Some(row_obj) = dst_rows.get_mut(&target_key).and_then(Value::as_object_mut) {
                row_obj.insert("previous".into(), prev_val.clone());
            }
        }
        conn.execute(
            "UPDATE views SET body = ?1 WHERE name = ?2",
            (serde_json::to_string(&merged).unwrap(), base_name),
        )
        .unwrap();
    }
    conn.execute("DELETE FROM views WHERE name LIKE '%@ctx:%'", [])
        .unwrap();
}

fn open_kernel(path: &Path, seed: u64, at: i64) -> Kernel {
    Kernel::open(
        path,
        build_registry(),
        allow_all(),
        build_config(),
        Box::new(RngIds::seeded(seed)),
        t(at),
    )
    .unwrap()
    .0
}

fn view_rows(kernel: &Kernel, view: &str, ctx: &ContextId, at: i64) -> Vec<Value> {
    kernel
        .view(
            ViewRequest {
                view: view.into(),
                context: ctx.clone(),
                ..ViewRequest::default()
            },
            t(at),
        )
        .unwrap()
        .rows
}

#[test]
fn compacted_legacy_unsalted_snapshot_migrates_preserving_counts_and_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("views-compacted-legacy.sqlite");
    let mut kernel = open_kernel(&path, 91, 0);
    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();
    let op_acme = submit_poll(&mut kernel, "poll-acme", "src-acme", &acme);
    let op_personal = submit_poll(&mut kernel, "poll-personal", "src-personal", &personal);

    for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
        drive_tick(&mut kernel, secs, |id| {
            if id == op_acme {
                ("acme-cond", format!("acme-v{tick}"))
            } else {
                ("personal-cond", format!("personal-v{tick}"))
            }
        });
    }
    compact_and_snapshot(&mut kernel, &[op_acme, op_personal], 150);
    drop(kernel);
    collapse_to_legacy_unsalted(&path, None);

    let reopened = open_kernel(&path, 92, 160);
    let acme_rows = view_rows(&reopened, "conditions", &acme, 160);
    assert_eq!(acme_rows.len(), 1);
    assert_eq!(acme_rows[0]["current"]["status"], json!("acme-v3"));
    assert_eq!(acme_rows[0]["runs"], json!(3));
    assert_eq!(acme_rows[0]["changes"], json!(2));

    let personal_rows = view_rows(&reopened, "conditions", &personal, 160);
    assert_eq!(personal_rows.len(), 1);
    assert_eq!(personal_rows[0]["current"]["status"], json!("personal-v3"));
    assert_eq!(personal_rows[0]["runs"], json!(3));

    let acme_notif = view_rows(&reopened, crate::notify::VIEW, &acme, 160);
    assert_eq!(acme_notif.len(), 1);
    assert_eq!(acme_notif[0]["previous"]["status"], json!("acme-v2"));
    assert!(reopened.views_differing_from_the_log().unwrap().is_empty());
}

#[test]
fn compacted_unsalted_ctx_rows_from_f98a941ba_survive_and_uncompacted_skip() {
    let dir = tempfile::tempdir().unwrap();
    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();

    // 1. Compacted store with unsalted `@ctx:` rows (written by f98a941ba) MUST preserve counts!
    let compacted_path = dir.path().join("f98a-compacted.sqlite");
    let mut k1 = open_kernel(&compacted_path, 101, 0);
    let op_acme = submit_poll(&mut k1, "poll-acme", "src-acme", &acme);
    let op_personal = submit_poll(&mut k1, "poll-personal", "src-personal", &personal);
    for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
        drive_tick(&mut k1, secs, |id| {
            if id == op_acme {
                ("acme-cond", format!("acme-v{tick}"))
            } else {
                ("personal-cond", format!("personal-v{tick}"))
            }
        });
    }
    compact_and_snapshot(&mut k1, &[op_acme, op_personal], 150);
    drop(k1);
    strip_ctx_salt_from_all_rows(&compacted_path);

    let reopened = open_kernel(&compacted_path, 102, 160);
    let acme_rows = view_rows(&reopened, "conditions", &acme, 160);
    assert_eq!(acme_rows.len(), 1);
    assert_eq!(acme_rows[0]["runs"], json!(3));
    assert_eq!(acme_rows[0]["changes"], json!(2));
    let acme_notif = view_rows(&reopened, crate::notify::VIEW, &acme, 160);
    assert_eq!(acme_notif.len(), 1);
    assert_eq!(acme_notif[0]["previous"]["status"], json!("acme-v2"));

    // 2. Uncompacted store with unsalted `@ctx:` rows skips the snapshot and rebuilds from log.
    let uncompacted_path = dir.path().join("f98a-uncompacted.sqlite");
    let mut k2 = open_kernel(&uncompacted_path, 103, 0);
    let _ = submit_poll(&mut k2, "poll-u", "src-u", &acme);
    for (tick, secs) in [(1, 1), (2, 70)] {
        drive_tick(&mut k2, secs, |_| ("u-cond", format!("u-v{tick}")));
    }
    save_snapshot_only(&mut k2);
    drop(k2);
    strip_ctx_salt_from_all_rows(&uncompacted_path);
    {
        let conn = rusqlite::Connection::open(&uncompacted_path).unwrap();
        let body: String = conn
            .query_row(
                "SELECT body FROM views WHERE name = 'conditions@ctx:acme'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut parsed: Value = serde_json::from_str(&body).unwrap();
        parsed["state"]["rows"]["u-cond"]["runs"] = json!(999);
        conn.execute(
            "UPDATE views SET body = ?1 WHERE name = 'conditions@ctx:acme'",
            (serde_json::to_string(&parsed).unwrap(),),
        )
        .unwrap();
    }
    let reopened_u = open_kernel(&uncompacted_path, 104, 160);
    let u_rows = view_rows(&reopened_u, "conditions", &acme, 160);
    assert_eq!(
        u_rows[0]["runs"],
        json!(2),
        "uncompacted unsalted @ctx: row must be skipped so log replay rebuilds truth"
    );
}

#[test]
fn legacy_compacted_migration_clears_previous_for_multi_context_shared_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("views-shared-key-previous.sqlite");
    let mut kernel = open_kernel(&path, 111, 0);
    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();
    let op_acme = submit_poll(&mut kernel, "poll-acme-shared", "src-acme", &acme);
    let op_personal = submit_poll(
        &mut kernel,
        "poll-personal-shared",
        "src-personal",
        &personal,
    );

    for (tick, secs) in [(1, 1), (2, 70), (3, 140)] {
        drive_tick(&mut kernel, secs, |id| {
            if id == op_acme {
                ("shared-cond", format!("acme-secret-v{tick}"))
            } else {
                ("shared-cond", format!("personal-v{tick}"))
            }
        });
    }
    compact_and_snapshot(&mut kernel, &[op_acme, op_personal], 150);
    drop(kernel);
    collapse_to_legacy_unsalted(
        &path,
        Some((
            "shared-cond",
            json!({"key": "shared-cond", "status": "acme-secret-v3"}),
        )),
    );

    let reopened = open_kernel(&path, 112, 160);
    for ctx in [&acme, &personal] {
        for view in ["conditions", crate::notify::VIEW] {
            for row in view_rows(&reopened, view, ctx, 160) {
                assert!(
                    row.get("previous").is_none() || row["previous"].is_null(),
                    "multi-context shared key must clear previous on legacy migration (view={view}, ctx={ctx}, row={row})"
                );
            }
        }
    }
}

#[path = "snapshot_migration_r7_tests.rs"]
mod r7;
