//! Tests for bounded settled-artifact retention pruning and `Kernel::reclaim_store`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, json};
use sw_kernel_types::DynamicFeed;
use sw_store::Store;

use super::{ArtifactRetention, prune_settled_artifacts};
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::error::EffectError;
use crate::fold::{Budget, FoldSpec};
use crate::id::{EvidenceId, OperationId, RngIds};
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig, ViewDecl, ViewRequest, ViewUpdate};
use crate::own::OwnSchedules;
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::{CapabilityDecl, Registry, RegistryBuilder, SchemaDoc};
use crate::state::Retention;

pub(super) fn base_time() -> Timestamp {
    "2026-12-01T00:00:00Z".parse().unwrap()
}

pub(super) fn at_hours(hours: i64) -> Timestamp {
    base_time() + SignedDuration::from_hours(hours)
}

struct Noop;
impl Execute for Noop {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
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
    Policy {
        layers: vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: '*'}, effect: allow}\n",
            )
            .unwrap(),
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
        .unwrap(),
        evaluator: sw_digest::digest("{}").unwrap(),
    }
}

fn make_decl(cap: &str, retention: Retention) -> CapabilityDecl {
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let effect = match retention {
        Retention::LatestOnly => Effect::RepeatableRead(Arc::new(Noop)),
        Retention::Full => Effect::IdempotentWrite(Arc::new(Noop)),
    };
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(cap).unwrap(),
        any.clone(),
        any,
        effect,
        "test",
    );
    decl.retention = retention;
    if retention == Retention::LatestOnly {
        decl.schedule = Some(crate::schedule::Recurrence {
            interval: SignedDuration::from_secs(300),
            jitter: SignedDuration::ZERO,
            while_failing: None,
            source: Arc::new(|_| Ok("test".into())),
            budget: crate::schedule::SourceBudget {
                capacity: 100,
                refill: crate::bucket::Rate {
                    tokens_per_hour: 3600.0,
                },
            },
        });
    }
    decl
}

pub(super) fn test_registry() -> Registry {
    let mut builder = RegistryBuilder::new(1);
    for (cap, retention) in [
        ("work.task.run.v1", Retention::Full),
        ("work.poll.latest.v1", Retention::LatestOnly),
        ("view.primary.read.v1", Retention::Full),
        ("view.update.write.v1", Retention::Full),
        ("view.dynamic.cap.v1", Retention::Full),
        ("view.dynamic.other.v1", Retention::Full),
        ("work.spilled.run.v1", Retention::Full),
        ("work.legacy_spill.run.v1", Retention::Full),
        ("work.workspace.step.v1", Retention::Full),
    ] {
        builder.register(make_decl(cap, retention)).unwrap();
    }
    builder.build().unwrap()
}

pub(super) fn test_views() -> Vec<ViewDecl> {
    let mut primary = ViewDecl::new(
        FoldSpec {
            view: "items".into(),
            key: "/id".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("view.primary.read.v1").unwrap(),
        "/items",
    );
    primary.updates.push(ViewUpdate::rows(
        CapabilityName::new("view.update.write.v1").unwrap(),
        "/items",
    ));
    let mut dynamic = ViewDecl::new(
        FoldSpec {
            view: "claims_test".into(),
            key: "/id".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("view.primary.read.v1").unwrap(),
        "/items",
    );
    dynamic.dynamic = Some(DynamicFeed {
        rows: "/claims".into(),
        subjects: None,
        principal_capabilities: vec![CapabilityName::new("view.dynamic.cap.v1").unwrap()],
    });
    vec![primary, dynamic]
}

pub(super) fn open_kernel_with_recovery(
    path: &std::path::Path,
    config: KernelConfig,
    now: Timestamp,
) -> (Kernel, crate::kernel::Recovery) {
    Kernel::open(
        path,
        test_registry(),
        allow_all_policy(),
        config,
        Box::new(RngIds::seeded(42)),
        now,
    )
    .unwrap()
}

pub(super) fn open_kernel(path: &std::path::Path, config: KernelConfig, now: Timestamp) -> Kernel {
    open_kernel_with_recovery(path, config, now).0
}

pub(super) fn make_intent(cap: &str, key: &str) -> Intent {
    Intent {
        principal: "alice@host".parse().unwrap(),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).unwrap(),
        capability: CapabilityName::new(cap).unwrap(),
        arguments: json!({}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

pub(super) fn insert_artifact(
    kernel: &mut Kernel,
    art_ref: EvidenceId,
    op: OperationId,
    retained_at: Timestamp,
    bytes: usize,
    derived_from: Option<&str>,
) {
    let owner = kernel.daemon().0.to_string();
    let body = vec![0x5Au8; bytes];
    let digest = sw_digest::digest::<sw_digest::Payload>(
        &json!(format!("{art_ref}:{op}:{retained_at}:{bytes}")).to_string(),
    )
    .unwrap();
    kernel
        .store
        .full(|tx| {
            tx.execute(
                "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                 VALUES (?1, ?2, ?3, 'application/octet-stream', ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    art_ref.to_string(),
                    op.to_string(),
                    digest.to_string(),
                    i64::try_from(bytes).unwrap(),
                    body,
                    retained_at.to_string(),
                    owner,
                    derived_from,
                ],
            )?;
            Ok(())
        })
        .unwrap();
}

pub(super) fn run_and_settle(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    output: Map<String, serde_json::Value>,
    now: Timestamp,
) -> OperationId {
    let op = kernel
        .submit(make_intent(cap, key), now)
        .unwrap()
        .operation();
    let step = kernel.step(now).unwrap();
    let req = step
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == op)
        .expect("effect request started");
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
            now,
        )
        .unwrap();
    kernel.step(now).unwrap();
    op
}

pub(super) fn artifact_refs_in_store(kernel: &Kernel) -> Vec<String> {
    let mut out = Vec::new();
    kernel
        .store
        .with_reader(|conn| {
            let mut stmt = conn.prepare("SELECT ref FROM artifacts ORDER BY ref")?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out = rows;
            Ok(())
        })
        .unwrap();
    out
}

fn view_request(view: &str) -> ViewRequest {
    ViewRequest {
        view: view.into(),
        operation: None,
        budget: Budget {
            rows: None,
            bytes: None,
        },
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::new(),
        context: Default::default(),
    }
}

#[test]
fn age_prunes_in_memory_and_evicted_settled_artifacts_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let config = KernelConfig {
        settled_limit: Some(1),
        views: test_views(),
        ..KernelConfig::default()
    };
    let mut kernel = open_kernel(&path, config, base_time());

    let op1 = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "k1",
        Map::new(),
        at_hours(0),
    );
    let op2 = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "k2",
        Map::new(),
        at_hours(10),
    );
    let op3 = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "k3",
        Map::new(),
        at_hours(200),
    );
    let _ = kernel.shed_settled_caches(1);
    assert!(!kernel.core.records.contains_key(&op1));
    assert!(!kernel.core.records.contains_key(&op2));
    assert!(kernel.core.records.contains_key(&op3));

    let ev_old_evicted = EvidenceId::from_parts(at_hours(0), 1);
    let ev_mid_evicted = EvidenceId::from_parts(at_hours(10), 2);
    let ev_fresh = EvidenceId::from_parts(at_hours(200), 3);
    insert_artifact(&mut kernel, ev_old_evicted, op1, at_hours(0), 1024, None);
    insert_artifact(&mut kernel, ev_mid_evicted, op2, at_hours(10), 1024, None);
    insert_artifact(&mut kernel, ev_fresh, op3, at_hours(200), 1024, None);

    let policy = ArtifactRetention {
        max_age: Some(SignedDuration::from_hours(168)),
        max_bytes: None,
        batch_limit: 0,
    };
    let pruned = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(210), policy))
        .unwrap();
    assert_eq!(pruned.count, 2);
    assert_eq!(pruned.bytes, 2048);

    assert_eq!(artifact_refs_in_store(&kernel), vec![ev_fresh.to_string()]);
    assert!(
        kernel
            .reader()
            .unwrap()
            .retained(ev_old_evicted)
            .unwrap()
            .is_none()
    );
    assert!(
        kernel
            .reader()
            .unwrap()
            .retained(ev_mid_evicted)
            .unwrap()
            .is_none()
    );

    // Future timestamps are never deleted by age pruning.
    let op4 = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "k4",
        Map::new(),
        at_hours(220),
    );
    let ev_future = EvidenceId::from_parts(at_hours(220), 4);
    insert_artifact(&mut kernel, ev_future, op4, at_hours(300), 512, None);
    let pruned_future = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(210), policy))
        .unwrap();
    assert_eq!(pruned_future.count, 0);
    assert!(artifact_refs_in_store(&kernel).contains(&ev_future.to_string()));
}

#[test]
fn byte_budget_and_batch_limit_prune_oldest_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let mut kernel = open_kernel(&path, KernelConfig::default(), base_time());

    let mut refs = Vec::new();
    for i in 0..5i64 {
        let op = run_and_settle(
            &mut kernel,
            "work.task.run.v1",
            &format!("b-{i}"),
            Map::new(),
            at_hours(i),
        );
        let ev = EvidenceId::from_parts(at_hours(i), u128::try_from(i + 1).unwrap());
        insert_artifact(&mut kernel, ev, op, at_hours(i), 100, None);
        refs.push(ev);
    }

    let policy = ArtifactRetention {
        max_age: None,
        max_bytes: Some(250),
        batch_limit: 2,
    };
    let pass1 = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(10), policy))
        .unwrap();
    assert_eq!(pass1.count, 2);
    assert_eq!(pass1.bytes, 200);
    assert_eq!(
        artifact_refs_in_store(&kernel),
        vec![
            refs[2].to_string(),
            refs[3].to_string(),
            refs[4].to_string()
        ]
    );

    let pass2 = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(10), policy))
        .unwrap();
    assert_eq!(pass2.count, 1);
    assert_eq!(pass2.bytes, 100);
    assert_eq!(
        artifact_refs_in_store(&kernel),
        vec![refs[3].to_string(), refs[4].to_string()]
    );

    let pass3 = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(10), policy))
        .unwrap();
    assert_eq!(pass3.count, 0);
}

#[test]
fn own_compact_prunes_artifacts_reports_summary_and_reopens_with_parity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let config = KernelConfig {
        own: OwnSchedules {
            heartbeat: false,
            compaction: true,
        },
        views: test_views(),
        artifact_retention: Some(ArtifactRetention {
            max_age: Some(SignedDuration::from_hours(24)),
            max_bytes: None,
            batch_limit: 100,
        }),
        ..KernelConfig::default()
    };
    let mut kernel = open_kernel(&path, config, base_time());

    let _ = run_and_settle(
        &mut kernel,
        "view.primary.read.v1",
        "v-init",
        Map::from_iter([("items".into(), json!([{"id": "item-1", "v": 7}]))]),
        base_time(),
    );
    let op_old = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "old",
        Map::new(),
        base_time(),
    );
    let ev_old = EvidenceId::from_parts(base_time(), 99);
    insert_artifact(&mut kernel, ev_old, op_old, base_time(), 4096, None);

    let compact_at = at_hours(48);
    let _ = kernel.step(compact_at).unwrap();
    let _ = kernel.step(compact_at).unwrap();
    assert!(
        kernel.reader().unwrap().retained(ev_old).unwrap().is_none(),
        "compaction must prune expired settled artifact"
    );

    let compact_op = kernel
        .operations()
        .find(|op| op.capability.as_str() == crate::compact::CAPABILITY)
        .expect("compaction op present")
        .id;
    let compact_record = kernel.operation(compact_op).unwrap();
    let result = compact_record.result.as_ref().expect("compaction result");
    assert!(
        result.summary.starts_with("Pruned 1 settled artifacts"),
        "unexpected summary: {}",
        result.summary
    );
    assert_eq!(result.output["deleted"]["artifacts"], json!(1));
    assert_eq!(result.output["deleted"]["artifact_bytes"], json!(4096));

    let view_before = kernel.view(view_request("items"), compact_at).unwrap();
    drop(kernel);

    let reopened = open_kernel(
        &path,
        KernelConfig {
            views: test_views(),
            ..KernelConfig::default()
        },
        compact_at,
    );
    let view_after = reopened.view(view_request("items"), compact_at).unwrap();
    assert_eq!(view_after.rows, view_before.rows);
    assert!(
        reopened
            .reader()
            .unwrap()
            .retained(ev_old)
            .unwrap()
            .is_none()
    );
}

#[test]
fn reclaim_store_migrates_legacy_db_prunes_artifacts_and_serializes_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-kernel.db");
    {
        let kernel = open_kernel(&path, KernelConfig::default(), base_time());
        drop(kernel);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")
            .unwrap();
        drop(conn);
        let (store, _) = Store::open(&path, &crate::CATALOGUE).unwrap();
        let av: i64 = store
            .reader()
            .unwrap()
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .unwrap();
        assert_eq!(av, 0);
    }

    let mut kernel = open_kernel(&path, KernelConfig::default(), base_time());
    let op = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "big",
        Map::new(),
        base_time(),
    );
    for i in 0..12u64 {
        let ev = EvidenceId::from_parts(base_time(), u128::from(500 + i));
        insert_artifact(&mut kernel, ev, op, base_time(), 128 * 1024, None);
    }

    let disk_before = kernel.store.disk_bytes();
    let report = kernel
        .reclaim_store(
            at_hours(24 * 10),
            ArtifactRetention {
                max_age: Some(SignedDuration::from_hours(24 * 7)),
                max_bytes: None,
                batch_limit: 1,
            },
        )
        .unwrap();
    assert_eq!(report.reclaim.bytes_before, disk_before);
    assert_eq!(report.artifacts_deleted, 12);
    assert_eq!(report.artifact_bytes_deleted, 12 * 128 * 1024);
    assert_eq!(report.reclaim.auto_vacuum_before, 0);
    assert_eq!(report.reclaim.auto_vacuum_after, 2);
    assert!(
        report.reclaim.bytes_after < report.reclaim.bytes_before / 2,
        "expected file shrink: {report:?}"
    );
    assert!(artifact_refs_in_store(&kernel).is_empty());

    let encoded = serde_json::to_value(report).unwrap();
    assert_eq!(encoded["artifacts_deleted"], json!(12));
    assert_eq!(encoded["reclaim"]["auto_vacuum_before"], json!(0));
    assert_eq!(encoded["reclaim"]["auto_vacuum_after"], json!(2));
}
