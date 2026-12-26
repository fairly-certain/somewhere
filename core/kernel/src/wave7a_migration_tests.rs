//! Shift-Left #2: true raw-log equivalence oracle (`assert_views_match_snapshot_and_raw_log`)
//! and seeded legacy `notifications` digest migration tests.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::context::ContextId;
use crate::cursor::Seq;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::error::EffectError;
use crate::fold::KeyedLatest;
use crate::id::RngIds;
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig};
use crate::notify::{Clause, NotificationRule, Predicate, RuleSource, Side, VIEW as NOTIFY_VIEW};
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::{CapabilityDecl, Registry, RegistryBuilder, SchemaDoc};

type FoldSnapshot = (
    BTreeMap<
        String,
        (
            KeyedLatest<String, Value>,
            BTreeMap<ContextId, KeyedLatest<String, Value>>,
        ),
    >,
    Option<(
        KeyedLatest<String, Value>,
        BTreeMap<ContextId, KeyedLatest<String, Value>>,
    )>,
);

fn capture_folds(kernel: &Kernel) -> FoldSnapshot {
    let views = kernel
        .core
        .views
        .iter()
        .map(|(name, folded)| {
            (
                name.clone(),
                (folded.default.clone(), folded.contexts.clone()),
            )
        })
        .collect();
    let router = kernel
        .core
        .router
        .as_ref()
        .map(|r| (r.fold.clone(), r.contexts.clone()));
    (views, router)
}

/// True raw-log equivalence oracle:
/// 1. Captures `live` view folds + router folds (default and per-context partitions).
/// 2. Takes a WAL-safe copy of the live database via `store.reader()?.snapshot_into(...)`.
/// 3. Reopens `path` normally and asserts `snapshot_reopened == live`.
/// 4. Runs `DELETE FROM views` on the WAL-safe copy, reopens it, and asserts
///    `raw_replayed == snapshot_reopened == live`.
pub(crate) fn assert_views_match_snapshot_and_raw_log(
    path: &Path,
    live: Kernel,
    reopen: impl Fn(&Path) -> Kernel,
) -> Kernel {
    let live_folds = capture_folds(&live);
    let raw_dir = tempfile::tempdir().unwrap();
    let raw_copy = raw_dir.path().join("raw.db");
    live.store
        .reader()
        .unwrap()
        .snapshot_into(&raw_copy)
        .unwrap();
    drop(live);

    let snapshot_reopened = reopen(path);
    let snapshot_folds = capture_folds(&snapshot_reopened);
    assert_eq!(
        snapshot_folds.0, live_folds.0,
        "snapshot-reopened views must match live views"
    );
    assert_eq!(
        snapshot_folds.1, live_folds.1,
        "snapshot-reopened notifications must match live notifications"
    );

    let conn = rusqlite::Connection::open(&raw_copy).unwrap();
    conn.execute("DELETE FROM views", []).unwrap();
    drop(conn);

    let raw_replayed = reopen(&raw_copy);
    let raw_folds = capture_folds(&raw_replayed);
    assert_eq!(
        raw_folds.0, snapshot_folds.0,
        "raw-log replayed views must match snapshot-reopened views"
    );
    assert_eq!(
        raw_folds.1, snapshot_folds.1,
        "raw-log replayed notifications must match snapshot-reopened notifications"
    );
    snapshot_reopened
}

fn at(seconds: i64) -> Timestamp {
    "2026-12-26T00:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(seconds)
}

fn allow_all() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").unwrap(),
            Layer::parse(
                "policy.yaml",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow, when: {principal: '*', action: '*'}, effect: allow}\n",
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

struct Noop;
impl Execute for Noop {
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

fn make_registry() -> Registry {
    let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            schema.clone(),
            schema.clone(),
            Effect::RepeatableRead(Arc::new(Noop)),
            "test",
        ))
        .unwrap();
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("other.tick.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Noop)),
            "test",
        ))
        .unwrap();
    builder.build().unwrap()
}

fn make_config(retain_hours: i64) -> KernelConfig {
    KernelConfig {
        notifications: vec![NotificationRule {
            id: "pipeline-finished".into(),
            source: RuleSource::Capability(
                CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            ),
            key: "gitlab:{project}:pipeline:{pipeline}".into(),
            rows: "/pipelines".into(),
            alert_when: Predicate(vec![
                Clause::Exists(Side::Previous),
                Clause::is_in(Side::Previous, "status", &["running"]),
                Clause::is_in(Side::Current, "status", &["success"]),
            ]),
            keep: Vec::new(),
            show: Vec::new(),
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_hours(retain_hours)),
        }],
        ..KernelConfig::default()
    }
}

fn submit_and_finish(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    context: ContextId,
    output: Value,
    now: Timestamp,
) {
    let sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new(key).unwrap(),
                capability: CapabilityName::new(cap).unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context,
            },
            now,
        )
        .unwrap();
    let req = kernel
        .step(now)
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == sub.operation())
        .expect("effect dispatched");
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: output.as_object().cloned().unwrap_or_default(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .unwrap();
}

/// Downgrades persisted `notifications` and `notifications@ctx:*` snapshot rows to the
/// pre-Wave-6C legacy digest (`router.legacy_digest()` salted with `:ctx-v1`).
fn rewrite_notifications_to_legacy_digest(path: &Path, kernel: &Kernel) -> (String, String) {
    let router = kernel.core.router.as_ref().unwrap();
    let expected = format!("{}:ctx-v1", router.digest().unwrap());
    let legacy = format!("{}:ctx-v1", router.legacy_digest().unwrap());
    assert_ne!(expected, legacy);
    let through = kernel.core.retention.last_seq;
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name, body FROM views WHERE name LIKE 'notifications%'")
        .unwrap();
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(stmt);
    assert!(
        rows.len() >= 2,
        "expected default and @ctx: notification snapshot rows, got {}",
        rows.len()
    );
    for (name, body) in rows {
        let mut parsed: Value = serde_json::from_str(&body).unwrap();
        parsed["fold"] = json!(legacy);
        parsed["through"] = json!(through);
        conn.execute(
            "UPDATE views SET body = ?1 WHERE name = ?2",
            (serde_json::to_string(&parsed).unwrap(), name),
        )
        .unwrap();
    }
    (legacy, expected)
}

fn read_view_digests(path: &Path) -> BTreeMap<String, String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name, body FROM views WHERE name LIKE 'notifications%'")
        .unwrap();
    stmt.query_map([], |r| {
        let name: String = r.get(0)?;
        let body: String = r.get(1)?;
        let parsed: Value = serde_json::from_str(&body).unwrap();
        Ok((name, parsed["fold"].as_str().unwrap().to_owned()))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

#[test]
fn legacy_notifications_snapshot_with_expired_rows_migrates_and_upgrades_digest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-expired.db");
    let ctx = ContextId::new("project-alpha").unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(1)),
        at(0),
    )
    .unwrap();
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "old-default",
        ContextId::default(),
        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]}),
        at(0),
    );
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "old-ctx",
        ctx.clone(),
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "running"}]}),
        at(0),
    );
    // Advance committed log past 24h retention so reopen prunes both expired rows.
    submit_and_finish(
        &mut kernel,
        "other.tick.v1",
        "tick",
        ContextId::default(),
        json!({}),
        at(30 * 3600),
    );
    let through = kernel.core.retention.last_seq;
    kernel
        .store
        .full(|tx| {
            crate::snapshot::save_notifications(&kernel.core, tx, through)
                .map_err(|_| sw_store::StoreError::Statement(rusqlite::Error::InvalidQuery))
        })
        .unwrap();
    let (_legacy, expected) = rewrite_notifications_to_legacy_digest(&path, &kernel);
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(2)),
        at(30 * 3600),
    )
    .unwrap();
    assert!(
        reopened.core.views_through.contains_key(NOTIFY_VIEW),
        "legacy snapshot must be accepted without falling back to full-log replay"
    );
    let router = reopened.core.router.as_ref().unwrap();
    assert_eq!(router.fold.len(), 0, "expired default row must be pruned");
    assert_eq!(
        router.contexts.get(&ctx).map(|f| f.len()).unwrap_or(0),
        0,
        "expired @ctx: row must be pruned"
    );
    drop(reopened);

    let digests = read_view_digests(&path);
    assert!(digests.contains_key(NOTIFY_VIEW));
    assert!(digests.contains_key(&format!("{NOTIFY_VIEW}@ctx:{}", ctx.as_str())));
    for (name, digest) in digests {
        assert_eq!(digest, expected, "{name} digest must be upgraded");
    }
}

#[test]
fn legacy_notifications_snapshot_with_zero_expired_rows_upgrades_digest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-fresh.db");
    let ctx = ContextId::new("project-beta").unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(11)),
        at(0),
    )
    .unwrap();
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "fresh-default",
        ContextId::default(),
        json!({"pipelines": [{"project": "p", "pipeline": 10, "status": "running"}]}),
        at(0),
    );
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "fresh-ctx",
        ctx.clone(),
        json!({"pipelines": [{"project": "p", "pipeline": 20, "status": "running"}]}),
        at(0),
    );
    let through = kernel.core.retention.last_seq;
    kernel
        .store
        .full(|tx| {
            crate::snapshot::save_notifications(&kernel.core, tx, through)
                .map_err(|_| sw_store::StoreError::Statement(rusqlite::Error::InvalidQuery))
        })
        .unwrap();
    let (_legacy, expected) = rewrite_notifications_to_legacy_digest(&path, &kernel);
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(12)),
        at(60),
    )
    .unwrap();
    assert!(
        reopened.core.views_through.contains_key(NOTIFY_VIEW),
        "legacy snapshot with 0 expired rows must still be accepted"
    );
    let router = reopened.core.router.as_ref().unwrap();
    assert_eq!(router.fold.len(), 1);
    assert_eq!(router.contexts.get(&ctx).map(|f| f.len()), Some(1));
    drop(reopened);

    // Digest on disk MUST be upgraded even though 0 rows expired!
    let digests = read_view_digests(&path);
    assert!(digests.contains_key(NOTIFY_VIEW));
    assert!(digests.contains_key(&format!("{NOTIFY_VIEW}@ctx:{}", ctx.as_str())));
    for (name, digest) in digests {
        assert_eq!(
            digest, expected,
            "{name} digest must be upgraded with 0 pruned rows"
        );
    }
}

#[test]
fn legacy_notifications_snapshot_with_large_log_reopens_without_full_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy-large.db");
    let ctx = ContextId::new("project-gamma").unwrap();

    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(21)),
        at(0),
    )
    .unwrap();
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "seed-default",
        ContextId::default(),
        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]}),
        at(0),
    );
    submit_and_finish(
        &mut kernel,
        "gitlab.pipelines.observe.v1",
        "seed-ctx",
        ctx.clone(),
        json!({"pipelines": [{"project": "p", "pipeline": 2, "status": "running"}]}),
        at(0),
    );
    // Append ~2,000+ entries via 400 settled operations (6 entries each = 2,400+ entries).
    for i in 0..400i64 {
        submit_and_finish(
            &mut kernel,
            "other.tick.v1",
            &format!("tick-{i}"),
            ContextId::default(),
            json!({}),
            at(i + 1),
        );
    }
    let entry_count: i64 = kernel
        .store
        .reader()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM entries", [], |r| r.get(0))
        .unwrap();
    assert!(
        entry_count >= 2_000,
        "expected >= 2000 entries, got {entry_count}"
    );
    let through = kernel.core.retention.last_seq;
    assert!(through > Seq::new(2_000));
    kernel
        .store
        .full(|tx| {
            crate::snapshot::save_notifications(&kernel.core, tx, through)
                .map_err(|_| sw_store::StoreError::Statement(rusqlite::Error::InvalidQuery))
        })
        .unwrap();
    let (_legacy, expected) = rewrite_notifications_to_legacy_digest(&path, &kernel);
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(24),
        Box::new(RngIds::seeded(22)),
        at(500),
    )
    .unwrap();
    assert!(
        reopened
            .core
            .views_through
            .get(NOTIFY_VIEW)
            .copied()
            .is_some_and(|seq| seq >= through),
        "legacy snapshot must resume from its persisted cursor ({through}) without full-log replay"
    );
    assert_eq!(reopened.core.router.as_ref().unwrap().fold.len(), 1);
    assert_eq!(
        reopened
            .core
            .router
            .as_ref()
            .unwrap()
            .contexts
            .get(&ctx)
            .map(|f| f.len()),
        Some(1)
    );
    drop(reopened);

    let digests = read_view_digests(&path);
    for (name, digest) in digests {
        assert_eq!(digest, expected, "{name} digest must be upgraded");
    }
}
