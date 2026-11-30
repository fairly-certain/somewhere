//! Tests for context-partitioned folded Views (`conditions`, `access`, `claims`, `plans`)
//! and `notifications`, across live folds, log replay, and snapshot save/reload.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Map, Value, json};

use crate::ContextId;
use crate::EffectError;
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::fold::FoldSpec;
use crate::id::RngIds;
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig, ViewDecl, ViewRequest};
use crate::notify::{Clause, NotificationRule, Predicate, RuleSource, Side};
use crate::policy::{Layer, Policy, Saved};
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::{CapabilityDecl, RegistryBuilder};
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

#[test]
fn context_partitioned_folded_views_and_notifications_isolate_across_contexts_and_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("views-ctx.sqlite");
    let now = t(0);

    let emit_cond = CapabilityName::new("test.conditions.emit.v1").unwrap();
    let emit_mach = CapabilityName::new("test.machines.emit.v1").unwrap();
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();

    let build_registry = || {
        let mut reg = RegistryBuilder::new(1);
        let mut c_decl = CapabilityDecl::new(
            emit_cond.clone(),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(Arc::new(NoopExecute)),
            "test",
        );
        c_decl.publishes = vec!["conditions".into(), "operation".into()];
        reg.register(c_decl).unwrap();

        let mut m_decl = CapabilityDecl::new(
            emit_mach.clone(),
            schema.clone(),
            schema.clone(),
            Effect::RepeatableRead(Arc::new(NoopExecute)),
            "test",
        );
        m_decl.publishes = vec!["machines".into(), "operation".into()];
        reg.register(m_decl).unwrap();
        reg.build().unwrap()
    };

    let build_config = || KernelConfig {
        views: vec![
            ViewDecl::new(
                FoldSpec {
                    view: "conditions".into(),
                    key: "/key".into(),
                    replace: false,
                    stale_seconds: None,
                    unavailable_seconds: None,
                },
                emit_cond.clone(),
                "/rows",
            ),
            ViewDecl::new(
                FoldSpec {
                    view: "machines".into(),
                    key: "/machine".into(),
                    replace: true,
                    stale_seconds: None,
                    unavailable_seconds: None,
                },
                emit_mach.clone(),
                "/machines",
            ),
        ],
        notifications: vec![NotificationRule {
            id: "cond-alert".into(),
            source: RuleSource::Capability(emit_cond.clone()),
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
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        build_registry(),
        allow_all(),
        build_config(),
        Box::new(RngIds::seeded(77)),
        now,
    )
    .unwrap();

    let acme: ContextId = "acme".parse().unwrap();
    let personal: ContextId = "personal".parse().unwrap();

    let run_emit = |kernel: &mut Kernel,
                    cap: &CapabilityName,
                    key: &str,
                    ctx: ContextId,
                    output: Map<String, Value>,
                    at: Timestamp| {
        let _op = kernel
            .submit(
                Intent {
                    principal: "example@mac".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(key).unwrap(),
                    capability: cap.clone(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ctx,
                },
                at,
            )
            .unwrap()
            .operation();
        let step = kernel.step(at).unwrap();
        let req = step.effects.into_iter().next().unwrap();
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
                at,
            )
            .unwrap();
        kernel.step(at).unwrap();
    };

    // Same row key "shared-cond" published in acme and personal with different values.
    let mut acme_out = Map::new();
    acme_out.insert(
        "rows".into(),
        json!([{"key": "shared-cond", "status": "acme-only"}]),
    );
    run_emit(
        &mut kernel,
        &emit_cond,
        "c-acme",
        acme.clone(),
        acme_out,
        t(1),
    );

    let mut personal_out = Map::new();
    personal_out.insert(
        "rows".into(),
        json!([{"key": "shared-cond", "status": "personal-only"}]),
    );
    run_emit(
        &mut kernel,
        &emit_cond,
        "c-personal",
        personal.clone(),
        personal_out,
        t(2),
    );

    // Host-scoped `machines` view stays visible across contexts.
    let mut mach_out = Map::new();
    mach_out.insert(
        "machines".into(),
        json!([{"machine": "docker/host-vm", "observed": "running"}]),
    );
    run_emit(
        &mut kernel,
        &emit_mach,
        "m-host",
        ContextId::default(),
        mach_out,
        t(3),
    );

    let check_isolation = |k: &Kernel| {
        let acme_page = k
            .view(
                ViewRequest {
                    view: "conditions".into(),
                    context: acme.clone(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert_eq!(acme_page.rows.len(), 1);
        assert_eq!(acme_page.rows[0]["current"]["status"], json!("acme-only"));

        let personal_page = k
            .view(
                ViewRequest {
                    view: "conditions".into(),
                    context: personal.clone(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert_eq!(personal_page.rows.len(), 1);
        assert_eq!(
            personal_page.rows[0]["current"]["status"],
            json!("personal-only")
        );

        let default_page = k
            .view(
                ViewRequest {
                    view: "conditions".into(),
                    context: ContextId::default(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert!(
            default_page.rows.is_empty(),
            "default context must not see acme/personal condition rows"
        );

        // Notifications are also strictly partitioned by context.
        let acme_notif = k
            .view(
                ViewRequest {
                    view: crate::notify::VIEW.into(),
                    context: acme.clone(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert_eq!(acme_notif.rows.len(), 1);
        assert_eq!(acme_notif.rows[0]["current"]["status"], json!("acme-only"));

        let personal_notif = k
            .view(
                ViewRequest {
                    view: crate::notify::VIEW.into(),
                    context: personal.clone(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert_eq!(personal_notif.rows.len(), 1);
        assert_eq!(
            personal_notif.rows[0]["current"]["status"],
            json!("personal-only")
        );

        let default_notif = k
            .view(
                ViewRequest {
                    view: crate::notify::VIEW.into(),
                    context: ContextId::default(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert!(default_notif.rows.is_empty());

        // Host-scoped `machines` remains visible to all contexts.
        let host_machines = k
            .view(
                ViewRequest {
                    view: "machines".into(),
                    context: personal.clone(),
                    ..ViewRequest::default()
                },
                t(10),
            )
            .unwrap();
        assert_eq!(host_machines.rows.len(), 1);
    };

    check_isolation(&kernel);
    assert!(kernel.views_differing_from_the_log().unwrap().is_empty());

    // Save snapshots and reopen from disk to verify snapshot persistence + log replay parity.
    let through = kernel.core.retention.last_seq;
    let Kernel { store, core } = &mut kernel;
    store
        .full(|tx| {
            crate::snapshot::save(core, tx, through).map_err(|abort| match abort {
                crate::kernel::Abort::Store(e) => e,
                crate::kernel::Abort::Refused(r) => panic!("unexpected refusal: {r:?}"),
            })
        })
        .unwrap();
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        build_registry(),
        allow_all(),
        build_config(),
        Box::new(RngIds::seeded(78)),
        t(11),
    )
    .unwrap();
    check_isolation(&reopened);
    assert!(reopened.views_differing_from_the_log().unwrap().is_empty());
    drop(reopened);

    // Simulate an upgrade from a legacy pre-partitioned snapshot: strip `:ctx-v1` from the
    // stored `fold` digest and delete the `@ctx:` rows (as an older build would have saved all
    // contexts collapsed into the single default row). Reopening must ignore the legacy unsalted
    // snapshot and replay the log into isolated per-context partitions.
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mut stmt = conn
            .prepare("SELECT name, body FROM views WHERE name NOT LIKE '%@ctx:%'")
            .unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        drop(stmt);
        conn.execute("DELETE FROM views WHERE name LIKE '%@ctx:%'", [])
            .unwrap();
        for (name, body) in rows {
            let mut val: Value = serde_json::from_str(&body).unwrap();
            if let Some(fold) = val.get("fold").and_then(Value::as_str)
                && let Some(unsalted) = fold.strip_suffix(":ctx-v1")
            {
                val["fold"] = Value::String(unsalted.to_owned());
                conn.execute(
                    "UPDATE views SET body = ?1 WHERE name = ?2",
                    (serde_json::to_string(&val).unwrap(), name),
                )
                .unwrap();
            }
        }
    }

    let (upgraded, _) = Kernel::open(
        &path,
        build_registry(),
        allow_all(),
        build_config(),
        Box::new(RngIds::seeded(79)),
        t(12),
    )
    .unwrap();
    check_isolation(&upgraded);
    assert!(upgraded.views_differing_from_the_log().unwrap().is_empty());
}
