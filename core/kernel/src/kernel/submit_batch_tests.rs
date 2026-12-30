//! Internal unit tests checking that `Core` staged buffers, `decision_policy`, and
//! `ephemeral_arguments` leave no leaked state after savepoint or full-transaction rollback.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;

use super::*;
use crate::ArgumentsRedact;
use crate::bucket::Rate;
use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
use crate::error::EffectError;
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::IntentKey;
use crate::registry::{
    CapabilityDecl, ChildSpec, Composite, LeaseDecl, RegistryBuilder, SchemaDoc,
};

struct Noop;
impl Execute for Noop {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "t".into(),
                native: json!({}),
                output: serde_json::Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn test_policy() -> Policy {
    Policy {
        layers: vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: '*'}, effect: allow}\n",
            )
            .expect("layer"),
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

fn intent(capability: &str, key: &str, machine: &str) -> Intent {
    Intent {
        principal: "p1@host".parse().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments: json!({"machine": machine, "secret": "hunter2"}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

#[test]
fn savepoint_rollback_cleans_decision_policy_and_ephemeral_arguments() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let exec = Arc::new(Noop);
    let mut builder = RegistryBuilder::new(1);

    let mut failing_redacted = CapabilityDecl::new(
        CapabilityName::new("t.redacted.fail.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(exec.clone()),
        "t",
    );
    failing_redacted.redact_journal = Some(ArgumentsRedact(Arc::new(|v| {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("secret".into(), json!("[REDACTED]"));
        }
    })));
    failing_redacted.leases = vec![LeaseDecl::member(
        crate::lease::ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(5),
    )];
    failing_redacted.composite = Some(Composite {
        plan: Arc::new(|_, _| {
            vec![ChildSpec {
                key: Some(IntentKey::new("missing").expect("key")),
                capability: CapabilityName::new("no.such.child.v1").expect("cap"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder.register(failing_redacted).expect("failing");

    let mut ok_redacted = CapabilityDecl::new(
        CapabilityName::new("t.redacted.ok.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(exec),
        "t",
    );
    ok_redacted.redact_journal = Some(ArgumentsRedact(Arc::new(|v| {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("secret".into(), json!("[REDACTED]"));
        }
    })));
    ok_redacted.leases = vec![LeaseDecl::member(
        crate::lease::ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(5),
    )];
    builder.register(ok_redacted).expect("ok");

    let registry = builder.build().expect("registry");

    let (mut kernel, _) = Kernel::open(
        &path,
        registry.clone(),
        test_policy(),
        KernelConfig {
            admission: Some(AdmissionBudget {
                capacity: 2,
                refill: Rate {
                    tokens_per_hour: 0.0,
                },
            }),
            ..KernelConfig::default()
        },
        Box::new(crate::id::RngIds::seeded(11)),
        now,
    )
    .expect("open");

    let decisions_before = kernel.core.decision_policy.len();
    let eph_before = kernel.core.ephemeral_arguments.len();

    let results = kernel
        .submit_batch(
            vec![
                (intent("t.redacted.fail.v1", "k-fail", "m1"), None),
                (intent("t.redacted.ok.v1", "k-ok", "m1"), None),
            ],
            now,
        )
        .expect("batch commits");
    assert!(results[0].is_err(), "first intent must be refused");
    assert!(results[1].is_ok(), "second intent must succeed");

    // Only the surviving intent added a decision_policy entry and ephemeral_arguments entry.
    assert_eq!(kernel.core.decision_policy.len(), decisions_before + 1);
    assert_eq!(kernel.core.ephemeral_arguments.len(), eph_before + 1);
    assert!(kernel.core.pending.is_empty());
    assert!(kernel.core.pending_decisions.is_empty());
    assert!(kernel.core.pending_ephemeral_arguments.is_empty());
    assert!(kernel.core.pending_verified.is_empty());
    assert!(kernel.core.pending_ephemeral_results.is_empty());

    // Admission bucket was only charged once (for k-ok), leaving 1 token remaining.
    let bucket_key = crate::bucket::BucketKey::new("principal:p1@host");
    let tokens = kernel
        .core
        .buckets
        .row(&bucket_key, now)
        .expect("bucket")
        .tokens;
    assert!(
        (tokens - 1.0).abs() < 1e-9,
        "expected 1 token left, got {tokens}"
    );
}

#[test]
fn full_tx_commit_failure_cleans_decision_policy_and_ephemeral_arguments() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut builder = RegistryBuilder::new(1);
    let mut ok_redacted = CapabilityDecl::new(
        CapabilityName::new("t.redacted.ok.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(Noop)),
        "t",
    );
    ok_redacted.redact_journal = Some(ArgumentsRedact(Arc::new(|v| {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("secret".into(), json!("[REDACTED]"));
        }
    })));
    builder.register(ok_redacted).expect("ok");

    let registry = builder.build().expect("registry");

    let (mut kernel, _) = Kernel::open(
        &path,
        registry.clone(),
        test_policy(),
        KernelConfig::default(),
        Box::new(crate::id::RngIds::seeded(13)),
        now,
    )
    .expect("open");

    let decisions_before = kernel.core.decision_policy.len();
    let eph_before = kernel.core.ephemeral_arguments.len();

    let err = kernel
        .transact(|core, tx| {
            let mut item = intent("t.redacted.ok.v1", "k-rollback", "m1");
            crate::delegation::admit_intent_delegation(core, tx, &mut item, now)?;
            crate::observability::submit_with_cause(core, tx, item, false, None, now)?;
            assert_eq!(core.decision_policy.len(), decisions_before + 1);
            assert_eq!(core.ephemeral_arguments.len(), eph_before + 1);
            Err::<(), Abort>(Abort::Store(StoreError::Statement(
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                    Some("simulated commit failure".into()),
                ),
            )))
        })
        .expect_err("must roll back");
    assert!(matches!(err, KernelError::Store(_)));

    assert_eq!(kernel.core.decision_policy.len(), decisions_before);
    assert_eq!(kernel.core.ephemeral_arguments.len(), eph_before);
    assert!(kernel.core.pending.is_empty());
    assert!(kernel.core.pending_decisions.is_empty());
    assert!(kernel.core.pending_ephemeral_arguments.is_empty());
}

#[test]
fn nested_child_settlement_does_not_pollute_retention_indexes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let exec = Arc::new(Noop);
    let mut builder = RegistryBuilder::new(1);

    // Mid composite: its child does not exist, so under OnRefusal::Settle it settles synchronously
    // inside `settle_refused_recorded_child` while the outer parent is temporarily overlaid in
    // `core.records`.
    let mut mid = CapabilityDecl::new(
        CapabilityName::new("t.mid.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(exec.clone()),
        "t",
    );
    mid.leases = vec![LeaseDecl::member(
        crate::lease::ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(5),
    )];
    mid.composite = Some(Composite {
        plan: Arc::new(|_, _| {
            vec![ChildSpec {
                key: Some(IntentKey::new("missing-grandchild").expect("key")),
                capability: CapabilityName::new("no.such.grandchild.v1").expect("cap"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder.register(mid).expect("mid");

    // Sibling composite: refuses the outer transaction under OnRefusal::Refuse after `mid` settled.
    let mut failing_sibling = CapabilityDecl::new(
        CapabilityName::new("t.fail_sibling.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(exec.clone()),
        "t",
    );
    failing_sibling.composite = Some(Composite {
        plan: Arc::new(|_, _| {
            vec![ChildSpec {
                key: Some(IntentKey::new("missing-sibling-child").expect("key")),
                capability: CapabilityName::new("no.such.sibling_child.v1").expect("cap"),
                arguments: json!({}),
                background: false,
                after: Vec::new(),
                authority: None,
            }]
            .into()
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder.register(failing_sibling).expect("failing_sibling");

    // Outer composite A: waited `mid` child (Settle) + unwaited `fail_sibling` (Refuse).
    let mut outer_refuse = CapabilityDecl::new(
        CapabilityName::new("t.outer_refuse.v1").expect("cap"),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(exec.clone()),
        "t",
    );
    outer_refuse.composite = Some(Composite {
        plan: Arc::new(|_, _| crate::Planned {
            children: vec![
                ChildSpec {
                    key: Some(IntentKey::new("mid").expect("key")),
                    capability: CapabilityName::new("t.mid.v1").expect("cap"),
                    arguments: json!({"machine": "m-refuse"}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                },
                ChildSpec {
                    key: Some(IntentKey::new("sib").expect("key")),
                    capability: CapabilityName::new("t.fail_sibling.v1").expect("cap"),
                    arguments: json!({}),
                    background: false,
                    after: Vec::new(),
                    authority: None,
                },
            ],
            wait_for: vec![IntentKey::new("mid").expect("key")],
            stages: None,
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder.register(outer_refuse).expect("outer_refuse");

    // Outer composite B: waited `mid` child (Settle) only, so dispatch succeeds and the outer
    // transaction can fail on commit.
    let mut outer_commit_fail = CapabilityDecl::new(
        CapabilityName::new("t.outer_commit_fail.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(exec),
        "t",
    );
    outer_commit_fail.composite = Some(Composite {
        plan: Arc::new(|_, _| crate::Planned {
            children: vec![ChildSpec {
                key: Some(IntentKey::new("mid").expect("key")),
                capability: CapabilityName::new("t.mid.v1").expect("cap"),
                arguments: json!({"machine": "m-commit"}),
                background: false,
                after: Vec::new(),
                authority: None,
            }],
            wait_for: vec![IntentKey::new("mid").expect("key")],
            stages: None,
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    builder
        .register(outer_commit_fail)
        .expect("outer_commit_fail");

    // Configure a built-in bundle digest so `pinned.bundle` is `Some(...)` and any stray
    // `insert_record` during nested settlement would populate `live_by_bundle` as well.
    let builtin_digest = sw_digest::digest::<sw_digest::Bundle>(r#"{"bundle":"builtin-test"}"#)
        .expect("bundle digest");
    let registry = builder.build().expect("registry");

    let (mut kernel, _) = Kernel::open(
        &path,
        registry.clone(),
        test_policy(),
        KernelConfig {
            builtin: Some(crate::bundle::Builtin {
                reference: "builtin-test@1.0.0".into(),
                digest: builtin_digest,
            }),
            ..KernelConfig::default()
        },
        Box::new(crate::id::RngIds::seeded(29)),
        now,
    )
    .expect("open");

    let by_last_seq_before = kernel.core.records.by_last_seq().clone();
    let live_by_bundle_before = kernel.core.records.live_by_bundle().clone();
    let records_len_before = kernel.core.records.len();

    // Case A: nested OnRefusal::Settle followed by outer sibling refusal.
    let err = kernel
        .submit(intent("t.outer_refuse.v1", "k-outer-refuse", "m1"), now)
        .expect_err("outer sibling must refuse");
    assert!(matches!(err, KernelError::Refused(_)), "{err:?}");
    assert_eq!(kernel.core.records.len(), records_len_before);
    assert_eq!(
        kernel.core.records.by_last_seq(),
        &by_last_seq_before,
        "records.by_last_seq must not gain phantom entries after nested settlement + outer refusal"
    );
    assert_eq!(
        kernel.core.records.live_by_bundle(),
        &live_by_bundle_before,
        "records.live_by_bundle must not gain phantom entries after nested settlement + outer refusal"
    );

    // Case B: nested OnRefusal::Settle followed by outer transaction commit failure.
    let err = kernel
        .transact(|core, tx| {
            let mut item = intent("t.outer_commit_fail.v1", "k-outer-commit", "m2");
            crate::delegation::admit_intent_delegation(core, tx, &mut item, now)?;
            crate::observability::submit_with_cause(core, tx, item, false, None, now)?;
            assert!(
                !core.pending.is_empty(),
                "outer parent and settled child must be staged before simulated failure"
            );
            Err::<(), Abort>(Abort::Store(StoreError::Statement(
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                    Some("simulated outer commit failure".into()),
                ),
            )))
        })
        .expect_err("outer commit must fail");
    assert!(matches!(err, KernelError::Store(_)), "{err:?}");
    assert_eq!(kernel.core.records.len(), records_len_before);
    assert_eq!(
        kernel.core.records.by_last_seq(),
        &by_last_seq_before,
        "records.by_last_seq must not gain phantom entries after nested settlement + outer commit failure"
    );
    assert_eq!(
        kernel.core.records.live_by_bundle(),
        &live_by_bundle_before,
        "records.live_by_bundle must not gain phantom entries after nested settlement + outer commit failure"
    );
}

#[test]
fn real_sqlite_full_aborts_mixed_batch_and_allows_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("swd.db");
    let now: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut builder = RegistryBuilder::new(1);
    let ok = CapabilityDecl::new(
        CapabilityName::new("t.ok.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(Noop)),
        "t",
    );
    builder.register(ok).expect("ok");

    let registry = builder.build().expect("registry");

    let (mut kernel, _) = Kernel::open(
        &path,
        registry.clone(),
        test_policy(),
        KernelConfig::default(),
        Box::new(crate::id::RngIds::seeded(31)),
        now,
    )
    .expect("open");

    // Cap SQLite at its current page count so real C SQLite raises SQLITE_FULL during the batch
    // when a large entry forces page allocation.
    let current_pages: i64 = kernel
        .transact(|_, tx| {
            let pages: i64 = tx
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .map_err(StoreError::from)?;
            tx.execute_batch(&format!("PRAGMA max_page_count = {pages};"))
                .map_err(StoreError::from)?;
            Ok(pages)
        })
        .expect("cap max_page_count");

    let big_pad = "x".repeat(64 * 1024);
    let make_batch = || {
        let mut large = intent("t.ok.v1", "k-big", "m2");
        large.arguments = json!({"machine": "m2", "pad": big_pad});
        vec![
            (intent("t.ok.v1", "k-first", "m1"), None),
            (intent("no.such.cap.v1", "k-bad", "m0"), None),
            (large, None),
        ]
    };

    let err = kernel
        .submit_batch(make_batch(), now)
        .expect_err("real SQLite SQLITE_FULL must fail the whole batch");
    assert!(
        matches!(err, KernelError::Store(ref e) if e.to_string().contains("full") || e.to_string().contains("SQLITE_FULL")),
        "expected SQLite full error, got {err:?}"
    );

    let scope = crate::intent::Scope::root("p1@host".parse().expect("principal"));
    for k in ["k-first", "k-bad", "k-big"] {
        assert_eq!(
            kernel.by_key(&scope, &IntentKey::new(k).expect("key")),
            None,
            "{k} must roll back on real SQLite SQLITE_FULL"
        );
    }
    assert!(kernel.core.pending.is_empty());

    // Lift the page limit and retry: the entire mixed batch commits cleanly (items 0 & 2 succeed,
    // item 1 is refused individually).
    kernel
        .transact(|_, tx| {
            tx.execute_batch(&format!(
                "PRAGMA max_page_count = {};",
                current_pages + 1024
            ))
            .map_err(StoreError::from)?;
            Ok(())
        })
        .expect("restore max_page_count");

    let results = kernel
        .submit_batch(make_batch(), now)
        .expect("retry after lifting max_page_count must commit");
    assert!(matches!(results[0], Ok(Submitted::Accepted { .. })));
    assert!(results[1].is_err());
    assert!(matches!(results[2], Ok(Submitted::Accepted { .. })));
    drop(kernel);

    let (reopened, _) = Kernel::open(
        &path,
        registry,
        test_policy(),
        KernelConfig::default(),
        Box::new(crate::id::RngIds::seeded(32)),
        now + SignedDuration::from_secs(1),
    )
    .expect("reopen");
    assert!(
        reopened
            .by_key(&scope, &IntentKey::new("k-first").expect("key"))
            .is_some()
    );
    assert!(
        reopened
            .by_key(&scope, &IntentKey::new("k-big").expect("key"))
            .is_some()
    );
    assert!(
        reopened
            .by_key(&scope, &IntentKey::new("k-bad").expect("key"))
            .is_none()
    );
}
