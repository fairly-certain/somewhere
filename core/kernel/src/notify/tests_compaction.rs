//! Notification compaction rollback safety and runtime rule retention refold tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, json};

use super::tests::{fields, finished, pipeline_router};
use super::*;
use crate::context::ContextId;
use crate::principal::CapabilityName;

#[test]
fn failed_compaction_transaction_does_not_mutate_live_router() {
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    struct Dummy;
    impl Execute for Dummy {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Err(EffectError::new(
                    crate::error::Code::Failed,
                    crate::reason::SW_EFFECT_FAILED,
                    "unused",
                ))
            })
        }
    }

    let allow_all = || {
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
    };

    let make_registry = || {
        let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
        let mut b = RegistryBuilder::new(1);
        b.register(CapabilityDecl::new(
            CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Dummy)),
            "gitlab",
        ))
        .unwrap();
        b.build().unwrap()
    };
    let make_config = || KernelConfig {
        notifications: vec![NotificationRule {
            id: "pipeline-finished".into(),
            source: RuleSource::Capability(
                CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            ),
            key: "{project}:pipeline:{pipeline}".into(),
            rows: "/pipelines".into(),
            alert_when: finished(),
            keep: Vec::new(),
            show: Vec::new(),
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_secs(60)),
        }],
        own: crate::own::OwnSchedules {
            heartbeat: false,
            compaction: true,
        },
        ..KernelConfig::default()
    };

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rollback.db");
    let (mut kernel, _) = Kernel::open(
        &path,
        make_registry(),
        allow_all(),
        make_config(),
        Box::new(RngIds::seeded(42)),
        at(0),
    )
    .unwrap();
    let compact_op = kernel
        .core
        .records
        .values()
        .find(|r| r.capability.as_str() == crate::compact::CAPABILITY)
        .map(|r| r.id)
        .expect("compaction operation must exist");

    let sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("p1").unwrap(),
                capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(0),
        )
        .unwrap();
    let req = kernel
        .step(at(0))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == sub.operation())
        .unwrap();
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output:
                        json!({"pipelines": [{"project": "p", "pipeline": 1, "status": "running"}]})
                            .as_object()
                            .cloned()
                            .unwrap(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            at(0),
        )
        .unwrap();
    assert_eq!(kernel.core.router.as_ref().unwrap().fold.len(), 1);

    // Trigger compaction due at t=120 (row from t=0 has expired past 60s retain), then abort
    // the transaction before commit: live `core.router` MUST NOT be mutated!
    let trigger = crate::entry::NewEntry::new(
        compact_op,
        at(120),
        crate::entry::Body::Admitted(crate::entry::Admitted::Trigger {
            key: None,
            subject: crate::state::WaitSubject::OperationTrigger(compact_op),
        }),
    )
    .unwrap();
    kernel.append_for_test(vec![trigger]).unwrap();
    let err = kernel.transact_for_test::<()>(|core, tx| {
        let _ = crate::own::compact(core, tx, compact_op, at(120))?;
        Err(crate::kernel::Abort::Refused(Box::new(
            crate::error::Refusal::new(
                crate::error::Code::Failed,
                crate::reason::SW_EFFECT_FAILED,
                "forced rollback after own::compact",
            ),
        )))
    });
    assert!(err.is_err(), "transaction must roll back");
    assert_eq!(
        kernel.core.router.as_ref().unwrap().fold.len(),
        1,
        "aborted compaction must leave live router untouched"
    );

    // Re-running compaction with a clean commit prunes the expired row from live `core.router`.
    let _ = kernel
        .transact_for_test(|core, tx| crate::own::compact(core, tx, compact_op, at(120)))
        .unwrap();
    assert_eq!(
        kernel.core.router.as_ref().unwrap().fold.len(),
        0,
        "committed compaction must prune expired router rows"
    );
}

#[test]
fn raising_notification_rule_retain_changes_digest_and_refolds_from_log() {
    use crate::effect::{
        Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
    };
    use crate::error::EffectError;
    use crate::id::RngIds;
    use crate::intent::Intent;
    use crate::kernel::{Kernel, KernelConfig, ViewRequest};
    use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
    use crate::principal::IntentKey;
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    let r60 = pipeline_router(Some(SignedDuration::from_secs(60)));
    let r120 = pipeline_router(Some(SignedDuration::from_secs(120)));
    assert_ne!(
        r60.digest().unwrap(),
        r120.digest().unwrap(),
        "changing rule retain must change Router::digest()"
    );

    struct Noop;
    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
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

    let at = |s: i64| {
        "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_secs(s)
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retain-refold.db");
    let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Noop)),
            "test",
        ))
        .unwrap();
    let registry = builder.build().unwrap();
    let policy = Policy {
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
    };
    let rule_with_retain = |secs: i64| NotificationRule {
        id: "pipeline-finished".into(),
        source: RuleSource::Capability(CapabilityName::new("gitlab.pipelines.observe.v1").unwrap()),
        key: "gitlab:{project}:pipeline:{pipeline}".into(),
        rows: "/pipelines".into(),
        alert_when: finished(),
        keep: Vec::new(),
        show: Vec::new(),
        refetch: None,
        message: None,
        retain: Some(SignedDuration::from_secs(secs)),
    };
    let config = KernelConfig {
        notifications: vec![rule_with_retain(60)],
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy,
        config,
        Box::new(RngIds::seeded(91)),
        at(0),
    )
    .unwrap();
    let run_read = |kernel: &mut Kernel, key: &str, status: &str, now: Timestamp| {
        let sub = kernel
            .submit(
                Intent {
                    principal: "person@test".parse().unwrap(),
                    delegation: None,
                    parent: None,
                    key: IntentKey::new(key).unwrap(),
                    capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                    arguments: json!({}),
                    expires: None,
                    preconditions: Vec::new(),
                    context: ContextId::default(),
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
            .expect("dispatched");
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "test".into(),
                        native: json!({}),
                        output: fields(
                            json!({"pipelines": [{"project": "p", "pipeline": 1, "status": status}]}),
                        ),
                        summary: "ok".into(),
                        resource_generation: None,
                    })),
                },
                now,
            )
            .unwrap();
    };

    // Under 60s retain, observations at t=0 (`running`) and t=90 (`success`) lose the
    // transition because t=0 expired before t=90 folded.
    run_read(&mut kernel, "r1", "running", at(0));
    run_read(&mut kernel, "r2", "success", at(90));
    let before = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(90),
        )
        .unwrap();
    assert_eq!(before.rows[0]["alert"], false);

    // Raising retain to 120s must refold from the log so the live alert is restored to
    // match fresh replay.
    kernel
        .upsert_notification_rules(vec![rule_with_retain(120)])
        .unwrap();
    let after = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(90),
        )
        .unwrap();
    assert_eq!(after.rows[0]["alert"], true);
    assert_eq!(after.rows[0]["previous"]["status"], "running");
}
