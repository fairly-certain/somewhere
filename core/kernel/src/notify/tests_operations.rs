//! Operation-settled notification lifecycle tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, json};

use super::*;
use crate::context::ContextId;
use crate::error::Code;
use crate::principal::CapabilityName;

#[test]
fn long_running_write_preserves_accepted_row_across_prune_and_alerts_on_settlement() {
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
    let path = dir.path().join("long-write.db");
    let schema = SchemaDoc::parse(r#"{"type":"object","additionalProperties":true}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("machines.deploy.v1").unwrap(),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(Arc::new(Noop)),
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
    let config = KernelConfig {
        notifications: vec![NotificationRule {
            id: "operation-settled".into(),
            source: RuleSource::Operations,
            key: "operation:{id}".into(),
            rows: String::new(),
            alert_when: Predicate(vec![
                Clause::Exists(Side::Previous),
                Clause::is_in(
                    Side::Previous,
                    "state",
                    &["accepted", "running", "waiting", "completing"],
                ),
                Clause::is_in(
                    Side::Current,
                    "state",
                    &[
                        "succeeded",
                        "failed",
                        "cancelled",
                        "faulted",
                        "outcome_unknown",
                    ],
                ),
            ]),
            keep: vec!["state".into()],
            show: vec!["state".into()],
            refetch: None,
            message: None,
            retain: Some(SignedDuration::from_hours(24)),
        }],
        ..KernelConfig::default()
    };

    let (mut kernel, _) = Kernel::open(
        &path,
        registry,
        policy,
        config,
        Box::new(RngIds::seeded(77)),
        at(0),
    )
    .unwrap();

    // Start long-running write at t=0; dispatch it so it remains running.
    let long_sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("long-write").unwrap(),
                capability: CapabilityName::new("machines.deploy.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(0),
        )
        .unwrap();
    let long_op = long_sub.operation();
    let long_req = kernel
        .step(at(0))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == long_op)
        .expect("long write dispatched");

    // 26 hours later, another write submits and settles, triggering notification pruning.
    let other_sub = kernel
        .submit(
            Intent {
                principal: "person@test".parse().unwrap(),
                delegation: None,
                parent: None,
                key: IntentKey::new("other-write").unwrap(),
                capability: CapabilityName::new("machines.deploy.v1").unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: ContextId::default(),
            },
            at(26 * 3600),
        )
        .unwrap();
    let other_op = other_sub.operation();
    let other_req = kernel
        .step(at(26 * 3600))
        .unwrap()
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == other_op)
        .expect("other write dispatched");
    kernel
        .effect_done(
            EffectDone {
                attempt: other_req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "test".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            at(26 * 3600 + 60),
        )
        .unwrap();

    assert!(
        kernel
            .core
            .router
            .as_ref()
            .unwrap()
            .fold
            .get(&format!("operation:{long_op}"))
            .is_some(),
        "in-flight accepted write must not expire before settlement"
    );

    // 30 hours later, the long-running write fails: its `previous` (`accepted`) must still
    // be intact so the settlement alert fires.
    kernel
        .effect_done(
            EffectDone {
                attempt: long_req.attempt,
                outcome: EffectOutcome::Ran(Err(EffectError::new(
                    Code::Failed,
                    crate::reason::Reason::new("TEST_BOOM"),
                    "boom",
                ))),
            },
            at(30 * 3600),
        )
        .unwrap();

    let page = kernel
        .view(
            ViewRequest {
                view: crate::notify::VIEW.into(),
                ..ViewRequest::default()
            },
            at(30 * 3600 + 1),
        )
        .unwrap();
    let row = page
        .rows
        .iter()
        .find(|r| r["subject"] == format!("operation:{long_op}"))
        .expect("settled long-running write must appear in notifications");
    assert_eq!(row["alert"], true);
    assert_eq!(row["previous"]["state"], "accepted");
    assert_eq!(row["current"]["state"], "failed");
}
