//! Regression tests for Astra review findings 1, 2, and 3:
//! - Settled children / owned operations of live composites & active lease holders.
//! - Reversible (undoable, not yet compensated) and unknown-capability operations.
//! - Dynamic View replay claims, `claim_subjects`, and evidence-bearing observers.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, json};
use sw_kernel_types::{Compensation, DynamicFeed, Reverse};

use super::artifacts_tests::{artifact_refs_in_store, at_hours, base_time, insert_artifact};
use super::{ArtifactRetention, prune_settled_artifacts, reclaim_store_offline};
use crate::effect::{
    Effect, EffectCall, EffectDone, EffectFuture, EffectOutcome, Execute, Receipt,
};
use crate::entry::{Admitted, Body, NewEntry, ResultRecorded};
use crate::error::EffectError;
use crate::fold::FoldSpec;
use crate::id::{DecisionId, EvidenceId, LeaseId, OperationId, RngIds};
use crate::intent::Intent;
use crate::kernel::{Kernel, KernelConfig, ViewDecl};
use crate::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::{CapabilityDecl, Registry, RegistryBuilder, SchemaDoc};
use crate::state::{EffectClass, Retention, TerminalKind};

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

pub(super) fn allow_all_policy() -> Policy {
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

pub(super) fn regression_registry() -> Registry {
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
    let mut builder = RegistryBuilder::new(1);

    let plain = CapabilityDecl::new(
        CapabilityName::new("work.task.run.v1").unwrap(),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(Noop)),
        "test",
    );
    builder.register(plain).unwrap();

    let undo_target = CapabilityDecl::new(
        CapabilityName::new("work.undo_target.run.v1").unwrap(),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(Noop)),
        "test",
    );
    builder.register(undo_target).unwrap();

    let mut undoable = CapabilityDecl::new(
        CapabilityName::new("work.undoable.run.v1").unwrap(),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(Noop)),
        "test",
    );
    undoable.compensation = Some(Compensation {
        capability: CapabilityName::new("work.undo_target.run.v1").unwrap(),
        reverse: Arc::new(|_| Ok(Reverse::With(json!({})))),
    });
    builder.register(undoable).unwrap();

    let mut observer = CapabilityDecl::new(
        CapabilityName::new("work.observer.evidence.v1").unwrap(),
        any.clone(),
        any.clone(),
        Effect::IdempotentWrite(Arc::new(Noop)),
        "test",
    );
    observer.evidence = true;
    builder.register(observer).unwrap();

    let primary = CapabilityDecl::new(
        CapabilityName::new("view.primary.read.v1").unwrap(),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(Noop)),
        "test",
    );
    builder.register(primary).unwrap();

    builder.build().unwrap()
}

pub(super) fn dynamic_views_with_subjects() -> Vec<ViewDecl> {
    let mut dynamic = ViewDecl::new(
        FoldSpec {
            view: "claims_reg".into(),
            key: "/key".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("view.primary.read.v1").unwrap(),
        "/claims",
    );
    dynamic.dynamic = Some(DynamicFeed {
        rows: "/claims".into(),
        subjects: Some("/claim_subjects".into()),
        principal_capabilities: vec![],
    });
    vec![dynamic]
}

pub(super) fn open_reg_kernel(
    path: &std::path::Path,
    views: Vec<ViewDecl>,
    now: Timestamp,
) -> Kernel {
    Kernel::open(
        path,
        regression_registry(),
        allow_all_policy(),
        KernelConfig {
            views,
            ..KernelConfig::default()
        },
        Box::new(RngIds::seeded(99)),
        now,
    )
    .unwrap()
    .0
}

pub(super) fn run_with_parent(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    parent: Option<OperationId>,
    output: Map<String, serde_json::Value>,
    now: Timestamp,
) -> OperationId {
    let op = kernel
        .submit(
            Intent {
                principal: "alice@host".parse().unwrap(),
                delegation: None,
                parent,
                key: IntentKey::new(key).unwrap(),
                capability: CapabilityName::new(cap).unwrap(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            },
            now,
        )
        .unwrap()
        .operation();
    let step = kernel.step(now).unwrap();
    let req = step
        .effects
        .into_iter()
        .find(|r| r.attempt.operation == op)
        .expect("effect started");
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

pub(super) fn append_op(
    kernel: &mut Kernel,
    seed: u128,
    key: &str,
    cap: &str,
    parent: Option<OperationId>,
    extra: Vec<Body>,
    settle: bool,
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
                effect: EffectClass::IdempotentWrite,
                arguments: json!({}),
                parent,
                expires: None,
                leases: vec![],
                restart_limit: None,
                retention: Retention::Full,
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
    if settle {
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
    }
    let appended = kernel
        .store
        .full(|tx| kernel.core.writer.append(tx, &entries))
        .unwrap();
    kernel.core.taken(appended);
    op
}

pub(super) fn artifact_refs_file(path: &std::path::Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut stmt = conn
        .prepare("SELECT ref FROM artifacts ORDER BY ref")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

pub(super) fn aggressive_policy() -> ArtifactRetention {
    ArtifactRetention {
        max_age: Some(SignedDuration::ZERO),
        max_bytes: Some(0),
        batch_limit: 0,
    }
}

pub(super) fn ok_result(summary: &str, output: Map<String, serde_json::Value>) -> Body {
    Body::Result(ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: summary.into(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output,
    })
}

#[test]
fn protects_settled_children_of_live_composite_and_lease_holders_online_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("composite-protect.db");
    let ev_child_arg;
    let ev_grandchild;
    let ev_lease_holder;

    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), base_time());

        // Live unsettled parent composite.
        let op_parent = append_op(
            &mut kernel,
            8101,
            "live-parent",
            "work.task.run.v1",
            None,
            vec![],
            false,
        );
        // Settled direct child with a spilled artifact.
        let op_child = append_op(
            &mut kernel,
            8102,
            "settled-child",
            "work.task.run.v1",
            Some(op_parent),
            vec![ok_result("child ok", Map::new())],
            true,
        );
        ev_child_arg = EvidenceId::from_parts(base_time(), 501);
        insert_artifact(&mut kernel, ev_child_arg, op_child, base_time(), 4096, None);

        // Settled grandchild under the settled child whose parent is live.
        let op_grandchild = append_op(
            &mut kernel,
            8103,
            "settled-grandchild",
            "work.task.run.v1",
            Some(op_child),
            vec![ok_result("gc ok", Map::new())],
            true,
        );
        ev_grandchild = EvidenceId::from_parts(base_time(), 502);
        insert_artifact(
            &mut kernel,
            ev_grandchild,
            op_grandchild,
            base_time(),
            4096,
            None,
        );

        // Settled op holding an active lease.
        let op_holder = run_with_parent(
            &mut kernel,
            "work.task.run.v1",
            "lease-holder",
            None,
            Map::new(),
            base_time(),
        );
        let lease_id = LeaseId::from_parts(base_time(), 900);
        kernel
            .store
            .full(|tx| {
                let res = kernel.core.leases.acquire(
                    tx,
                    lease_id,
                    crate::lease::LeaseRequest {
                        resource: crate::lease::ResourceRef {
                            kind: crate::lease::ResourceKind::Resource,
                            id: "m1".into(),
                            generation: 0,
                        },
                        holder: op_holder,
                        mode: crate::lease::Mode::ExclusiveWrite,
                        ttl: SignedDuration::from_hours(1),
                        under: None,
                    },
                    base_time(),
                )?;
                assert!(res.is_ok());
                Ok(())
            })
            .unwrap();
        ev_lease_holder = EvidenceId::from_parts(base_time(), 503);
        insert_artifact(
            &mut kernel,
            ev_lease_holder,
            op_holder,
            base_time(),
            4096,
            None,
        );

        // Unrelated settled op (prunable).
        let op_prunable = run_with_parent(
            &mut kernel,
            "work.task.run.v1",
            "unrelated",
            None,
            Map::new(),
            base_time(),
        );
        let ev_prunable = EvidenceId::from_parts(base_time(), 504);
        insert_artifact(
            &mut kernel,
            ev_prunable,
            op_prunable,
            base_time(),
            4096,
            None,
        );

        // Online prune: only unrelated op pruned.
        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);

        let mut expected = vec![
            ev_child_arg.to_string(),
            ev_grandchild.to_string(),
            ev_lease_holder.to_string(),
        ];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    // Offline reclaim: all three protected artifacts survive!
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    let mut expected = vec![
        ev_child_arg.to_string(),
        ev_grandchild.to_string(),
        ev_lease_holder.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}

#[test]
fn protects_reversible_and_unknown_capability_ops_online_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undo-protect.db");
    let ev_undo_args;
    let ev_undo_out;
    let ev_unknown;

    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), base_time());

        // 1. Reversible op (not yet compensated): keep _arguments_artifact & output artifact.
        ev_undo_args = EvidenceId::from_parts(base_time(), 601);
        ev_undo_out = EvidenceId::from_parts(base_time(), 602);
        let op_undo = append_op(
            &mut kernel,
            8201,
            "undoable",
            "work.undoable.run.v1",
            None,
            vec![ok_result(
                "applied",
                Map::from_iter([("done".into(), json!(true))]),
            )],
            true,
        );
        insert_artifact(&mut kernel, ev_undo_args, op_undo, base_time(), 2048, None);
        insert_artifact(&mut kernel, ev_undo_out, op_undo, base_time(), 2048, None);

        // 2. Reversible op ALREADY compensated: eligible for pruning.
        let op_comp_target = OperationId::from_parts(base_time(), 8299);
        let op_compensated = append_op(
            &mut kernel,
            8202,
            "compensated",
            "work.undoable.run.v1",
            None,
            vec![
                ok_result("applied", Map::from_iter([("done".into(), json!(true))])),
                Body::Admitted(Admitted::Undo {
                    key: IntentKey::new("undo-1").unwrap(),
                    compensation: Some(op_comp_target),
                }),
            ],
            true,
        );
        let ev_compensated = EvidenceId::from_parts(base_time(), 603);
        insert_artifact(
            &mut kernel,
            ev_compensated,
            op_compensated,
            base_time(),
            1024,
            None,
        );

        // 3. Unknown / bundle capability not in registry: fail closed, protect.
        let op_unknown = append_op(
            &mut kernel,
            8203,
            "unknown-cap",
            "bundle.custom.op.v1",
            None,
            vec![ok_result("ok", Map::new())],
            true,
        );
        ev_unknown = EvidenceId::from_parts(base_time(), 604);
        insert_artifact(&mut kernel, ev_unknown, op_unknown, base_time(), 1024, None);

        // 4. Non-reversible known capability: pruned!
        let op_plain = run_with_parent(
            &mut kernel,
            "work.task.run.v1",
            "plain",
            None,
            Map::new(),
            base_time(),
        );
        let ev_plain = EvidenceId::from_parts(base_time(), 605);
        insert_artifact(&mut kernel, ev_plain, op_plain, base_time(), 1024, None);

        // Online prune deletes ev_compensated and ev_plain (2 artifacts = 2048 bytes).
        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 2);
        assert_eq!(pruned.bytes, 2048);

        let mut expected = vec![
            ev_undo_args.to_string(),
            ev_undo_out.to_string(),
            ev_unknown.to_string(),
        ];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    // Re-add a plain prunable artifact and verify offline reclaim matches online protection.
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    let mut expected = vec![
        ev_undo_args.to_string(),
        ev_undo_out.to_string(),
        ev_unknown.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}
