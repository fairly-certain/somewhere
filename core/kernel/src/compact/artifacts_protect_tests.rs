//! Protection matrix tests for bounded settled-artifact retention pruning.

use jiff::SignedDuration;
use serde_json::{Map, json};

use super::artifacts_tests::{
    artifact_refs_in_store, at_hours, base_time, insert_artifact, make_intent, open_kernel,
    run_and_settle, test_views,
};
use super::{ArtifactRetention, prune_settled_artifacts};
use crate::entry::{Body, NewEntry, ResultRecorded};
use crate::id::{DecisionId, EvidenceId, OperationId};
use crate::kernel::{Kernel, KernelConfig};
use crate::principal::{CapabilityName, IntentKey};
use crate::state::{EffectClass, Retention, TerminalKind};

#[allow(clippy::too_many_arguments)]
fn append_synthetic_op(
    kernel: &mut Kernel,
    seed: u128,
    key: &str,
    cap: &str,
    effect: EffectClass,
    retention: Retention,
    extra: Vec<Body>,
    load_into_core: bool,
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
    if load_into_core {
        kernel.append_for_test(entries).unwrap();
    } else {
        kernel
            .store
            .full(|tx| kernel.core.writer.append(tx, &entries))
            .unwrap();
    }
    op
}

#[test]
fn protects_unsettled_latest_only_lineage_workspace_and_view_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let config = KernelConfig {
        views: test_views(),
        ..KernelConfig::default()
    };
    let mut kernel = open_kernel(&path, config, base_time());
    let mut protected = Vec::new();

    // 1. Open / unsettled operation.
    let op_open = kernel
        .submit(make_intent("work.task.run.v1", "open"), base_time())
        .unwrap()
        .operation();
    let _ = kernel.step(base_time()).unwrap();
    let ev_open = EvidenceId::from_parts(base_time(), 10);
    insert_artifact(&mut kernel, ev_open, op_open, base_time(), 500, None);
    protected.push(ev_open);

    // 2. Live LatestOnly recurring operation.
    let op_latest = run_and_settle(
        &mut kernel,
        "work.poll.latest.v1",
        "latest",
        Map::new(),
        base_time(),
    );
    let ev_latest = EvidenceId::from_parts(base_time(), 11);
    insert_artifact(&mut kernel, ev_latest, op_latest, base_time(), 500, None);
    protected.push(ev_latest);

    // 2b. Evicted LatestOnly operation carrying a settled entry (exercises SQLite retention guard).
    let op_latest_evicted = append_synthetic_op(
        &mut kernel,
        9001,
        "latest-evicted",
        "work.poll.latest.v1",
        EffectClass::RepeatableRead,
        Retention::LatestOnly,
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
        false,
    );
    let ev_latest_evicted = EvidenceId::from_parts(base_time(), 21);
    insert_artifact(
        &mut kernel,
        ev_latest_evicted,
        op_latest_evicted,
        base_time(),
        500,
        None,
    );
    protected.push(ev_latest_evicted);

    // 3. Eligible settled Full op carrying F33 derived_from lineage.
    let op_lineage = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "lineage",
        Map::new(),
        base_time(),
    );
    let ev_lineage = EvidenceId::from_parts(base_time(), 12);
    let derived = format!(
        r#"{{"instance":"gitlab","object":"mr/1","access":"sha256:{:064x}"}}"#,
        1
    );
    insert_artifact(
        &mut kernel,
        ev_lineage,
        op_lineage,
        base_time(),
        500,
        Some(&derived),
    );
    protected.push(ev_lineage);

    // 4. Primary View capability artifact.
    let op_view_pri = run_and_settle(
        &mut kernel,
        "view.primary.read.v1",
        "view-pri",
        Map::from_iter([("items".into(), json!([{"id": "i1"}]))]),
        base_time(),
    );
    let ev_view_pri = EvidenceId::from_parts(base_time(), 13);
    insert_artifact(
        &mut kernel,
        ev_view_pri,
        op_view_pri,
        base_time(),
        500,
        None,
    );
    protected.push(ev_view_pri);

    // 5. View update capability artifact.
    let op_view_upd = run_and_settle(
        &mut kernel,
        "view.update.write.v1",
        "view-upd",
        Map::from_iter([("items".into(), json!([{"id": "i2"}]))]),
        base_time(),
    );
    let ev_view_upd = EvidenceId::from_parts(base_time(), 14);
    insert_artifact(
        &mut kernel,
        ev_view_upd,
        op_view_upd,
        base_time(),
        500,
        None,
    );
    protected.push(ev_view_upd);

    // 6. Dynamic principal capability artifact.
    let op_dyn_cap = run_and_settle(
        &mut kernel,
        "view.dynamic.cap.v1",
        "dyn-cap",
        Map::new(),
        base_time(),
    );
    let ev_dyn_cap = EvidenceId::from_parts(base_time(), 15);
    insert_artifact(&mut kernel, ev_dyn_cap, op_dyn_cap, base_time(), 500, None);
    protected.push(ev_dyn_cap);

    // 7. Arbitrary capability emitting dynamic.rows (/claims) in its result.
    let op_dyn_rows = run_and_settle(
        &mut kernel,
        "view.dynamic.other.v1",
        "dyn-rows",
        Map::from_iter([("claims".into(), json!([{"id": "c1"}]))]),
        base_time(),
    );
    let ev_dyn_rows = EvidenceId::from_parts(base_time(), 16);
    insert_artifact(
        &mut kernel,
        ev_dyn_rows,
        op_dyn_rows,
        base_time(),
        500,
        None,
    );
    protected.push(ev_dyn_rows);

    // 8. Canonical `output_artifact` / legacy `_output_artifact`: plain spills are pruned,
    //    while spills whose JSON body carries a dynamic View pointer stay protected.
    let insert_json = |k: &mut Kernel, art_ref: EvidenceId, op: OperationId, body: &str| {
        let owner = k.daemon().0.to_string();
        let digest = sw_digest::digest::<sw_digest::Payload>(body).unwrap();
        k.store
            .full(|tx| {
                tx.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                     VALUES (?1, ?2, ?3, 'application/json', ?4, ?5, ?6, ?7, NULL)",
                    rusqlite::params![
                        art_ref.to_string(),
                        op.to_string(),
                        digest.to_string(),
                        i64::try_from(body.len()).unwrap(),
                        body.as_bytes(),
                        base_time().to_string(),
                        owner,
                    ],
                )?;
                Ok(())
            })
            .unwrap();
    };
    let ev_spill_dyn = EvidenceId::from_parts(base_time(), 17);
    let op_spill_dyn = append_synthetic_op(
        &mut kernel,
        9002,
        "spill-dyn",
        "work.spilled.run.v1",
        EffectClass::IdempotentWrite,
        Retention::Full,
        vec![Body::Result(ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "spilled".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: Some(ev_spill_dyn),
            diagnostic_artifact: None,
            output: Map::new(),
        })],
        true,
    );
    insert_json(&mut kernel, ev_spill_dyn, op_spill_dyn, r#"{"claims":[]}"#);
    protected.push(ev_spill_dyn);

    let ev_legacy_spill_dyn = EvidenceId::from_parts(base_time(), 18);
    let op_legacy_spill_dyn = run_and_settle(
        &mut kernel,
        "work.legacy_spill.run.v1",
        "legacy-spill-dyn",
        Map::from_iter([(
            "_output_artifact".into(),
            json!(ev_legacy_spill_dyn.to_string()),
        )]),
        base_time(),
    );
    insert_json(
        &mut kernel,
        ev_legacy_spill_dyn,
        op_legacy_spill_dyn,
        r#"{"claims":[{"id":"c2"}]}"#,
    );
    protected.push(ev_legacy_spill_dyn);

    let ev_spill_plain = EvidenceId::from_parts(base_time(), 22);
    let op_spill_plain = append_synthetic_op(
        &mut kernel,
        9004,
        "spill-plain",
        "work.spilled.run.v1",
        EffectClass::IdempotentWrite,
        Retention::Full,
        vec![Body::Result(ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "spilled-plain".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: Some(ev_spill_plain),
            diagnostic_artifact: None,
            output: Map::new(),
        })],
        true,
    );
    insert_json(
        &mut kernel,
        ev_spill_plain,
        op_spill_plain,
        r#"{"ok":true,"steps":["a"]}"#,
    );

    let op_legacy_spill_plain = run_and_settle(
        &mut kernel,
        "work.legacy_spill.run.v1",
        "legacy-spill-plain",
        Map::from_iter([("_output_artifact".into(), json!("ev_placeholder"))]),
        base_time(),
    );
    let ev_legacy_spill_plain = EvidenceId::from_parts(base_time(), 23);
    insert_artifact(
        &mut kernel,
        ev_legacy_spill_plain,
        op_legacy_spill_plain,
        base_time(),
        500,
        None,
    );

    // 9. Workspace committed step snapshot.
    let ev_ws = EvidenceId::from_parts(base_time(), 19);
    let op_ws = OperationId::from_parts(base_time(), 9003);
    insert_artifact(&mut kernel, ev_ws, op_ws, base_time(), 500, None);
    append_synthetic_op(
        &mut kernel,
        9003,
        "ws-step",
        "work.workspace.step.v1",
        EffectClass::IdempotentWrite,
        Retention::Full,
        vec![
            Body::Admitted(crate::entry::Admitted::Step {
                key: "step-1".into(),
                workspace: "ws-main".into(),
                generation: 1,
                touched: vec!["a.rs".into()],
                touched_count: 1,
                snapshot: Some(crate::workspace::SnapshotRef {
                    reference: ev_ws,
                    operation: op_ws,
                    content: sw_digest::digest::<sw_digest::Payload>(r#""snap""#).unwrap(),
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
        true,
    );
    protected.push(ev_ws);

    // 10. One genuinely prunable settled Full artifact.
    let op_prunable = run_and_settle(
        &mut kernel,
        "work.task.run.v1",
        "prunable",
        Map::new(),
        base_time(),
    );
    let ev_prunable = EvidenceId::from_parts(base_time(), 20);
    insert_artifact(
        &mut kernel,
        ev_prunable,
        op_prunable,
        base_time(),
        500,
        None,
    );

    // Aggressive policy: age 0s AND max_bytes 0 AND unlimited batch.
    let aggressive = ArtifactRetention {
        max_age: Some(SignedDuration::ZERO),
        max_bytes: Some(0),
        batch_limit: 0,
    };
    let pruned = kernel
        .store
        .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive))
        .unwrap();
    assert_eq!(
        pruned.count, 3,
        "only ev_prunable, ev_spill_plain, and ev_legacy_spill_plain may be deleted"
    );
    assert_eq!(
        pruned.bytes,
        500 + 500 + u64::try_from(r#"{"ok":true,"steps":["a"]}"#.len()).unwrap()
    );

    let mut expected: Vec<String> = protected.into_iter().map(|e| e.to_string()).collect();
    expected.sort();
    assert_eq!(artifact_refs_in_store(&kernel), expected);
}
