//! Tests for tightened settled-artifact retention spill-marker guards:
//! - Ordinary `output_artifact` / `_output_artifact` / empty-output spills are pruned when
//!   older than `max_age` or over `max_bytes`, while dynamic-pointer-bearing spills stay safe.
//! - Malformed spill markers fail closed when a dynamic View is registered.
//! - `hydrate_result_output_bounded` returns `HydratedOutput::Unavailable` after pruning.

use jiff::SignedDuration;
use serde_json::{Map, json};
use sw_kernel_types::notify::NotificationRule;
use sw_kernel_types::principal::Delegation;

use super::artifacts_regression_tests::{
    aggressive_policy, allow_all_policy, artifact_refs_file, dynamic_views_with_subjects,
    regression_registry,
};
use super::artifacts_tests::{artifact_refs_in_store, at_hours, base_time};
use super::{ArtifactRetention, prune_settled_artifacts, reclaim_store_offline};
use crate::entry::{ArtifactRef, Body, NewEntry, ResultRecorded};
use crate::id::{DecisionId, EvidenceId, OperationId, RngIds};
use crate::kernel::{Kernel, KernelConfig, ViewDecl};
use crate::pipeline::hydrate::{HydratedOutput, hydrate_result_output_bounded};
use crate::principal::{CapabilityName, IntentKey};
use crate::state::{EffectClass, Retention, TerminalKind};

pub(super) fn open_custom(
    path: &std::path::Path,
    views: Vec<ViewDecl>,
    notifications: Vec<NotificationRule>,
) -> Kernel {
    Kernel::open(
        path,
        regression_registry(),
        allow_all_policy(),
        KernelConfig {
            views,
            notifications,
            ..KernelConfig::default()
        },
        Box::new(RngIds::seeded(77)),
        base_time(),
    )
    .unwrap()
    .0
}

pub(super) fn insert_json_artifact(
    kernel: &mut Kernel,
    art_ref: EvidenceId,
    op: OperationId,
    retained_at: jiff::Timestamp,
    body: &str,
) -> ArtifactRef {
    let owner = kernel.daemon().0.to_string();
    let digest = sw_digest::digest::<sw_digest::Payload>(body).unwrap();
    kernel
        .store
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
                    retained_at.to_string(),
                    owner,
                ],
            )?;
            Ok(())
        })
        .unwrap();
    ArtifactRef {
        reference: art_ref,
        content: digest,
        bytes: u64::try_from(body.len()).unwrap(),
    }
}

pub(super) fn append_settled_with(
    kernel: &mut Kernel,
    seed: u128,
    key: &str,
    cap: &str,
    delegation: Option<Delegation>,
    result: ResultRecorded,
    load_into_core: bool,
) -> OperationId {
    let op = OperationId::from_parts(base_time(), seed);
    let entries = vec![
        NewEntry::new(
            op,
            base_time(),
            Body::Accepted(Box::new(crate::entry::Accepted {
                decision: DecisionId::from_parts(base_time(), seed),
                pinned: crate::generation::Generations::default(),
                principal: "alice@host".parse().unwrap(),
                delegation,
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
                parent: None,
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
        NewEntry::new(op, base_time(), Body::Result(result)).unwrap(),
        NewEntry::new(
            op,
            base_time(),
            Body::Settled(crate::entry::Settled {
                leases_released: vec![],
                resource_generation: None,
            }),
        )
        .unwrap(),
    ];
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

pub(super) fn plain_result(
    output_artifact: Option<EvidenceId>,
    artifacts: Vec<ArtifactRef>,
    output: Map<String, serde_json::Value>,
) -> ResultRecorded {
    ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: "ok".into(),
        artifacts,
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact,
        diagnostic_artifact: None,
        output,
    }
}

#[test]
fn output_artifact_and_empty_output_pruned_unless_dynamic_pointers_present() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spills.db");
    let plain_body = r#"{"ok":true,"steps":["build","test"]}"#;
    let claims_empty_body = r#"{"claims":[]}"#;
    let subjects_body = r#"{"claim_subjects":["machine/m1"]}"#;
    let claims_row_body = r#"{"claims":[{"key":"k1"}]}"#;

    let ev_out_plain = EvidenceId::from_parts(base_time(), 1101);
    let ev_leg_str_plain = EvidenceId::from_parts(base_time(), 1102);
    let ev_out_obj_plain = EvidenceId::from_parts(base_time(), 1103);
    let ev_empty_plain = EvidenceId::from_parts(base_time(), 1104);

    let ev_out_claims = EvidenceId::from_parts(base_time(), 1111);
    let ev_leg_str_subj = EvidenceId::from_parts(base_time(), 1112);
    let ev_leg_obj_claims = EvidenceId::from_parts(base_time(), 1113);
    let ev_empty_claims = EvidenceId::from_parts(base_time(), 1114);

    let ev_byte_cap_plain = EvidenceId::from_parts(base_time(), 1121);
    let pruned_out_result = plain_result(Some(ev_out_plain), vec![], Map::new());

    {
        let mut kernel = open_custom(&path, dynamic_views_with_subjects(), vec![]);

        let mk = |k: &mut Kernel, seed, key, ev, body, res| {
            let op = OperationId::from_parts(base_time(), seed);
            insert_json_artifact(k, ev, op, base_time(), body);
            let appended_op =
                append_settled_with(k, seed, key, "work.task.run.v1", None, res, true);
            assert!(k.core.records.contains_key(&appended_op));
        };

        // Prunable plain spills.
        mk(
            &mut kernel,
            10_001,
            "out-plain",
            ev_out_plain,
            plain_body,
            pruned_out_result.clone(),
        );
        mk(
            &mut kernel,
            10_002,
            "leg-str-plain",
            ev_leg_str_plain,
            plain_body,
            plain_result(
                None,
                vec![],
                Map::from_iter([(
                    "_output_artifact".into(),
                    json!(ev_leg_str_plain.to_string()),
                )]),
            ),
        );
        mk(
            &mut kernel,
            10_003,
            "out-obj-plain",
            ev_out_obj_plain,
            plain_body,
            plain_result(
                None,
                vec![],
                Map::from_iter([(
                    "output_artifact".into(),
                    json!({"artifact": ev_out_obj_plain.to_string()}),
                )]),
            ),
        );
        let art_empty_plain = insert_json_artifact(
            &mut kernel,
            ev_empty_plain,
            OperationId::from_parts(base_time(), 10_004),
            base_time(),
            plain_body,
        );
        let op_empty_plain = append_settled_with(
            &mut kernel,
            10_004,
            "empty-plain",
            "work.task.run.v1",
            None,
            plain_result(None, vec![art_empty_plain], Map::new()),
            true,
        );
        assert!(kernel.core.records.contains_key(&op_empty_plain));

        // Protected dynamic-pointer spills.
        mk(
            &mut kernel,
            10_011,
            "out-claims",
            ev_out_claims,
            claims_empty_body,
            plain_result(Some(ev_out_claims), vec![], Map::new()),
        );
        mk(
            &mut kernel,
            10_012,
            "leg-str-subj",
            ev_leg_str_subj,
            subjects_body,
            plain_result(
                None,
                vec![],
                Map::from_iter([(
                    "_output_artifact".into(),
                    json!(ev_leg_str_subj.to_string()),
                )]),
            ),
        );
        mk(
            &mut kernel,
            10_013,
            "leg-obj-claims",
            ev_leg_obj_claims,
            claims_row_body,
            plain_result(
                None,
                vec![],
                Map::from_iter([(
                    "_output_artifact".into(),
                    json!({"artifact": ev_leg_obj_claims.to_string()}),
                )]),
            ),
        );
        let art_empty_claims = insert_json_artifact(
            &mut kernel,
            ev_empty_claims,
            OperationId::from_parts(base_time(), 10_014),
            base_time(),
            claims_empty_body,
        );
        let op_empty_claims = append_settled_with(
            &mut kernel,
            10_014,
            "empty-claims",
            "work.task.run.v1",
            None,
            plain_result(None, vec![art_empty_claims], Map::new()),
            true,
        );
        assert!(kernel.core.records.contains_key(&op_empty_claims));

        // Under 7d age and within generous byte cap -> everything stays.
        let keep_policy = ArtifactRetention {
            max_age: Some(SignedDuration::from_hours(7 * 24)),
            max_bytes: Some(1024 * 1024),
            batch_limit: 0,
        };
        let pruned_early = kernel
            .store
            .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(24), keep_policy))
            .unwrap();
        assert_eq!(pruned_early.count, 0);

        // Over 7d -> 4 plain spills pruned; 4 dynamic-pointer spills preserved.
        let pruned_age = kernel
            .store
            .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(8 * 24), keep_policy))
            .unwrap();
        assert_eq!(pruned_age.count, 4);

        // Hydrating the pruned `output_artifact` cleanly returns `HydratedOutput::Unavailable`.
        kernel
            .store
            .with_reader(|conn| {
                let hydrated =
                    hydrate_result_output_bounded(conn, &pruned_out_result, false, None, 4096);
                assert_eq!(hydrated, HydratedOutput::Unavailable);
                Ok(())
            })
            .unwrap();

        // Fresh plain spill over byte cap (within max_age) is also pruned.
        let op_cap = OperationId::from_parts(base_time(), 10_021);
        insert_json_artifact(
            &mut kernel,
            ev_byte_cap_plain,
            op_cap,
            at_hours(7 * 24),
            plain_body,
        );
        append_settled_with(
            &mut kernel,
            10_021,
            "byte-cap-plain",
            "work.task.run.v1",
            None,
            plain_result(Some(ev_byte_cap_plain), vec![], Map::new()),
            true,
        );
        assert!(kernel.core.records.contains_key(&op_cap));
        let cap_policy = ArtifactRetention {
            max_age: Some(SignedDuration::from_hours(30 * 24)),
            max_bytes: Some(0),
            batch_limit: 0,
        };
        let pruned_cap = kernel
            .store
            .full(|tx| prune_settled_artifacts(&kernel.core, tx, at_hours(8 * 24), cap_policy))
            .unwrap();
        assert_eq!(pruned_cap.count, 1);

        let mut expected = vec![
            ev_out_claims.to_string(),
            ev_leg_str_subj.to_string(),
            ev_leg_obj_claims.to_string(),
            ev_empty_claims.to_string(),
        ];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    // Offline reclaim agrees: re-insert plain spills (old) and confirm only those are deleted.
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        &[],
        at_hours(8 * 24),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    // Also prove offline deletion directly on a fresh plain spill.
    {
        let mut kernel = open_custom(&path, dynamic_views_with_subjects(), vec![]);
        let ev_off_plain = EvidenceId::from_parts(base_time(), 1130);
        let op_off = OperationId::from_parts(base_time(), 10_030);
        insert_json_artifact(&mut kernel, ev_off_plain, op_off, base_time(), plain_body);
        append_settled_with(
            &mut kernel,
            10_030,
            "offline-plain",
            "work.task.run.v1",
            None,
            plain_result(Some(ev_off_plain), vec![], Map::new()),
            false,
        );
        assert!(!kernel.core.records.contains_key(&op_off));
    }
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        &[],
        at_hours(8 * 24),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 1);

    let mut expected = vec![
        ev_out_claims.to_string(),
        ev_leg_str_subj.to_string(),
        ev_leg_obj_claims.to_string(),
        ev_empty_claims.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}

#[test]
fn malformed_spill_markers_fail_closed_only_with_dynamic_views() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malformed.db");
    let plain = r#"{"ok":true}"#;
    let mut protected = Vec::new();

    {
        let mut kernel = open_custom(&path, dynamic_views_with_subjects(), vec![]);
        for (idx, (key, marker)) in [
            ("num", ("_output_artifact", json!(123))),
            ("empty-str", ("output_artifact", json!(""))),
            (
                "empty-obj-art",
                ("_output_artifact", json!({"artifact": ""})),
            ),
            ("missing-art", ("output_artifact", json!({"other": "ev_x"}))),
            ("bool", ("output_artifact", json!(true))),
        ]
        .into_iter()
        .enumerate()
        {
            let seed = 11_000 + idx as u128;
            let ev = EvidenceId::from_parts(base_time(), 1200 + idx as u128);
            insert_json_artifact(
                &mut kernel,
                ev,
                OperationId::from_parts(base_time(), seed),
                base_time(),
                plain,
            );
            append_settled_with(
                &mut kernel,
                seed,
                key,
                "work.task.run.v1",
                None,
                plain_result(None, vec![], Map::from_iter([(marker.0.into(), marker.1)])),
                true,
            );
            protected.push(ev.to_string());
        }

        // Null marker is ignored, so plain artifact IS pruned.
        let ev_null = EvidenceId::from_parts(base_time(), 1250);
        insert_json_artifact(
            &mut kernel,
            ev_null,
            OperationId::from_parts(base_time(), 11_050),
            base_time(),
            plain,
        );
        append_settled_with(
            &mut kernel,
            11_050,
            "null-marker",
            "work.task.run.v1",
            None,
            plain_result(
                None,
                vec![],
                Map::from_iter([("_output_artifact".into(), serde_json::Value::Null)]),
            ),
            true,
        );

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);
        protected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), protected);
    }

    // Offline with dynamic view: all malformed markers remain protected.
    let kept = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(kept.artifacts_deleted, 0);

    // Offline with NO dynamic view: malformed markers are prunable.
    let cleared = reclaim_store_offline(
        &path,
        &regression_registry(),
        &[],
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(cleared.artifacts_deleted, protected.len());
    assert!(artifact_refs_file(&path).is_empty());
}
