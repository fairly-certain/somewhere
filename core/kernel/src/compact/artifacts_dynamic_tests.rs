//! Dynamic View replay claim, `claim_subjects`, and evidence-bearing observer tests (finding #3).

use serde_json::{Map, json};

use super::artifacts_regression_tests::{
    aggressive_policy, append_op, artifact_refs_file, dynamic_views_with_subjects, open_reg_kernel,
    regression_registry, run_with_parent,
};
use super::artifacts_tests::{artifact_refs_in_store, at_hours, base_time, insert_artifact};
use super::{prune_settled_artifacts, reclaim_store_offline};
use crate::entry::{ArtifactRef, Body, ResultRecorded};
use crate::id::EvidenceId;
use crate::state::TerminalKind;

#[test]
fn protects_dynamic_evidence_and_subjects_in_retained_artifacts_online_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic-evidence.db");
    let ev_obs;
    let ev_fallback;
    let ev_subjects;

    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), base_time());

        // 1. Evidence-bearing observer storing claims solely inside retained artifact[0],
        //    with brief non-empty inline output and NO output_artifact marker.
        ev_obs = EvidenceId::from_parts(base_time(), 701);
        let obs_digest = sw_digest::digest::<sw_digest::Payload>(r#"{"claims":[]}"#).unwrap();
        let op_obs = append_op(
            &mut kernel,
            8301,
            "obs-evidence",
            "work.observer.evidence.v1",
            None,
            vec![Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "observed".into(),
                artifacts: vec![ArtifactRef {
                    reference: ev_obs,
                    content: obs_digest,
                    bytes: 2048,
                }],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Map::from_iter([("verdict".into(), json!("ok"))]),
            })],
            true,
        );
        insert_artifact(&mut kernel, ev_obs, op_obs, base_time(), 2048, None);

        // 2a. Non-evidence op whose Result has empty output AND JSON artifact holding /claims -> protected.
        ev_fallback = EvidenceId::from_parts(base_time(), 702);
        let fb_art = insert_json_artifact(
            &mut kernel,
            ev_fallback,
            crate::id::OperationId::from_parts(base_time(), 8302),
            r#"{"claims":[]}"#,
        );
        let _op_fb = append_op(
            &mut kernel,
            8302,
            "fallback-art",
            "work.task.run.v1",
            None,
            vec![Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![fb_art],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Map::new(),
            })],
            true,
        );

        // 2b. Non-evidence op whose Result has empty output AND non-JSON artifact -> pruned.
        let ev_fallback_plain = EvidenceId::from_parts(base_time(), 705);
        let op_fb_plain = append_op(
            &mut kernel,
            8305,
            "fallback-art-plain",
            "work.task.run.v1",
            None,
            vec![Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![ArtifactRef {
                    reference: ev_fallback_plain,
                    content: obs_digest,
                    bytes: 2048,
                }],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Map::new(),
            })],
            true,
        );
        insert_artifact(
            &mut kernel,
            ev_fallback_plain,
            op_fb_plain,
            base_time(),
            2048,
            None,
        );

        // 3. Non-evidence op emitting dynamic.subjects (/claim_subjects) pointer.
        let op_subj = run_with_parent(
            &mut kernel,
            "work.task.run.v1",
            "subj-only",
            None,
            Map::from_iter([("claim_subjects".into(), json!(["machine/m1"]))]),
            base_time(),
        );
        ev_subjects = EvidenceId::from_parts(base_time(), 703);
        insert_artifact(&mut kernel, ev_subjects, op_subj, base_time(), 2048, None);

        // 4. Plain op with no evidence, no dynamic pointers, no result.artifacts -> pruned.
        let op_plain = run_with_parent(
            &mut kernel,
            "work.task.run.v1",
            "plain-dyn",
            None,
            Map::from_iter([("hello".into(), json!("world"))]),
            base_time(),
        );
        let ev_plain = EvidenceId::from_parts(base_time(), 704);
        insert_artifact(&mut kernel, ev_plain, op_plain, base_time(), 2048, None);

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 2);

        let mut expected = vec![
            ev_obs.to_string(),
            ev_fallback.to_string(),
            ev_subjects.to_string(),
        ];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    let mut expected = vec![
        ev_obs.to_string(),
        ev_fallback.to_string(),
        ev_subjects.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}

fn insert_json_artifact(
    kernel: &mut crate::kernel::Kernel,
    art_ref: EvidenceId,
    op: crate::id::OperationId,
    body_json: &str,
) -> ArtifactRef {
    let owner = kernel.daemon().0.to_string();
    let digest = sw_digest::digest::<sw_digest::Payload>(body_json).unwrap();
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
                    i64::try_from(body_json.len()).unwrap(),
                    body_json.as_bytes(),
                    base_time().to_string(),
                    owner,
                ],
            )?;
            Ok(())
        })
        .unwrap();
    ArtifactRef {
        reference: art_ref,
        content: digest,
        bytes: u64::try_from(body_json.len()).unwrap(),
    }
}

#[test]
fn protects_non_evidence_retained_artifacts_holding_dynamic_claims_or_subjects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dynamic-non-evidence.db");
    let ev_claims = EvidenceId::from_parts(base_time(), 801);
    let ev_subjects = EvidenceId::from_parts(base_time(), 802);
    let ev_stdout = EvidenceId::from_parts(base_time(), 803);
    let ev_null_claims = EvidenceId::from_parts(base_time(), 804);

    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), base_time());

        let mk_non_evidence = |k: &mut crate::kernel::Kernel, seed, key, ev, body: &str| {
            let op = crate::id::OperationId::from_parts(base_time(), seed);
            let art = insert_json_artifact(k, ev, op, body);
            let mut entries = vec![
                crate::entry::NewEntry::new(
                    op,
                    base_time(),
                    Body::Accepted(Box::new(crate::entry::Accepted {
                        decision: crate::id::DecisionId::from_parts(base_time(), seed),
                        pinned: crate::generation::Generations::default(),
                        principal: "alice@host".parse().unwrap(),
                        delegation: None,
                        key: crate::principal::IntentKey::new(key).unwrap(),
                        capability: crate::principal::CapabilityName::new("work.task.run.v1")
                            .unwrap(),
                        payload_digest: sw_digest::digest::<sw_digest::Payload>("{}").unwrap(),
                        context: Default::default(),
                        cause_cursor: None,
                        hops: None,
                        borrowed_leases: Vec::new(),
                    })),
                )
                .unwrap(),
                crate::entry::NewEntry::new(
                    op,
                    base_time(),
                    Body::Intent(crate::entry::IntentRecorded {
                        effect: crate::state::EffectClass::IdempotentWrite,
                        arguments: json!({}),
                        parent: None,
                        expires: None,
                        leases: vec![],
                        restart_limit: None,
                        retention: crate::state::Retention::Full,
                        background: false,
                        schedule: None,
                        owner: None,
                    }),
                )
                .unwrap(),
                crate::entry::NewEntry::new(
                    op,
                    base_time(),
                    Body::EffectBegun(crate::entry::EffectBegun {
                        provider: "test".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::ZERO,
                    }),
                )
                .unwrap(),
                crate::entry::NewEntry::new(
                    op,
                    base_time(),
                    Body::Result(ResultRecorded {
                        state: TerminalKind::Succeeded,
                        summary: "ok".into(),
                        artifacts: vec![art],
                        error: None,
                        last_entry: None,
                        sealed: None,
                        output_artifact: None,
                        diagnostic_artifact: None,
                        // Non-empty inline output WITHOUT /claims or /claim_subjects.
                        output: Map::from_iter([("status".into(), json!("done"))]),
                    }),
                )
                .unwrap(),
                crate::entry::NewEntry::new(
                    op,
                    base_time(),
                    Body::Settled(crate::entry::Settled {
                        leases_released: vec![],
                        resource_generation: None,
                    }),
                )
                .unwrap(),
            ];
            k.append_for_test(std::mem::take(&mut entries)).unwrap();
        };

        mk_non_evidence(
            &mut kernel,
            8501,
            "ne-claims",
            ev_claims,
            r#"{"claims":[{"subject":"m/1"}]}"#,
        );
        mk_non_evidence(
            &mut kernel,
            8502,
            "ne-subjects",
            ev_subjects,
            r#"{"claim_subjects":["m/2"]}"#,
        );
        mk_non_evidence(
            &mut kernel,
            8503,
            "ne-stdout",
            ev_stdout,
            r#"{"stdout":"just logs"}"#,
        );
        mk_non_evidence(
            &mut kernel,
            8504,
            "ne-null",
            ev_null_claims,
            r#"{"claims":null}"#,
        );

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 2);

        let mut expected = vec![ev_claims.to_string(), ev_subjects.to_string()];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    // Offline reclaim agrees: claims and claim_subjects survive.
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    let mut expected = vec![ev_claims.to_string(), ev_subjects.to_string()];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}

#[test]
fn rfc6901_to_sqlite_path_handles_escapes_and_fails_closed() {
    use super::artifacts::rfc6901_to_sqlite_path;

    assert_eq!(
        rfc6901_to_sqlite_path("/claims").as_deref(),
        Some(r#"$."claims""#)
    );
    assert_eq!(
        rfc6901_to_sqlite_path("/a~1b/c~0d/e\"f/g\\h").as_deref(),
        Some(r#"$."a/b"."c~d"."e\"f"."g\\h""#)
    );
    assert_eq!(rfc6901_to_sqlite_path("/~01").as_deref(), Some(r#"$."~1""#));
    assert_eq!(rfc6901_to_sqlite_path(""), None);
    assert_eq!(rfc6901_to_sqlite_path("claims"), None);
    assert_eq!(rfc6901_to_sqlite_path("/bad~2escape"), None);
    assert_eq!(rfc6901_to_sqlite_path("/items/0/claims"), None);

    // Verify bundled SQLite JSON1 actually interprets escaped keys in `$."..."` paths.
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    let doc = r#"{"a/b":{"c~d":{"e\"f":{"g\\h":[1]}}}}"#;
    let path = rfc6901_to_sqlite_path("/a~1b/c~0d/e\"f/g\\h").unwrap();
    let kind: Option<String> = conn
        .query_row("SELECT json_type(?1, ?2)", [doc, path.as_str()], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(kind.as_deref(), Some("array"));
}
