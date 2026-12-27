//! Offline typed-journal fold & corrupt-entry regression tests (finding #6).

use jiff::SignedDuration;
use serde_json::Map;

use super::artifacts_offline_tests::{append_settled_synthetic, artifact_refs};
use super::artifacts_tests::{
    at_hours, base_time, insert_artifact, open_kernel, test_registry, test_views,
};
use super::{ArtifactRetention, reclaim_store_offline};
use crate::entry::{Body, ResultRecorded};
use crate::id::EvidenceId;
use crate::kernel::KernelConfig;
use crate::state::{EffectClass, Retention, TerminalKind};

#[test]
fn offline_reclaim_protects_corrupt_settled_and_malformed_intent_or_missing_result() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("corrupt-fold.db");
    let ev_corrupt_settled = EvidenceId::from_parts(base_time(), 401);
    let ev_malformed_intent = EvidenceId::from_parts(base_time(), 402);
    let ev_missing_result = EvidenceId::from_parts(base_time(), 403);
    let ev_prunable = EvidenceId::from_parts(base_time(), 404);

    {
        let mut kernel = open_kernel(&path, KernelConfig::default(), base_time());

        // 1. Corrupt `settled` JSON payload (passes naive MAX(seq) heuristics, fails typed fold).
        let op_bad_settled = append_settled_synthetic(
            &mut kernel,
            9301,
            "bad-settled",
            "work.task.run.v1",
            EffectClass::IdempotentWrite,
            Retention::Full,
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
        );
        kernel
            .store
            .full(|tx| {
                tx.execute(
                    "UPDATE entries SET body = '{corrupt_settled' WHERE operation = ?1 AND kind = 'settled'",
                    [op_bad_settled.to_string()],
                )?;
                Ok(())
            })
            .unwrap();
        insert_artifact(
            &mut kernel,
            ev_corrupt_settled,
            op_bad_settled,
            base_time(),
            1024,
            None,
        );

        // 2. Malformed `intent` JSON payload (valid JSON object missing required fields).
        let op_bad_intent = append_settled_synthetic(
            &mut kernel,
            9302,
            "bad-intent",
            "work.task.run.v1",
            EffectClass::IdempotentWrite,
            Retention::Full,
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
        );
        kernel
            .store
            .full(|tx| {
                tx.execute(
                    "UPDATE entries SET body = '{\"retention\":\"full\"}' WHERE operation = ?1 AND kind = 'intent'",
                    [op_bad_intent.to_string()],
                )?;
                Ok(())
            })
            .unwrap();
        insert_artifact(
            &mut kernel,
            ev_malformed_intent,
            op_bad_intent,
            base_time(),
            1024,
            None,
        );

        // 3. Journal with `settled` entry but NO `result` entry (invalid fold).
        let op_no_result = append_settled_synthetic(
            &mut kernel,
            9303,
            "no-result",
            "work.task.run.v1",
            EffectClass::IdempotentWrite,
            Retention::Full,
            vec![],
        );
        insert_artifact(
            &mut kernel,
            ev_missing_result,
            op_no_result,
            base_time(),
            1024,
            None,
        );

        // 4. Valid settled Full op (prunable).
        let op_ok = append_settled_synthetic(
            &mut kernel,
            9304,
            "ok-fold",
            "work.task.run.v1",
            EffectClass::IdempotentWrite,
            Retention::Full,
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
        );
        insert_artifact(&mut kernel, ev_prunable, op_ok, base_time(), 1024, None);
    }

    let report = reclaim_store_offline(
        &path,
        &test_registry(),
        &test_views(),
        &[],
        at_hours(24 * 10),
        ArtifactRetention {
            max_age: Some(SignedDuration::ZERO),
            max_bytes: Some(0),
            batch_limit: 0,
        },
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 1);

    let mut expected = [
        ev_corrupt_settled.to_string(),
        ev_malformed_intent.to_string(),
        ev_missing_result.to_string(),
    ];
    expected.sort();
    assert_eq!(artifact_refs(&path), expected);
}
