//! Regression tests verifying settled children of uncompensated reversible parents stay
//! protected until the parent records a compensation (online and offline).

use serde_json::Map;

use super::artifacts_regression_tests::{
    aggressive_policy, allow_all_policy, append_op, artifact_refs_file,
    dynamic_views_with_subjects, ok_result, open_reg_kernel, regression_registry,
};
use super::artifacts_tests::{artifact_refs_in_store, at_hours, base_time, insert_artifact};
use super::{prune_settled_artifacts, reclaim_store_offline};
use crate::entry::{Admitted, Body, NewEntry};
use crate::id::{EvidenceId, OperationId, RngIds};
use crate::kernel::{Kernel, KernelConfig};
use crate::principal::IntentKey;

#[test]
fn protects_children_of_uncompensated_reversible_parent_online_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("undo-child-protect.db");
    let ev_child = EvidenceId::from_parts(base_time(), 701);
    let ev_comp_child = EvidenceId::from_parts(base_time(), 702);
    let op_undo_parent;

    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), base_time());
        op_undo_parent = append_op(
            &mut kernel,
            8401,
            "undo-parent",
            "work.undoable.run.v1",
            None,
            vec![ok_result("applied", Map::new())],
            true,
        );
        let op_child = append_op(
            &mut kernel,
            8402,
            "exec-child",
            "work.task.run.v1",
            Some(op_undo_parent),
            vec![ok_result("stdout spilled", Map::new())],
            true,
        );
        insert_artifact(&mut kernel, ev_child, op_child, base_time(), 2048, None);

        // Online prune must protect the child while parent is uncompensated.
        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 0);
        assert_eq!(artifact_refs_in_store(&kernel), vec![ev_child.to_string()]);
    }

    // Offline reclaim must also protect the child while parent is uncompensated.
    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);
    assert_eq!(artifact_refs_file(&path), vec![ev_child.to_string()]);

    // Mark parent compensated; child becomes prunable both online and offline.
    {
        let mut kernel = open_reg_kernel(&path, dynamic_views_with_subjects(), at_hours(500));
        let undo_entry = NewEntry::new(
            op_undo_parent,
            at_hours(500),
            Body::Admitted(Admitted::Undo {
                key: IntentKey::new("undo-parent-1").unwrap(),
                compensation: Some(OperationId::from_parts(base_time(), 8499)),
            }),
        )
        .unwrap();
        let appended = kernel
            .store
            .full(|tx| kernel.core.writer.append(tx, &[undo_entry]))
            .unwrap();
        kernel.core.taken(appended);
        drop(kernel);

        // Reopen with a fresh RNG seed so the kernel folds Undo into core.records cleanly.
        let mut kernel = Kernel::open(
            &path,
            regression_registry(),
            allow_all_policy(),
            KernelConfig {
                views: dynamic_views_with_subjects(),
                ..KernelConfig::default()
            },
            Box::new(RngIds::seeded(100)),
            at_hours(500),
        )
        .unwrap()
        .0;
        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);
        assert!(artifact_refs_in_store(&kernel).is_empty());

        // Second child under the now-compensated parent is prunable offline too.
        let op_comp_child = append_op(
            &mut kernel,
            8403,
            "exec-child-after-undo",
            "work.task.run.v1",
            Some(op_undo_parent),
            vec![ok_result("after undo", Map::new())],
            true,
        );
        insert_artifact(
            &mut kernel,
            ev_comp_child,
            op_comp_child,
            base_time(),
            1024,
            None,
        );
    }

    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &dynamic_views_with_subjects(),
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 1);
    assert!(artifact_refs_file(&path).is_empty());
}
