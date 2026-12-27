//! Tests for proxy, notification-source, and explicit `evidence` guards in settled-artifact
//! retention pruning and offline store reclamation.

use serde_json::Map;
use sw_kernel_types::notify::{Clause, NotificationRule, Predicate, RuleSource, Side};
use sw_kernel_types::principal::{Delegation, PROXY_CEILING, Proxied, ProxyScope};

use super::artifacts_regression_tests::{
    aggressive_policy, artifact_refs_file, regression_registry,
};
use super::artifacts_tests::{artifact_refs_in_store, at_hours, base_time};
use super::artifacts_tighten_tests::{
    append_settled_with, insert_json_artifact, open_custom, plain_result,
};
use super::{prune_settled_artifacts, reclaim_store_offline};
use crate::id::{DaemonId, DecisionId, EvidenceId, OperationId};
use crate::principal::{CapabilityName, IntentKey};

fn proxy_delegation(seed: u128) -> Delegation {
    let audience = DaemonId::from_parts(base_time(), 1);
    let via = DaemonId::from_parts(base_time(), 2);
    Delegation {
        for_person: "alice@host".parse().unwrap(),
        ceiling: PROXY_CEILING.into(),
        expires: at_hours(24 * 30),
        granted_by: DecisionId::from_parts(base_time(), seed),
        proxy: Some(Box::new(Proxied {
            audience,
            via,
            record: OperationId::from_parts(base_time(), seed + 100),
            scope: ProxyScope {
                action: "work.task.run.v1".into(),
                resources: vec![],
                destination: None,
                parent: None,
                key: Some(IntentKey::new("proxied-k").unwrap()),
                payload_digest: Some(sw_digest::digest::<sw_digest::Payload>("{}").unwrap()),
            },
            login: Some("alice".into()),
        })),
        compute_allowance: None,
    }
}

fn regular_delegation(seed: u128) -> Delegation {
    Delegation {
        for_person: "alice@host".parse().unwrap(),
        ceiling: "work.task.run.v1".into(),
        expires: at_hours(24 * 30),
        granted_by: DecisionId::from_parts(base_time(), seed),
        proxy: None,
        compute_allowance: None,
    }
}

#[test]
fn protects_proxied_operations_online_evicted_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.db");
    let ev_in_core = EvidenceId::from_parts(base_time(), 1301);
    let ev_evicted = EvidenceId::from_parts(base_time(), 1302);
    let ev_regular_del = EvidenceId::from_parts(base_time(), 1303);

    {
        let mut kernel = open_custom(&path, vec![], vec![]);
        let op_in_core = OperationId::from_parts(base_time(), 12_001);
        insert_json_artifact(
            &mut kernel,
            ev_in_core,
            op_in_core,
            base_time(),
            r#"{"ok":true}"#,
        );
        let op_in_core = append_settled_with(
            &mut kernel,
            12_001,
            "proxy-in-core",
            "work.task.run.v1",
            Some(proxy_delegation(12_001)),
            plain_result(Some(ev_in_core), vec![], Map::new()),
            true,
        );
        assert!(kernel.core.records.contains_key(&op_in_core));

        let op_evicted = OperationId::from_parts(base_time(), 12_002);
        insert_json_artifact(
            &mut kernel,
            ev_evicted,
            op_evicted,
            base_time(),
            r#"{"ok":true}"#,
        );
        append_settled_with(
            &mut kernel,
            12_002,
            "proxy-evicted",
            "work.task.run.v1",
            Some(proxy_delegation(12_002)),
            plain_result(Some(ev_evicted), vec![], Map::new()),
            false,
        );
        assert!(!kernel.core.records.contains_key(&op_evicted));

        let op_reg = OperationId::from_parts(base_time(), 12_003);
        insert_json_artifact(
            &mut kernel,
            ev_regular_del,
            op_reg,
            base_time(),
            r#"{"ok":true}"#,
        );
        let op_reg = append_settled_with(
            &mut kernel,
            12_003,
            "regular-deleg",
            "work.task.run.v1",
            Some(regular_delegation(12_003)),
            plain_result(Some(ev_regular_del), vec![], Map::new()),
            true,
        );
        assert!(kernel.core.records.contains_key(&op_reg));

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);

        let mut expected = vec![ev_in_core.to_string(), ev_evicted.to_string()];
        expected.sort();
        assert_eq!(artifact_refs_in_store(&kernel), expected);
    }

    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &[],
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);

    let mut expected = vec![ev_in_core.to_string(), ev_evicted.to_string()];
    expected.sort();
    assert_eq!(artifact_refs_file(&path), expected);
}

#[test]
fn protects_notification_rule_capability_source_online_and_offline() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notify.db");
    let rules = vec![
        NotificationRule {
            id: "notify-cap".into(),
            source: RuleSource::Capability(CapabilityName::new("work.task.run.v1").unwrap()),
            key: "{id}".into(),
            rows: "/rows".into(),
            alert_when: Predicate(vec![Clause::Exists(Side::Previous)]),
            keep: vec![],
            show: vec![],
            refetch: None,
            message: None,
            retain: None,
        },
        NotificationRule {
            id: "notify-ops".into(),
            source: RuleSource::Operations,
            key: "{id}".into(),
            rows: "/rows".into(),
            alert_when: Predicate(vec![Clause::Exists(Side::Previous)]),
            keep: vec![],
            show: vec![],
            refetch: None,
            message: None,
            retain: None,
        },
    ];
    let ev_notify = EvidenceId::from_parts(base_time(), 1401);
    let ev_other = EvidenceId::from_parts(base_time(), 1402);

    {
        let mut kernel = open_custom(&path, vec![], rules.clone());
        insert_json_artifact(
            &mut kernel,
            ev_notify,
            OperationId::from_parts(base_time(), 13_001),
            base_time(),
            r#"{"rows":[{"id":"1"}]}"#,
        );
        append_settled_with(
            &mut kernel,
            13_001,
            "notify-src",
            "work.task.run.v1",
            None,
            plain_result(Some(ev_notify), vec![], Map::new()),
            true,
        );
        insert_json_artifact(
            &mut kernel,
            ev_other,
            OperationId::from_parts(base_time(), 13_002),
            base_time(),
            r#"{"ok":true}"#,
        );
        append_settled_with(
            &mut kernel,
            13_002,
            "other-cap",
            "work.undo_target.run.v1",
            None,
            plain_result(Some(ev_other), vec![], Map::new()),
            true,
        );

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);
        assert_eq!(artifact_refs_in_store(&kernel), vec![ev_notify.to_string()]);
    }

    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &[],
        &rules,
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);
    assert_eq!(artifact_refs_file(&path), vec![ev_notify.to_string()]);
}

#[test]
fn protects_keeps_evidence_even_without_dynamic_view_or_pointers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("evidence.db");
    let ev_obs = EvidenceId::from_parts(base_time(), 1501);
    let ev_plain = EvidenceId::from_parts(base_time(), 1502);

    {
        let mut kernel = open_custom(&path, vec![], vec![]);
        insert_json_artifact(
            &mut kernel,
            ev_obs,
            OperationId::from_parts(base_time(), 14_001),
            base_time(),
            r#"{"ok":true}"#,
        );
        append_settled_with(
            &mut kernel,
            14_001,
            "obs-no-view",
            "work.observer.evidence.v1",
            None,
            plain_result(Some(ev_obs), vec![], Map::new()),
            true,
        );
        insert_json_artifact(
            &mut kernel,
            ev_plain,
            OperationId::from_parts(base_time(), 14_002),
            base_time(),
            r#"{"ok":true}"#,
        );
        append_settled_with(
            &mut kernel,
            14_002,
            "plain-no-view",
            "work.task.run.v1",
            None,
            plain_result(Some(ev_plain), vec![], Map::new()),
            true,
        );

        let pruned = kernel
            .store
            .full(|tx| {
                prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
            })
            .unwrap();
        assert_eq!(pruned.count, 1);
        assert_eq!(artifact_refs_in_store(&kernel), vec![ev_obs.to_string()]);
    }

    let report = reclaim_store_offline(
        &path,
        &regression_registry(),
        &[],
        &[],
        at_hours(500),
        aggressive_policy(),
    )
    .unwrap();
    assert_eq!(report.artifacts_deleted, 0);
    assert_eq!(artifact_refs_file(&path), vec![ev_obs.to_string()]);
}

#[test]
fn protects_rfc6901_root_dynamic_view_pointers_online_and_offline() {
    use sw_kernel_types::DynamicFeed;

    use crate::fold::FoldSpec;
    use crate::kernel::ViewDecl;

    for (label, rows, subjects) in [
        ("rows-root", "", None),
        ("subjects-root", "/never_present", Some("")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{label}.db"));
        let mut decl = ViewDecl::new(
            FoldSpec {
                view: format!("dyn_{label}"),
                key: "/key".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new("view.primary.read.v1").unwrap(),
            rows,
        );
        decl.dynamic = Some(DynamicFeed {
            rows: rows.into(),
            subjects: subjects.map(str::to_owned),
            principal_capabilities: vec![],
        });
        let views = vec![decl];
        let ev_out = EvidenceId::from_parts(base_time(), 1601);
        let ev_listed = EvidenceId::from_parts(base_time(), 1602);
        let mut expected = vec![ev_out.to_string(), ev_listed.to_string()];
        expected.sort();

        {
            let mut kernel = open_custom(&path, views.clone(), vec![]);
            let op_out = OperationId::from_parts(base_time(), 15_001);
            insert_json_artifact(&mut kernel, ev_out, op_out, base_time(), r#"{"ok":true}"#);
            append_settled_with(
                &mut kernel,
                15_001,
                "root-out",
                "work.task.run.v1",
                None,
                plain_result(Some(ev_out), vec![], Map::new()),
                true,
            );
            assert!(kernel.core.records.contains_key(&op_out));

            let op_listed = OperationId::from_parts(base_time(), 15_002);
            let art_listed = insert_json_artifact(
                &mut kernel,
                ev_listed,
                op_listed,
                base_time(),
                r#"{"ok":true}"#,
            );
            append_settled_with(
                &mut kernel,
                15_002,
                "root-listed",
                "work.task.run.v1",
                None,
                plain_result(None, vec![art_listed], Map::new()),
                true,
            );
            assert!(kernel.core.records.contains_key(&op_listed));

            let pruned = kernel
                .store
                .full(|tx| {
                    prune_settled_artifacts(&kernel.core, tx, at_hours(500), aggressive_policy())
                })
                .unwrap();
            assert_eq!(pruned.count, 0, "{label}: online prune must fail closed");
            assert_eq!(artifact_refs_in_store(&kernel), expected, "{label}");
        }

        let report = reclaim_store_offline(
            &path,
            &regression_registry(),
            &views,
            &[],
            at_hours(500),
            aggressive_policy(),
        )
        .unwrap();
        assert_eq!(
            report.artifacts_deleted, 0,
            "{label}: offline reclaim must fail closed"
        );
        assert_eq!(artifact_refs_file(&path), expected, "{label}");
    }
}
