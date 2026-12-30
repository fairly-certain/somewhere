use std::collections::BTreeSet;

use serde_json::json;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{CapabilityName, FoldSpec, OperationId, ViewDecl};

use super::super::{AuthorityEpoch, Position, Replica};
use super::{B, HEARTBEAT, ME, READ, entry, frame, page, read, registry};
use crate::wire;

/// A late-discovered or recurring dynamic-feed Operation whose opening Accepted/Intent
/// entries precede the replica's cursor (e.g. skipped before its first matching Result or
/// omitted from an older snapshot) backfills those opening entries ahead of its forward
/// frame and folds cleanly without SW_JOURNAL_ORDER.
#[test]
fn a_late_dynamic_feed_operation_backfills_its_opening_entries_without_journal_order_error() {
    const OBS: &str = "workspace.git.observe.v1";
    const OBS_OP: &str = "op_01M8AEV7V554MPBPY4ASK35TVW";
    let empty = ReplicaFold::new([ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new("claims.assert.v1").unwrap(),
        rows: "/claims".into(),
        completeness: None,
        source: None,
        updates: Vec::new(),
        resources: None,
        dynamic: Some(sw_kernel::DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: Vec::new(),
        }),
        index: Some("/object_key".into()),
        partition: Default::default(),
    }]);
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 100 };
    r.authority_epoch = AuthorityEpoch(3);

    let digest = format!("sha256:{}", "0".repeat(64));
    let open_accepted = frame(
        3,
        OBS,
        entry(
            41,
            OBS_OP,
            "accepted",
            json!({
                "decision": "dec_01M8AEV7V50GT203S61J8PTB3B",
                "principal": B,
                "key": "schedule-workspace-git",
                "capability": OBS,
                "payload_digest": digest
            }),
        ),
    );
    let open_intent = frame(
        3,
        OBS,
        entry(
            42,
            OBS_OP,
            "intent",
            json!({
                "effect": "repeatable_read",
                "arguments": {},
                "parent": null,
                "schedule": {
                    "budget": "source:workspace:git-observer",
                    "interval_seconds": 30,
                    "jitter_seconds": 3
                }
            }),
        ),
    );
    let next_result = frame(
        3,
        OBS,
        entry(
            101,
            OBS_OP,
            "result",
            json!({
                "state": "succeeded",
                "artifacts": [],
                "claim_subjects": ["machine/demo"],
                "claims": [{
                    "subject": "machine/demo",
                    "type": "git.branch",
                    "object": {"kind": "value", "value": "main"}
                }]
            }),
        ),
    );

    let mut p = page(
        100,
        101,
        101,
        vec![open_accepted.clone(), open_intent.clone(), next_result],
    );
    p.epoch = wire::nonzero_u64(3, "epoch").unwrap();
    let receipt = r.receive(&p, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(receipt.added, 3);
    assert_eq!(receipt.duplicates, 0);
    let op_id: OperationId = OBS_OP.parse().unwrap();
    let seqs: Vec<u64> = r
        .fold()
        .journal(op_id)
        .iter()
        .map(|e| e.seq.get())
        .collect();
    assert_eq!(seqs, [41, 42, 101]);
    let (_, latest) = r.fold().view("claims").unwrap();
    assert!(
        latest.values().count() >= 1,
        "dynamic claim row folded cleanly"
    );

    // Re-sending the same opening entries on the next cycle counts them as duplicates since
    // the replica already holds them.
    let second_result = frame(
        3,
        OBS,
        entry(
            102,
            OBS_OP,
            "result",
            json!({
                "state": "succeeded",
                "artifacts": [],
                "claim_subjects": [],
                "claims": []
            }),
        ),
    );
    let mut p2 = page(
        101,
        102,
        102,
        vec![open_accepted.clone(), open_intent, second_result],
    );
    p2.epoch = wire::nonzero_u64(3, "epoch").unwrap();
    let receipt2 = r.receive(&p2, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(receipt2.added, 1);
    assert_eq!(receipt2.duplicates, 2);

    // An opening entry at seq <= after with NO forward entry for that operation is still a
    // duplicate (even for an unseen operation).
    let stray = frame(
        3,
        OBS,
        entry(
            50,
            "op_01M8AEV7V554MPBPY4ASK35TVX",
            "accepted",
            json!({
                "decision": "dec_01M8AEV7V50GT203S61J8PTB3C",
                "principal": B,
                "key": "other",
                "capability": OBS,
                "payload_digest": digest
            }),
        ),
    );
    let mut p3 = page(102, 102, 102, vec![stray]);
    p3.epoch = wire::nonzero_u64(3, "epoch").unwrap();
    let receipt3 = r.receive(&p3, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(receipt3.added, 0);
    assert_eq!(receipt3.duplicates, 1);
}

#[test]
fn machines_result_marks_only_machines_view_dirty_not_claims() {
    let machines_decl = ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(READ).unwrap(),
        "/machines",
    );
    let claims_decl = ViewDecl {
        fold: FoldSpec {
            view: "claims".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new("claims.assert.v1").unwrap(),
        rows: "/claims".into(),
        source: None,
        updates: Vec::new(),
        completeness: None,
        resources: None,
        dynamic: Some(sw_kernel::DynamicFeed {
            rows: "/claims".into(),
            subjects: Some("/claim_subjects".into()),
            principal_capabilities: vec![CapabilityName::new("claims.assert.v1").unwrap()],
        }),
        index: Some("/object_key".into()),
        partition: sw_kernel::ViewPartition::Context,
    };
    let fold = ReplicaFold::new([machines_decl, claims_decl]);
    let mut r = Replica::new(B, fold);
    r.position = Position::Following { seq: 0 };
    r.authority_epoch = AuthorityEpoch(2);

    let p = page(0, 4, 4, read(1, &["m-1"]));
    r.receive(&p, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(r.dirty.views, BTreeSet::from(["machines".to_owned()]));

    let delta = r.take_save_delta().expect("machines view dirty");
    let views = delta.views.expect("views delta present");
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].view, "machines");
}
