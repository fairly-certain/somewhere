use serde_json::json;
use sw_kernel::{Body, Entry, Seq};

use super::super::{AuthorityEpoch, Position, Replica};
use super::{B, HEARTBEAT, ME, OP, READ, decls, entry, frame, page, registry, rows};
use crate::wire;

#[test]
fn disconnected_replica_recovers_changed_result_after_restart_jump() {
    let mut r = Replica::new(B, decls());
    r.position = Position::Following { seq: 0 };
    r.authority_epoch = AuthorityEpoch(2);

    // Initial accepted + intent + restart-0 begin + Result(v1) + NextRead.
    let mut initial = vec![
        frame(
            2,
            READ,
            entry(
                1,
                OP,
                "accepted",
                json!({
                    "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                    "principal": B,
                    "key": "inventory-restart-jump",
                    "capability": READ,
                    "payload_digest": format!("sha256:{}", "0".repeat(64))
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                2,
                OP,
                "intent",
                json!({
                    "effect": "repeatable_read",
                    "arguments": {},
                    "parent": null,
                    "retention": "latest_only",
                    "schedule": {
                        "budget": "source:inv",
                        "interval_seconds": 300,
                        "jitter_seconds": 0
                    }
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                3,
                OP,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 0}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                4,
                OP,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": [{"name": "v1"}]}),
            ),
        ),
        frame(
            2,
            READ,
            Entry {
                seq: Seq::new(5),
                operation: OP.parse().unwrap(),
                at: "2026-11-08T10:00:05Z".parse().unwrap(),
                body: Body::Admitted(sw_kernel::Admitted::NextRead {
                    at: "2026-11-08T10:05:00Z".parse().unwrap(),
                    cause: sw_kernel::ReadCause::Scheduled,
                    delayed_seconds: 0,
                }),
            },
        ),
    ];
    r.receive(
        &page(0, 5, 5, std::mem::take(&mut initial)),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    assert_eq!(rows(&r), ["v1"]);
    r.saved();

    // Disconnected replica receives surviving EffectBegun(restart 2) + changed Result(v2)
    // + NextRead + Resnapshot(tombstone deleting seqs 3 and 5).
    let mut resnapshot = frame(
        2,
        READ,
        entry(
            9,
            OP,
            "resnapshot",
            json!({
                "replaced": {"from": 3, "through": 5, "entries": 2},
                "retained": {"runs": 2, "changes": 1, "previous": 4},
                "restarts": 2
            }),
        ),
    );
    resnapshot.tombstone = Some(sw_contract::Tombstone {
        from: wire::nonzero_u64(3, "from").unwrap(),
        through: wire::nonzero_u64(5, "through").unwrap(),
        kept: vec![4],
    });
    let frames = vec![
        frame(
            2,
            READ,
            entry(
                6,
                OP,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 2}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                7,
                OP,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": [{"name": "v2"}]}),
            ),
        ),
        frame(
            2,
            READ,
            Entry {
                seq: Seq::new(8),
                operation: OP.parse().unwrap(),
                at: "2026-11-08T10:00:08Z".parse().unwrap(),
                body: Body::Admitted(sw_kernel::Admitted::NextRead {
                    at: "2026-11-08T10:10:00Z".parse().unwrap(),
                    cause: sw_kernel::ReadCause::Scheduled,
                    delayed_seconds: 0,
                }),
            },
        ),
        resnapshot,
    ];
    r.receive(&page(5, 9, 9, frames), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(rows(&r), ["v2"]);
    assert!(
        r.dirty.views.contains("machines"),
        "changed result after restart jump must mark machines view dirty"
    );
    assert!(
        sw_kernel::fold(r.fold.journal(OP.parse().unwrap())).is_ok(),
        "tombstoned journal must pass strict operation::fold after Resnapshot"
    );
}

#[test]
fn disconnected_replica_preserves_newer_operation_result_before_resnapshot() {
    const OP_B: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM9";
    let mut r = Replica::new(B, decls());
    r.position = Position::Following { seq: 0 };
    r.authority_epoch = AuthorityEpoch(2);

    let initial = vec![
        frame(
            2,
            READ,
            entry(
                1,
                OP,
                "accepted",
                json!({
                    "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                    "principal": B,
                    "key": "inv-a",
                    "capability": READ,
                    "payload_digest": format!("sha256:{}", "0".repeat(64))
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                2,
                OP,
                "intent",
                json!({
                    "effect": "repeatable_read",
                    "arguments": {},
                    "parent": null,
                    "retention": "latest_only",
                    "schedule": {
                        "budget": "source:inv",
                        "interval_seconds": 300,
                        "jitter_seconds": 0
                    }
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                3,
                OP,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 0}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                4,
                OP,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": [{"name": "v1"}]}),
            ),
        ),
    ];
    r.receive(&page(0, 4, 4, initial), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(rows(&r), ["v1"]);

    // Page 2: Op A jumps to restart 2 and publishes v2 (seq 7), THEN Op B publishes v3 (seq 11)
    // to the same view/source, THEN Op A's Resnapshot arrives at seq 12. v3 must win!
    let mut resnapshot = frame(
        2,
        READ,
        entry(
            12,
            OP,
            "resnapshot",
            json!({
                "replaced": {"from": 3, "through": 5, "entries": 1},
                "retained": {"runs": 2, "changes": 1, "previous": 4},
                "restarts": 2
            }),
        ),
    );
    resnapshot.tombstone = Some(sw_contract::Tombstone {
        from: wire::nonzero_u64(3, "from").unwrap(),
        through: wire::nonzero_u64(5, "through").unwrap(),
        kept: vec![4],
    });
    let frames = vec![
        frame(
            2,
            READ,
            entry(
                6,
                OP,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 2}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                7,
                OP,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": [{"name": "v2"}]}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                8,
                OP_B,
                "accepted",
                json!({
                    "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM4",
                    "principal": B,
                    "key": "inv-b",
                    "capability": READ,
                    "payload_digest": format!("sha256:{}", "0".repeat(64))
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                9,
                OP_B,
                "intent",
                json!({
                    "effect": "repeatable_read",
                    "arguments": {},
                    "parent": null,
                    "retention": "latest_only"
                }),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                10,
                OP_B,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 0}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                11,
                OP_B,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": [{"name": "v3"}]}),
            ),
        ),
        resnapshot,
    ];
    r.receive(&page(4, 12, 12, frames), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(rows(&r), ["v3"]);
}

/// Startup recovery without `--rebuild-catalogue`: a replica store missing a newly added
/// catalogue View automatically schedules a fresh bounded snapshot on load while continuing
/// to serve its previously restored rows.
#[test]
fn startup_load_automatically_resnapshots_on_view_schema_drift() {
    use crate::replica::Ask;
    use crate::store;
    use sw_kernel::replica::ReplicaFold;
    use sw_kernel::{CapabilityName, FoldSpec, ViewDecl};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("swd.replicas.db");
    let mut store = store::Replicas::open(&db_path).unwrap();

    // Persist a replica holding only the `machines` view.
    let mut r = Replica::new(B, decls());
    r.position = Position::Following { seq: 0 };
    r.authority_epoch = AuthorityEpoch(2);
    r.receive(
        &page(0, 4, 4, super::read(1, &["int-1"])),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    store.save(&r).unwrap();

    // Restart with an expanded catalogue (adding `providers`). Startup load must keep
    // serving `int-1` and automatically schedule a full snapshot without any CLI flag.
    let expanded = ReplicaFold::new([
        ViewDecl::new(
            FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(READ).unwrap(),
            "/machines",
        ),
        ViewDecl::new(
            FoldSpec {
                view: "providers".into(),
                key: "/name".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            CapabilityName::new(READ).unwrap(),
            "/providers",
        ),
    ]);
    let loaded = store.load(&expanded).unwrap();
    assert_eq!(loaded.len(), 1);
    let restored = &loaded[0];
    assert_eq!(rows(restored), ["int-1"]);
    assert_eq!(
        restored.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
}

/// Startup recovery without `--rebuild-catalogue`: an interrupted multi-page snapshot
/// persists no cursor (`seq: None`) and automatically restarts from offset 0 on startup.
#[test]
fn interrupted_snapshot_automatically_restarts_from_offset_zero() {
    use crate::replica::Ask;
    use crate::store;
    use sw_contract::ReplicationSnapshot;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("swd.replicas.db");
    let mut store = store::Replicas::open(&db_path).unwrap();

    let empty = decls();
    let mut r = Replica::new(B, empty.clone());
    let partial = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        seq: 50,
        offset: 0,
        next: 1,
        total: 3,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert!(!r.snapshot(partial, &empty, ME, HEARTBEAT).unwrap());
    assert!(matches!(r.position(), Position::Snapshotting(_)));
    store.save(&r).unwrap();

    let loaded = store.load(&empty).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded[0].ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
}

/// Startup recovery without `--rebuild-catalogue`: a legacy replica row persisted before
/// `cursor_epoch` / `high_water_seq` tracking automatically resnapshots on startup while
/// preserving its authority epoch and sequence floor.
#[test]
fn legacy_untracked_cursor_automatically_resnapshots_preserving_fences() {
    use crate::replica::{Ask, Proxied, Stored};

    let legacy = Stored {
        epoch: 7,
        seq: Some(1000),
        cursor_epoch: None,
        high_water_seq: None,
        build: Some("old".into()),
        generations: [("fake/int-1".to_owned(), 4)].into_iter().collect(),
        heartbeat_at: None,
        contact: None,
    };
    let restored = Replica::restored(B, legacy, decls(), Proxied::default());
    assert_eq!(restored.epoch(), 7);
    assert_eq!(restored.high_water_seq(), 1000);
    assert_eq!(
        restored.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
}
