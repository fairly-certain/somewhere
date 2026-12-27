use serde_json::json;
use sw_kernel::{Body, Entry, Seq};

use super::super::{AuthorityEpoch, Position, Replica};
use super::{B, HEARTBEAT, ME, OP, READ, decls, entry, frame, page, registry, rows};
use crate::wire::Tombstone;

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
    resnapshot.tombstone = Some(Tombstone {
        from: 3,
        through: 5,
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
    resnapshot.tombstone = Some(Tombstone {
        from: 3,
        through: 5,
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
