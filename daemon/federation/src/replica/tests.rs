use serde_json::{Value, json};
use sw_kernel::{CapabilityName, Entry, FoldSpec, OperationId, RegistryBuilder, ViewDecl};

use super::*;
use crate::wire::{ResourceGeneration, Tombstone};

const ME: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
const B: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW";
const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
const READ: &str = "inventory.observe.v1";
const OP: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM1";
const BEAT: &str = "op_01M6G4SN3EDVQ0Q013B4DMDYM2";

fn decls() -> ReplicaFold {
    ReplicaFold::new([ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(READ).unwrap(),
        "/machines",
    )])
}

fn entry(seq: u64, op: &str, kind: &str, members: Value) -> Entry {
    let mut value = json!({"seq": seq, "operation": op, "kind": kind, "at": format!("2026-11-08T10:00:{:02}Z", seq % 60)});
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).unwrap()
}

fn frame(epoch: u64, capability: &str, entry: Entry) -> Frame {
    Frame {
        origin: B.into(),
        epoch,
        seq: entry.seq.get(),
        operation: entry.operation,
        capability: CapabilityName::new(capability).unwrap(),
        resource: None,
        tombstone: None,
        entry,
    }
}

/// The journal of one inventory read: accepted, intent, receipt and a result listing
/// `machines`, from `seq` on.
fn read(seq: u64, machines: &[&str]) -> Vec<Frame> {
    let rows: Vec<Value> = machines.iter().map(|m| json!({"name": m})).collect();
    vec![
        frame(
            2,
            READ,
            entry(
                seq,
                OP,
                "accepted",
                json!({"decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3", "principal": B, "key": "inventory", "capability": READ, "payload_digest": format!("sha256:{}", "0".repeat(64))}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 1,
                OP,
                "intent",
                json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 2,
                OP,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 0}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 3,
                OP,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": rows}),
            ),
        ),
    ]
}

fn page(after: u64, through: u64, last: u64, frames: Vec<Frame>) -> Page {
    Page {
        origin: B.into(),
        epoch: 2,
        build: "dev".into(),
        after,
        through,
        last,
        frames,
        artifacts: Vec::new(),
    }
}

fn rows(replica: &Replica) -> Vec<String> {
    let (_, latest) = replica.fold().view("machines").unwrap();
    latest.values().map(|(k, _)| k.clone()).collect()
}

fn registry() -> sw_kernel::Registry {
    RegistryBuilder::new(1).build().unwrap()
}

/// A replica starts with a bounded snapshot taken page by page, follows the entries after
/// it, and passes over an entry it holds.
#[test]
fn a_replica_snapshots_by_page_then_follows_the_entries_after_it() {
    let empty = decls();
    let mut r = Replica::new(B, empty.clone());
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
    // The authority's fold at 10 holds int-1.
    let mut authority = Replica::new(B, empty.clone());
    authority.position = Position::Following { seq: 0 };
    authority
        .receive(
            &page(0, 4, 4, read(1, &["int-1"])),
            &registry(),
            ME,
            HEARTBEAT,
        )
        .unwrap();
    let states = authority.fold().states();
    let first = SnapshotPage {
        origin: B.into(),
        epoch: 2,
        build: "dev".into(),
        seq: 10,
        offset: 0,
        next: 1,
        total: 2,
        generations: vec![ResourceGeneration {
            id: "fake/int-1".into(),
            generation: 3,
        }],
        views: states,
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert!(!r.snapshot(first.clone(), &empty, ME, HEARTBEAT).unwrap());
    assert!(
        rows(&r).is_empty(),
        "nothing replaces the replica before the last page"
    );
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: Some(10),
            offset: 1
        }
    );
    let beat = frame(
        2,
        HEARTBEAT,
        entry(
            9,
            BEAT,
            "result",
            json!({"state": "succeeded", "artifacts": []}),
        ),
    );
    let last = SnapshotPage {
        offset: 1,
        next: 0,
        generations: Vec::new(),
        views: Vec::new(),
        frames: vec![beat],
        ..first.clone()
    };
    assert!(r.snapshot(last, &empty, ME, HEARTBEAT).unwrap());
    assert_eq!(rows(&r), ["int-1"]);
    assert_eq!(r.ask(), Ask::Page { after: 10 });
    assert!(r.heartbeat_at().is_some());
    assert!(r.dirty.reset);
    // A later read lists int-2 as well; the frame at 10 again is a duplicate.
    let mut frames = read(11, &["int-1", "int-2"]);
    frames.insert(
        0,
        frame(
            2,
            READ,
            entry(10, OP, "note", json!({"by": "example@mac", "text": "y"})),
        ),
    );
    let receipt = r
        .receive(&page(10, 14, 20, frames), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(
        receipt,
        Receipt {
            added: 4,
            duplicates: 1,
            caught_up: false
        }
    );
    assert_eq!(rows(&r), ["int-1", "int-2"]);
    assert_eq!(r.ask(), Ask::Page { after: 14 });
}

/// A page under an older epoch, a reflected page, another origin's page and an older
/// resource Generation are each refused whole, and nothing is kept.
#[test]
fn a_stale_or_foreign_page_is_refused_whole() {
    let empty = decls();
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 0 };
    r.receive(
        &page(0, 4, 4, read(1, &["int-1"])),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    let mut old = page(4, 8, 8, read(5, &["int-9"]));
    old.epoch = 1;
    let refused = r.receive(&old, &registry(), ME, HEARTBEAT).unwrap_err();
    assert_eq!(refused.code, Code::StaleGeneration);
    let mut reflected = page(4, 8, 8, Vec::new());
    reflected.origin = ME.into();
    assert_eq!(
        r.receive(&reflected, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_REFLECTED
    );
    let mut foreign = page(4, 8, 8, Vec::new());
    foreign.origin = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMX".into();
    assert_eq!(
        r.receive(&foreign, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_ORIGIN
    );
    let settled = |seq, generation| {
        let mut f = frame(
            2,
            READ,
            entry(seq, OP, "note", json!({"by": "example@mac", "text": "y"})),
        );
        f.resource = Some(ResourceGeneration {
            id: "fake/int-1".into(),
            generation,
        });
        f
    };
    r.receive(
        &page(4, 5, 8, vec![settled(5, 7)]),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    let older = r
        .receive(
            &page(5, 6, 8, vec![settled(6, 6)]),
            &registry(),
            ME,
            HEARTBEAT,
        )
        .unwrap_err();
    assert_eq!(older.reason, reason::SW_REPLICA_GENERATION);
    assert_eq!(
        r.ask(),
        Ask::Page { after: 5 },
        "the refused page moved nothing"
    );
    assert_eq!(rows(&r), ["int-1"]);
}

/// A snapshot page out of order starts the snapshot again, and a 410 leaves the rows shown
/// until a new snapshot replaces them.
#[test]
fn a_page_out_of_order_or_an_expired_cursor_starts_a_new_snapshot() {
    let empty = decls();
    let mut r = Replica::new(B, empty.clone());
    r.position = Position::Following { seq: 0 };
    r.receive(
        &page(0, 4, 4, read(1, &["int-1"])),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    r.resnapshot();
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
    assert_eq!(rows(&r), ["int-1"], "the rows held stay shown");
    let stray = SnapshotPage {
        origin: B.into(),
        epoch: 2,
        build: "dev".into(),
        seq: 30,
        offset: 3,
        next: 4,
        total: 9,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    let refused = r.snapshot(stray, &empty, ME, HEARTBEAT).unwrap_err();
    assert_eq!(refused.reason, reason::SW_REPLICA_SNAPSHOT);
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
}

/// A compaction's tombstone takes the entries it deleted out of the journal held, and the
/// Views keep what they counted.
#[test]
fn a_tombstone_applies_to_the_journal_held() {
    let mut r = Replica::new(B, decls());
    r.position = Position::Following { seq: 0 };
    let mut frames = read(1, &["int-1"]);
    // The read recurs: a second run's receipt keeps its journal open.
    frames.pop();
    r.receive(&page(0, 3, 9, frames), &registry(), ME, HEARTBEAT)
        .unwrap();
    let op: OperationId = OP.parse().unwrap();
    assert_eq!(r.fold().journal(op).len(), 3);
    let mut resnapshot = frame(
        2,
        READ,
        entry(
            4,
            OP,
            "resnapshot",
            json!({"replaced": {"from": 3, "through": 3, "entries": 1}, "restarts": 0}),
        ),
    );
    resnapshot.tombstone = Some(Tombstone {
        from: 3,
        through: 3,
        kept: Vec::new(),
    });
    r.receive(&page(3, 4, 4, vec![resnapshot]), &registry(), ME, HEARTBEAT)
        .unwrap();
    let held: Vec<u64> = r.fold().journal(op).iter().map(|e| e.seq.get()).collect();
    assert_eq!(held, [1, 2, 4]);
}

/// A proxied Operation's entries a compaction deleted at its owner leave the replica's
/// proxied index on the page that carries the tombstone, as they leave its journals; once the
/// accepted entry is gone the index forgets the Operation, so this daemon no longer serves
/// it or finds it by key (Go's `TestATombstoneAppliesToTheProxiedIndex`).
#[test]
fn a_tombstone_applies_to_the_proxied_index() {
    const PROXIED: &str = "op_01M6P17C88ZSDZED5SGBPVX9AV";
    const FACTS: &str = "facts.observe.v1";
    let mut r = Replica::new(B, decls());
    r.position = Position::Following { seq: 0 };
    let op: OperationId = PROXIED.parse().unwrap();
    let digest = format!("sha256:{}", "0".repeat(64));
    let accepted = json!({
        "decision": "dec_01M6P17C88ZSDZED5SGBPVX9AW", "principal": "example@mac", "key": "observe-8899",
        "capability": FACTS, "payload_digest": digest,
        "delegation": {
            "for": "example@mac", "ceiling": "proxy", "expires": "2026-11-08T11:00:00Z",
            "granted_by": "dec_01M6P17C88ZSDZED5SGBPVX9AX", "kind": "proxy", "audience": B, "via": ME,
            "proxy": "op_01M6P17C88ZSDZED5SGBPVX9AY",
            "scope": {"action": FACTS, "key": "observe-8899", "payload_digest": digest}
        }
    });
    let progress = json!({"intent": "progress", "stage": "read", "completed": 1, "total": 2});
    let intent = json!({"effect": "repeatable_read", "arguments": {}, "parent": null});
    let frames = vec![
        frame(2, FACTS, entry(1, PROXIED, "accepted", accepted)),
        frame(2, FACTS, entry(2, PROXIED, "intent", intent)),
        frame(2, FACTS, entry(3, PROXIED, "admitted", progress.clone())),
        frame(2, FACTS, entry(4, PROXIED, "admitted", progress)),
    ];
    r.receive(&page(0, 4, 4, frames), &registry(), ME, HEARTBEAT)
        .unwrap();
    let seqs = |r: &Replica| -> Vec<u64> {
        r.proxied()
            .journal(op)
            .map(|j| j.iter().map(|e| e.seq.get()).collect())
            .unwrap_or_default()
    };
    assert_eq!(seqs(&r), [1, 2, 3, 4]);
    assert_eq!(
        r.proxied().by_key(None, "example@mac", "observe-8899"),
        Some(op)
    );
    assert!(r.dirty.proxied.contains(&op));

    // The owner's compaction deleted the reads at 3 and 4 and appended its resnapshot.
    let replaced = json!({"replaced": {"from": 3, "through": 4, "entries": 2}, "restarts": 0});
    let mut resnapshot = frame(2, FACTS, entry(5, PROXIED, "resnapshot", replaced));
    resnapshot.tombstone = Some(Tombstone {
        from: 3,
        through: 4,
        kept: Vec::new(),
    });
    r.receive(&page(4, 5, 5, vec![resnapshot]), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(seqs(&r), [1, 2, 5]);

    // A tombstone that deletes the accepted entry, in the same page as an entry it deletes,
    // leaves nothing of the Operation in the index.
    let replaced = json!({"replaced": {"from": 1, "through": 6, "entries": 4}, "restarts": 0});
    let mut gone = frame(2, FACTS, entry(7, PROXIED, "resnapshot", replaced));
    gone.tombstone = Some(Tombstone {
        from: 1,
        through: 6,
        kept: Vec::new(),
    });
    let seen = json!({"by": "example@mac", "text": "seen"});
    let written = frame(2, FACTS, entry(6, PROXIED, "note", seen));
    r.receive(
        &page(5, 7, 7, vec![written, gone]),
        &registry(),
        ME,
        HEARTBEAT,
    )
    .unwrap();
    assert!(r.proxied().journal(op).is_none());
    assert_eq!(
        r.proxied().by_key(None, "example@mac", "observe-8899"),
        None
    );

    // An Operation no proxy of this daemon carried is never taken into its index.
    let mut other = Replica::new(B, decls());
    other.position = Position::Following { seq: 0 };
    other
        .receive(
            &page(0, 4, 4, read(1, &["int-1"])),
            &registry(),
            ME,
            HEARTBEAT,
        )
        .unwrap();
    assert_eq!(other.proxied().all().count(), 0);
}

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
    p.epoch = 3;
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
    p2.epoch = 3;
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
    p3.epoch = 3;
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
