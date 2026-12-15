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
    r.epoch = 3;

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

fn read_op(op: &str, seq: u64, machines: &[&str]) -> Vec<Frame> {
    let rows: Vec<Value> = machines.iter().map(|m| json!({"name": m})).collect();
    vec![
        frame(
            2,
            READ,
            entry(
                seq,
                op,
                "accepted",
                json!({"decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3", "principal": B, "key": format!("inventory-{seq}"), "capability": READ, "payload_digest": format!("sha256:{}", "0".repeat(64))}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 1,
                op,
                "intent",
                json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 2,
                op,
                "effect_begun",
                json!({"provider": "local", "worker": "w1", "restart": 0}),
            ),
        ),
        frame(
            2,
            READ,
            entry(
                seq + 3,
                op,
                "result",
                json!({"state": "succeeded", "artifacts": [], "machines": rows}),
            ),
        ),
    ]
}

#[test]
fn historical_replay_across_authority_restarts_succeeds_without_false_rollback() {
    let empty = decls();
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 0 };

    // Page 1: authority has restarted to live epoch 126, serving backlog from epoch 125.
    let mut p1_frames = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA1", 1, &["vm-a"]);
    for f in &mut p1_frames {
        f.epoch = 125;
    }
    let mut p1 = page(0, 4, 20, p1_frames);
    p1.epoch = 126;
    let r1 = r.receive(&p1, &registry(), ME, HEARTBEAT).unwrap();
    assert!(!r1.caught_up);
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 2: still serving remaining epoch-125 backlog under live epoch 126 -> MUST SUCCEED.
    let mut p2_frames = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA2", 5, &["vm-a", "vm-b"]);
    for f in &mut p2_frames {
        f.epoch = 125;
    }
    let mut p2 = page(4, 8, 20, p2_frames);
    p2.epoch = 126;
    let r2 = r.receive(&p2, &registry(), ME, HEARTBEAT).unwrap();
    assert!(!r2.caught_up);
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 3: empty filtered page under live epoch 134 must NOT raise cursor_epoch.
    let mut p3 = page(8, 12, 20, Vec::new());
    p3.epoch = 134;
    r.receive(&p3, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 4: historical epochs 125 -> 127 -> 133 under live epoch 134 replay cleanly.
    let mut p4_frames = read_op(
        "op_01M6G4SN3EDVQ0Q013B4DMDYA3",
        13,
        &["vm-a", "vm-b", "vm-c"],
    );
    p4_frames[0].epoch = 125;
    p4_frames[1].epoch = 127;
    p4_frames[2].epoch = 130;
    p4_frames[3].epoch = 133;
    let mut p4 = page(12, 16, 20, p4_frames);
    p4.epoch = 134;
    r.receive(&p4, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(133));
    assert_eq!(rows(&r), ["vm-a", "vm-b", "vm-c"]);

    // Genuine live authority rollback (< 134) is still refused.
    let mut rollback_live = page(16, 20, 20, Vec::new());
    rollback_live.epoch = 133;
    assert_eq!(
        r.receive(&rollback_live, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );

    // Genuine historical rollback (133 -> 132) is refused atomically.
    let mut bad_hist = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA4", 17, &["vm-bad"]);
    for f in &mut bad_hist {
        f.epoch = 132;
    }
    let mut p_bad_hist = page(16, 20, 20, bad_hist);
    p_bad_hist.epoch = 134;
    assert_eq!(
        r.receive(&p_bad_hist, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );
    assert_eq!(r.ask(), Ask::Page { after: 16 });
    assert_eq!(rows(&r), ["vm-a", "vm-b", "vm-c"]);

    // Future frame epoch (> page.epoch) is refused atomically.
    let mut future_frame = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA5", 17, &["vm-future"]);
    future_frame[0].epoch = 135;
    let mut p_future = page(16, 20, 20, future_frame);
    p_future.epoch = 134;
    assert_eq!(
        r.receive(&p_future, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );
    assert_eq!(r.ask(), Ask::Page { after: 16 });
}

#[test]
fn out_of_order_coalesced_heartbeat_across_epochs_is_admitted_in_seq_order() {
    let empty = decls();
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 100 };

    // Simulate an older sender that overwrote its first heartbeat slot in-place with a later
    // epoch-126 heartbeat (seq 130) ahead of epoch-125 machine entries (seq 110..113).
    let beat = frame(
        126,
        HEARTBEAT,
        entry(
            130,
            BEAT,
            "result",
            json!({"state": "succeeded", "artifacts": []}),
        ),
    );
    let mut machine_frames = read(110, &["vm-ordered"]);
    for f in &mut machine_frames {
        f.epoch = 125;
    }
    let mut frames = vec![beat];
    frames.extend(machine_frames);
    let mut p = page(100, 130, 130, frames);
    p.epoch = 126;

    let receipt = r.receive(&p, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(receipt.added, 5);
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.cursor_epoch(), Some(126));
    assert_eq!(rows(&r), ["vm-ordered"]);
    assert!(r.heartbeat_at().is_some());
}

#[test]
fn legacy_mac_replica_fixture_auto_recovers_and_preserves_fences() {
    let empty = decls();
    let legacy_json = r#"{
        "epoch": 126,
        "seq": 2123005,
        "build": "swd dev-20261213T160342Z-0cc01860 0cc01860",
        "generations": {"boat/ml-lab-base": 5},
        "heartbeat_at": "2026-12-13T17:49:37.94Z",
        "contact": "2026-12-13T17:49:43.082949Z"
    }"#;
    let stored: Stored = serde_json::from_str(legacy_json).expect("legacy Stored parses");
    assert!(stored.cursor_epoch.is_none());
    assert!(stored.high_water_seq.is_none());

    let mut r = Replica::restored(B, stored, empty.clone(), Proxied::default());
    // Immediately scheduled for bounded resnapshot while preserving fences.
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.high_water_seq(), 2_123_005);

    // Regressing snapshot epoch (< 126) is refused.
    let bad_epoch = SnapshotPage {
        origin: B.into(),
        epoch: 125,
        build: "dev".into(),
        seq: 2_367_140,
        offset: 0,
        next: 0,
        total: 0,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert_eq!(
        r.snapshot(bad_epoch, &empty, ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );

    // Regressing snapshot sequence (< 2123005) is refused.
    let bad_seq = SnapshotPage {
        origin: B.into(),
        epoch: 134,
        build: "dev".into(),
        seq: 2_123_000,
        offset: 0,
        next: 0,
        total: 0,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert_eq!(
        r.snapshot(bad_seq, &empty, ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );

    // Regressing resource generation (< 5) is refused.
    let bad_gen = SnapshotPage {
        origin: B.into(),
        epoch: 134,
        build: "dev".into(),
        seq: 2_367_140,
        offset: 0,
        next: 0,
        total: 0,
        generations: vec![ResourceGeneration {
            id: "boat/ml-lab-base".into(),
            generation: 4,
        }],
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert_eq!(
        r.snapshot(bad_gen, &empty, ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );

    // Valid snapshot at epoch 134, seq 2367140 recovers cleanly and preserves fences.
    let beat = frame(
        134,
        HEARTBEAT,
        entry(
            2_367_139,
            BEAT,
            "result",
            json!({"state": "succeeded", "artifacts": []}),
        ),
    );
    let ok_snap = SnapshotPage {
        origin: B.into(),
        epoch: 134,
        build: "swd dev".into(),
        seq: 2_367_140,
        offset: 0,
        next: 0,
        total: 1,
        generations: vec![ResourceGeneration {
            id: "boat/ml-lab-base".into(),
            generation: 5,
        }],
        views: Vec::new(),
        frames: vec![beat],
        artifacts: Vec::new(),
    };
    assert!(r.snapshot(ok_snap, &empty, ME, HEARTBEAT).unwrap());
    assert_eq!(r.ask(), Ask::Page { after: 2_367_140 });
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(134));
    assert_eq!(r.high_water_seq(), 2_367_140);

    // Restarting from the migrated Stored row resumes Following without another resnapshot.
    let reloaded = Replica::restored(B, r.stored(), empty, Proxied::default());
    assert_eq!(reloaded.ask(), Ask::Page { after: 2_367_140 });
    assert_eq!(reloaded.epoch(), 134);
    assert_eq!(reloaded.cursor_epoch(), Some(134));
}

#[test]
fn snapshot_rejects_mismatched_continuation_epoch_and_invalid_offsets() {
    let empty = decls();
    let mut r = Replica::new(B, empty.clone());

    let p0 = SnapshotPage {
        origin: B.into(),
        epoch: 10,
        build: "dev".into(),
        seq: 50,
        offset: 0,
        next: 1,
        total: 2,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert!(!r.snapshot(p0, &empty, ME, HEARTBEAT).unwrap());

    // Continuation page with mismatched epoch (11 != 10) is rejected.
    let p1_wrong_epoch = SnapshotPage {
        origin: B.into(),
        epoch: 11,
        build: "dev".into(),
        seq: 50,
        offset: 1,
        next: 0,
        total: 2,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert_eq!(
        r.snapshot(p1_wrong_epoch, &empty, ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_SNAPSHOT
    );

    // Invalid next <= offset is rejected.
    let bad_next = SnapshotPage {
        origin: B.into(),
        epoch: 11,
        build: "dev".into(),
        seq: 50,
        offset: 0,
        next: 3,
        total: 2,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert_eq!(
        r.snapshot(bad_next, &empty, ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_SNAPSHOT
    );
}

#[test]
fn missing_required_artifact_refuses_page_atomically() {
    let empty = decls();
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 0 };
    r.cursor_epoch = Some(2);
    r.epoch = 2;

    // Frame 1 advances generation on fake/int-1; Frame 2 is a Result referencing a missing
    // output_artifact. Neither mutation may stick when Frame 2 triggers resnapshot.
    let mut gen_frame = frame(
        2,
        READ,
        entry(1, OP, "note", json!({"by": "example@mac", "text": "ok"})),
    );
    gen_frame.resource = Some(ResourceGeneration {
        id: "fake/int-1".into(),
        generation: 9,
    });
    let missing_ref = "ev_01M6G4SN3EDVQ0Q013B4DMDYZZ";
    let missing_digest = format!("sha256:{}", "a".repeat(64));
    let missing_art_frame = frame(
        2,
        READ,
        entry(
            2,
            OP,
            "result",
            json!({
                "state": "succeeded",
                "output_artifact": missing_ref,
                "artifacts": [{
                    "ref": missing_ref,
                    "content": missing_digest,
                    "bytes": 16
                }]
            }),
        ),
    );
    let p = page(0, 2, 2, vec![gen_frame, missing_art_frame]);
    let err = r.receive(&p, &registry(), ME, HEARTBEAT).unwrap_err();
    assert_eq!(err.reason, reason::SW_REPLICA_RESNAPSHOT);
    assert!(
        !r.stored().generations.contains_key("fake/int-1"),
        "frame 1 generation must not leak when frame 2 rejects the page"
    );
}
