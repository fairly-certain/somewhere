use serde_json::{Value, json};
use sw_kernel::{CapabilityName, Entry, FoldSpec, OperationId, RegistryBuilder, ViewDecl};

use super::*;
use crate::wire;

#[cfg(test)]
#[path = "tests_dynamic.rs"]
mod tests_dynamic;
#[cfg(test)]
#[path = "tests_recovery.rs"]
mod tests_recovery;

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

fn frame(epoch: u64, capability: &str, entry: Entry) -> ReplicationFrame {
    wire::frame_from_entry(
        B,
        epoch,
        &CapabilityName::new(capability).unwrap(),
        None,
        None,
        &entry,
    )
    .unwrap()
}

/// The journal of one inventory read: accepted, intent, receipt and a result listing
/// `machines`, from `seq` on.
fn read(seq: u64, machines: &[&str]) -> Vec<ReplicationFrame> {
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

fn page(after: u64, through: u64, last: u64, frames: Vec<ReplicationFrame>) -> ReplicationPage {
    ReplicationPage {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        after: wire::i64_of(after),
        through: wire::i64_of(through),
        last: wire::i64_of(last),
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
    let states = authority
        .fold()
        .states()
        .iter()
        .map(|s| wire::view_state_to_wire(s).unwrap())
        .collect();
    let first = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        seq: 10,
        offset: 0,
        next: 1,
        total: 2,
        generations: vec![wire::resource_generation("fake/int-1", 3)],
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
    let last = ReplicationSnapshot {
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
    old.epoch = wire::nonzero_u64(1, "epoch").unwrap();
    let refused = r.receive(&old, &registry(), ME, HEARTBEAT).unwrap_err();
    assert_eq!(refused.code, Code::StaleGeneration);
    let mut reflected = page(4, 8, 8, Vec::new());
    reflected.origin = wire::parse_contract_id(ME, "origin").unwrap();
    assert_eq!(
        r.receive(&reflected, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_REFLECTED
    );
    let mut foreign = page(4, 8, 8, Vec::new());
    foreign.origin = wire::parse_contract_id("dmn_01M6G4SN3EDVQ0Q013B4DMDYMX", "origin").unwrap();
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
        f.resource = Some(wire::resource_generation("fake/int-1", generation));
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
    let stray = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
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
    resnapshot.tombstone = Some(sw_contract::Tombstone {
        from: wire::nonzero_u64(3, "from").unwrap(),
        through: wire::nonzero_u64(3, "through").unwrap(),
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
    resnapshot.tombstone = Some(sw_contract::Tombstone {
        from: wire::nonzero_u64(3, "from").unwrap(),
        through: wire::nonzero_u64(4, "through").unwrap(),
        kept: Vec::new(),
    });
    r.receive(&page(4, 5, 5, vec![resnapshot]), &registry(), ME, HEARTBEAT)
        .unwrap();
    assert_eq!(seqs(&r), [1, 2, 5]);

    // A tombstone that deletes the accepted entry, in the same page as an entry it deletes,
    // leaves nothing of the Operation in the index.
    let replaced = json!({"replaced": {"from": 1, "through": 6, "entries": 4}, "restarts": 0});
    let mut gone = frame(2, FACTS, entry(7, PROXIED, "resnapshot", replaced));
    gone.tombstone = Some(sw_contract::Tombstone {
        from: wire::nonzero_u64(1, "from").unwrap(),
        through: wire::nonzero_u64(6, "through").unwrap(),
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
