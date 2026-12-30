use serde_json::{Value, json};
use sw_kernel::{CapabilityName, Entry, FoldSpec, RegistryBuilder, ViewDecl};

use super::*;
use crate::wire;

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

fn read_op(op: &str, seq: u64, machines: &[&str]) -> Vec<ReplicationFrame> {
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

fn nz(v: u64) -> std::num::NonZeroU64 {
    std::num::NonZeroU64::new(v).unwrap()
}

#[test]
fn historical_replay_across_authority_restarts_succeeds_without_false_rollback() {
    let empty = decls();
    let mut r = Replica::new(B, empty);
    r.position = Position::Following { seq: 0 };

    // Page 1: authority has restarted to live epoch 126, serving backlog from epoch 125.
    let mut p1_frames = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA1", 1, &["vm-a"]);
    for f in &mut p1_frames {
        f.epoch = nz(125);
    }
    let mut p1 = page(0, 4, 20, p1_frames);
    p1.epoch = nz(126);
    let r1 = r.receive(&p1, &registry(), ME, HEARTBEAT).unwrap();
    assert!(!r1.caught_up);
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 2: still serving remaining epoch-125 backlog under live epoch 126 -> MUST SUCCEED.
    let mut p2_frames = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA2", 5, &["vm-a", "vm-b"]);
    for f in &mut p2_frames {
        f.epoch = nz(125);
    }
    let mut p2 = page(4, 8, 20, p2_frames);
    p2.epoch = nz(126);
    let r2 = r.receive(&p2, &registry(), ME, HEARTBEAT).unwrap();
    assert!(!r2.caught_up);
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 3: empty filtered page under live epoch 134 must NOT raise cursor_epoch.
    let mut p3 = page(8, 12, 20, Vec::new());
    p3.epoch = nz(134);
    r.receive(&p3, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(125));

    // Page 4: historical epochs 125 -> 127 -> 133 under live epoch 134 replay cleanly.
    let mut p4_frames = read_op(
        "op_01M6G4SN3EDVQ0Q013B4DMDYA3",
        13,
        &["vm-a", "vm-b", "vm-c"],
    );
    p4_frames[0].epoch = nz(125);
    p4_frames[1].epoch = nz(127);
    p4_frames[2].epoch = nz(130);
    p4_frames[3].epoch = nz(133);
    let mut p4 = page(12, 16, 20, p4_frames);
    p4.epoch = nz(134);
    r.receive(&p4, &registry(), ME, HEARTBEAT).unwrap();
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(133));
    assert_eq!(rows(&r), ["vm-a", "vm-b", "vm-c"]);

    // Genuine live authority rollback (< 134) is still refused.
    let mut rollback_live = page(16, 20, 20, Vec::new());
    rollback_live.epoch = nz(133);
    assert_eq!(
        r.receive(&rollback_live, &registry(), ME, HEARTBEAT)
            .unwrap_err()
            .reason,
        reason::SW_REPLICA_GENERATION
    );

    // Genuine historical rollback (133 -> 132) is refused atomically.
    let mut bad_hist = read_op("op_01M6G4SN3EDVQ0Q013B4DMDYA4", 17, &["vm-bad"]);
    for f in &mut bad_hist {
        f.epoch = nz(132);
    }
    let mut p_bad_hist = page(16, 20, 20, bad_hist);
    p_bad_hist.epoch = nz(134);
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
    future_frame[0].epoch = nz(135);
    let mut p_future = page(16, 20, 20, future_frame);
    p_future.epoch = nz(134);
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
    let mut machine_frames = read_op(OP, 110, &["vm-ordered"]);
    for f in &mut machine_frames {
        f.epoch = nz(125);
    }
    let mut frames = vec![beat];
    frames.extend(machine_frames);
    let mut p = page(100, 130, 130, frames);
    p.epoch = nz(126);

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
    assert_eq!(
        r.ask(),
        Ask::Snapshot {
            seq: None,
            offset: 0
        }
    );
    assert_eq!(r.epoch(), 126);
    assert_eq!(r.high_water_seq(), 2_123_005);

    let bad_epoch = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(125, "epoch").unwrap(),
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

    let bad_seq = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(134, "epoch").unwrap(),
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

    let bad_gen = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(134, "epoch").unwrap(),
        build: "dev".into(),
        seq: 2_367_140,
        offset: 0,
        next: 0,
        total: 0,
        generations: vec![wire::resource_generation("boat/ml-lab-base", 4)],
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
    let ok_snap = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(134, "epoch").unwrap(),
        build: "swd dev".into(),
        seq: 2_367_140,
        offset: 0,
        next: 0,
        total: 1,
        generations: vec![wire::resource_generation("boat/ml-lab-base", 5)],
        views: Vec::new(),
        frames: vec![beat],
        artifacts: Vec::new(),
    };
    assert!(r.snapshot(ok_snap, &empty, ME, HEARTBEAT).unwrap());
    assert_eq!(r.ask(), Ask::Page { after: 2_367_140 });
    assert_eq!(r.epoch(), 134);
    assert_eq!(r.cursor_epoch(), Some(134));
    assert_eq!(r.high_water_seq(), 2_367_140);

    let reloaded = Replica::restored(B, r.stored(), empty, Proxied::default());
    assert_eq!(reloaded.ask(), Ask::Page { after: 2_367_140 });
    assert_eq!(reloaded.epoch(), 134);
    assert_eq!(reloaded.cursor_epoch(), Some(134));
}

#[test]
fn snapshot_rejects_mismatched_continuation_epoch_and_invalid_offsets() {
    let empty = decls();
    let mut r = Replica::new(B, empty.clone());

    let p0 = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(10, "epoch").unwrap(),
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

    let p1_wrong_epoch = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(11, "epoch").unwrap(),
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

    let bad_next = ReplicationSnapshot {
        origin: wire::parse_contract_id(B, "origin").unwrap(),
        epoch: wire::nonzero_u64(11, "epoch").unwrap(),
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
    r.cursor_epoch = Some(EntryEpoch(2));
    r.authority_epoch = AuthorityEpoch(2);

    let mut gen_frame = frame(
        2,
        READ,
        entry(1, OP, "note", json!({"by": "example@mac", "text": "ok"})),
    );
    gen_frame.resource = Some(wire::resource_generation("fake/int-1", 9));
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
