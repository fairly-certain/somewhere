//! Tests for `(origin, context_id)` preservation across replication and proxied lookups.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_federation::replica::{Proxied, Replica};
use sw_federation::wire;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{CapabilityName, ContextId, DaemonId, Entry, OperationId, RegistryBuilder};

fn ts() -> Timestamp {
    "2026-11-28T01:00:00Z".parse().expect("valid timestamp")
}

fn entry(seq: u64, op: OperationId, kind: &str, members: Value) -> Entry {
    let mut value = json!({
        "seq": seq,
        "operation": op.to_string(),
        "kind": kind,
        "at": format!("2026-11-28T01:00:{:02}Z", seq % 60),
    });
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).expect("valid entry json")
}

fn proxied_pair(
    origin: DaemonId,
    via: DaemonId,
    op_n: u128,
    seq_start: u64,
    key: &str,
    ctx: &str,
) -> (OperationId, Vec<sw_contract::ReplicationFrame>) {
    let op = OperationId::from_parts(ts(), op_n);
    let cap = CapabilityName::new("machine.start.v1").expect("valid cap");
    let digest = format!("sha256:{}", "0".repeat(64));
    let accepted = entry(
        seq_start,
        op,
        "accepted",
        json!({
            "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
            "principal": "example@mac",
            "key": key,
            "capability": cap.as_str(),
            "context": ctx,
            "payload_digest": digest,
            "delegation": {
                "for": "example@mac",
                "granted_by": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                "ceiling": "proxy",
                "expires": "2026-11-28T02:00:00Z",
                "kind": "proxy",
                "audience": origin.to_string(),
                "via": via.to_string(),
                "proxy": OperationId::from_parts(ts(), op_n + 100).to_string(),
                "scope": {
                    "action": cap.as_str(),
                    "key": key,
                    "payload_digest": digest
                }
            }
        }),
    );
    let intent = entry(
        seq_start + 1,
        op,
        "intent",
        json!({
            "effect": "reconcilable_write",
            "arguments": {"machine": "apple/int-1"},
            "parent": null
        }),
    );
    let origin_str = origin.to_string();
    let to_frame = |e: Entry| {
        wire::frame_from_entry(&origin_str, 1, &cap, None, None, &e).expect("wire frame")
    };
    (op, vec![to_frame(accepted), to_frame(intent)])
}

#[test]
fn replica_preserves_accepted_context_and_isolates_proxied_keys_by_context() {
    let origin = DaemonId::from_parts(ts(), 1);
    let me = DaemonId::from_parts(ts(), 2);
    let mut replica = Replica::new(&origin.to_string(), ReplicaFold::new(std::iter::empty()));
    let empty_snap = sw_contract::ReplicationSnapshot {
        origin: wire::parse_contract_id(&origin.to_string(), "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "test".into(),
        seq: 0,
        offset: 0,
        next: 0,
        total: 0,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    assert!(
        replica
            .snapshot(
                empty_snap,
                &ReplicaFold::new(std::iter::empty()),
                &me.to_string(),
                "kernel.daemon.heartbeat.v1"
            )
            .expect("empty snapshot")
    );

    let (work_op, work_frames) = proxied_pair(origin, me, 1, 1, "same-key", "work");
    let (personal_op, personal_frames) = proxied_pair(origin, me, 2, 3, "same-key", "personal");
    let mut frames = work_frames;
    frames.extend(personal_frames);

    let page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(&origin.to_string(), "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "test".into(),
        after: 0,
        through: 4,
        last: 4,
        frames,
        artifacts: Vec::new(),
    };
    let registry = RegistryBuilder::new(1).build().expect("registry");
    replica
        .receive(
            &page,
            &registry,
            &me.to_string(),
            "kernel.daemon.heartbeat.v1",
        )
        .expect("receive page");

    let work_ctx: ContextId = "work".parse().expect("work context");
    let personal_ctx: ContextId = "personal".parse().expect("personal context");
    let default_ctx = ContextId::default();

    assert!(replica.contexts().contains(&work_ctx));
    assert!(replica.contexts().contains(&personal_ctx));
    assert_eq!(replica.proxied().context_of(work_op), Some(&work_ctx));
    assert_eq!(
        replica.proxied().context_of(personal_op),
        Some(&personal_ctx)
    );
    assert_eq!(
        replica
            .proxied()
            .by_key_in_context(&work_ctx, None, "example@mac", "same-key"),
        Some(work_op)
    );
    assert_eq!(
        replica
            .proxied()
            .by_key_in_context(&personal_ctx, None, "example@mac", "same-key"),
        Some(personal_op)
    );
    assert_eq!(
        replica
            .proxied()
            .by_key_in_context(&default_ctx, None, "example@mac", "same-key"),
        None
    );

    let mut restored_proxied = Proxied::default();
    for (id, journal) in replica.proxied().all() {
        restored_proxied.restore(*id, journal.to_vec());
    }
    let restored = Replica::restored(
        &origin.to_string(),
        replica.stored(),
        ReplicaFold::new(std::iter::empty()),
        restored_proxied,
    );
    assert!(restored.contexts().contains(&work_ctx));
    assert!(restored.contexts().contains(&personal_ctx));
}
