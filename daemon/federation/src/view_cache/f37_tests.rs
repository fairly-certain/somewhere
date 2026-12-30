use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::json;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{CapabilityName, RegistryBuilder};

use crate::links::{Answer, Link, Links};
use crate::notices::is_replicated_change;
use crate::peers::Role;
use crate::store;
use crate::sync::Replicas;
use crate::view_cache::tests::{
    HEARTBEAT, ME, READ, at, daemon_id, inventory_frames, machine_rows, machines_decl, make_entry,
    make_frame, op_id, peer_with_roles, snapshot_for,
};
use crate::wire;

/// F37: An idle authority across 20 heartbeat intervals triggers zero redundant View folds
/// and zero redundant SQLite store writes while advancing heartbeat/cursor liveness, and
/// immediately folds & persists when a real View change arrives.
#[tokio::test]
async fn idle_authority_heartbeats_trigger_zero_view_folds_and_zero_store_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("swd.replicas.db");
    let store = store::Replicas::open(&db_path).unwrap();
    let replicas = Replicas::new(Some(store), vec![machines_decl()]);
    let empty = ReplicaFold::new([machines_decl()]);
    let registry = RegistryBuilder::new(1).build().unwrap();
    let origin = daemon_id(1);

    // Initial snapshot persists once.
    let snap = snapshot_for(&origin, 0, 100, at(10));
    replicas.apply_snapshot_for_test(&origin, snap, &empty, ME, HEARTBEAT);
    replicas.save(&origin).await;
    assert_eq!(replicas.view_folds(), 1);
    assert_eq!(replicas.store_writes(), 1);
    assert_eq!(replicas.heartbeat_at(&origin), Some(at(10)));

    // 20 idle heartbeat intervals + empty no-change pages: zero view folds, zero SQLite writes!
    let mut seq = 5u64;
    for step in 1..=20i64 {
        let ts = at(10 + step * 15);
        seq += 1;
        let beat = make_frame(
            &origin,
            2,
            HEARTBEAT,
            make_entry(
                seq,
                &op_id(10_000),
                "result",
                ts,
                json!({"state": "succeeded", "artifacts": []}),
            ),
        );
        replicas.apply_page_for_test(
            &origin,
            &sw_contract::ReplicationPage {
                origin: wire::parse_contract_id(&origin, "origin").unwrap(),
                epoch: wire::nonzero_u64(2, "epoch").unwrap(),
                build: "dev".into(),
                after: wire::i64_of(seq - 1),
                through: wire::i64_of(seq),
                last: wire::i64_of(seq),
                frames: vec![beat],
                artifacts: Vec::new(),
            },
            &registry,
            ME,
            HEARTBEAT,
        );
        replicas.save(&origin).await;

        // Also simulate an unchanged empty page at the same cursor.
        replicas.apply_page_for_test(
            &origin,
            &sw_contract::ReplicationPage {
                origin: wire::parse_contract_id(&origin, "origin").unwrap(),
                epoch: wire::nonzero_u64(2, "epoch").unwrap(),
                build: "dev".into(),
                after: wire::i64_of(seq),
                through: wire::i64_of(seq),
                last: wire::i64_of(seq),
                frames: Vec::new(),
                artifacts: Vec::new(),
            },
            &registry,
            ME,
            HEARTBEAT,
        );
        replicas.save(&origin).await;

        assert_eq!(replicas.heartbeat_at(&origin), Some(ts));
        assert_eq!(replicas.cursor(&origin), Some(seq));
    }
    assert_eq!(
        replicas.view_folds(),
        1,
        "20 idle heartbeat intervals must trigger zero redundant view folds"
    );
    assert_eq!(
        replicas.store_writes(),
        1,
        "20 idle heartbeat intervals must trigger zero redundant SQLite writes"
    );

    // Real machine change arrives: folded & persisted immediately!
    let change_ts = at(400);
    let mut updated = machine_rows(0, 100, "stopped");
    updated[0]["observed"] = json!("running");
    let frames = inventory_frames(&origin, &op_id(50_000), seq + 1, change_ts, updated);
    replicas.apply_page_for_test(
        &origin,
        &sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(&origin, "origin").unwrap(),
            epoch: wire::nonzero_u64(2, "epoch").unwrap(),
            build: "dev".into(),
            after: wire::i64_of(seq),
            through: wire::i64_of(seq + 4),
            last: wire::i64_of(seq + 4),
            frames,
            artifacts: Vec::new(),
        },
        &registry,
        ME,
        HEARTBEAT,
    );
    replicas.save(&origin).await;
    assert_eq!(replicas.view_folds(), 2);
    assert_eq!(replicas.store_writes(), 2);

    // Reopen from disk to confirm the updated view persisted cleanly.
    drop(replicas);
    let mut reopened = store::Replicas::open(&db_path).unwrap();
    let loaded = reopened.load(&empty).unwrap();
    assert_eq!(loaded.len(), 1);
    let (_, latest) = loaded[0].fold().view("machines").unwrap();
    assert_eq!(latest.values().count(), 100);
}

/// F37: Inbound replication from an active catalogue coalesces outbound greetings (zero
/// redundant `hello` exchanges) while still probing & expiring when contact stops.
#[test]
fn inbound_replication_coalesces_catalogue_greetings_and_preserves_liveness() {
    let links = Links::default();
    let catalogue = daemon_id(99);
    let peer = peer_with_roles(&catalogue, vec![Role::Catalogue], at(0));
    links.know(&peer, at(0));
    // Initial handshake runs once.
    assert_eq!(links.due_count_for_test(at(0)), 1);
    links.record(
        &catalogue,
        at(1),
        Ok(Answer {
            at: at(1),
            epoch: 1,
            build: "dev".into(),
            api: Some((7, 7)),
            heartbeat_at: Some(at(1)),
            meta: Default::default(),
        }),
    );

    // Catalogue replicates us every 20 s: inbound `heard_from` keeps it current and prevents
    // redundant outbound greetings across multiple intervals.
    for step in 1..=5i64 {
        let now = at(1 + step * 20);
        links.heard_from(&catalogue, now);
        assert_eq!(
            links.due_count_for_test(now),
            0,
            "active inbound replication suppresses redundant outbound hello at step {step}"
        );
        let rows = links.rows(now, |_| None);
        assert_eq!(rows[0]["reachable"], json!(true));
        assert_eq!(rows[0]["daemon_health"], json!("ok"));
    }

    // Contact stops after t=101: within 30 s the outbound probe fires to verify liveness.
    let probe_at = at(131);
    assert_eq!(
        links.due_count_for_test(probe_at),
        1,
        "loss of inbound contact resumes liveness probing within 30 s"
    );
    // Single failure stays reachable during the 10 s coyote-time grace window; a second
    // consecutive failure flips reachability to false immediately.
    links.record(&catalogue, probe_at, Err("unreachable".into()));
    let rows_grace = links.rows(probe_at, |_| None);
    assert_eq!(rows_grace[0]["reachable"], json!(true));
    links.record(&catalogue, at(132), Err("unreachable".into()));
    let rows_unreachable = links.rows(at(132), |_| None);
    assert_eq!(rows_unreachable[0]["reachable"], json!(false));

    // Past 45 s stale and 120 s unavailable thresholds after last contact (t=101).
    let rows_stale = links.rows(at(150), |_| None);
    assert_eq!(rows_stale[0]["owner_freshness"], json!("stale"));
    let rows_unavail = links.rows(at(225), |_| None);
    assert_eq!(rows_unavail[0]["daemon_health"], json!("unavailable"));
}

/// F37: Heartbeat-age-aware scheduling stretches idle intervals up to 25 s (+ <= 2.5 s jitter)
/// while always staying below both the 30 s partition window and 45 s stale threshold.
#[test]
fn heartbeat_age_scheduling_stays_under_partition_and_stale_bounds() {
    let now = at(100);
    let link_for_age = |age_secs: i64| {
        Link::Answered(Answer {
            at: now,
            epoch: 2,
            build: "dev".into(),
            api: None,
            heartbeat_at: Some(now - SignedDuration::from_secs(age_secs)),
            meta: Default::default(),
        })
    };
    let max_jitter = Duration::from_secs(5);
    let fresh = link_for_age(0).pause_at(now, max_jitter).unwrap();
    assert_eq!(fresh, Duration::from_millis(27_500));
    assert!(fresh < Duration::from_secs(30));

    let mid = link_for_age(20).pause_at(now, max_jitter).unwrap();
    assert_eq!(mid, Duration::from_millis(20_500));
    assert!(Duration::from_secs(20) + mid < Duration::from_secs(45));

    let old = link_for_age(35).pause_at(now, max_jitter).unwrap();
    assert_eq!(old, Duration::from_millis(17_500));
}

/// F37: Authority change notices ignore idle heartbeats and fire immediately for replicated
/// View capability results and dynamic-feed rows.
#[test]
fn change_notices_skip_heartbeats_and_fire_on_replicated_view_changes() {
    let mut caps = BTreeSet::new();
    caps.insert(CapabilityName::new(READ).unwrap());
    let dynamic_pointers = vec!["/claims".to_owned()];
    let mut tracked = BTreeMap::new();
    let digest = format!("sha256:{}", "0".repeat(64));

    // Heartbeat lifecycle produces zero notices.
    let hb_op = op_id(1);
    for (seq, kind, members) in [
        (
            1,
            "accepted",
            json!({"decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3", "principal": ME, "key": "heartbeat", "capability": HEARTBEAT, "payload_digest": digest}),
        ),
        (2, "result", json!({"state": "succeeded", "artifacts": []})),
    ] {
        let e = make_entry(seq, &hb_op, kind, at(seq as i64), members);
        assert!(!is_replicated_change(
            &e,
            &caps,
            &dynamic_pointers,
            &mut tracked
        ));
    }

    // Replicated inventory capability fires on Result and Settled.
    let inv_op = op_id(2);
    let acc = make_entry(
        3,
        &inv_op,
        "accepted",
        at(3),
        json!({"decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3", "principal": ME, "key": "inv", "capability": READ, "payload_digest": digest}),
    );
    assert!(!is_replicated_change(
        &acc,
        &caps,
        &dynamic_pointers,
        &mut tracked
    ));
    let res = make_entry(
        4,
        &inv_op,
        "result",
        at(4),
        json!({"state": "succeeded", "artifacts": [], "machines": []}),
    );
    assert!(is_replicated_change(
        &res,
        &caps,
        &dynamic_pointers,
        &mut tracked
    ));

    // Dynamic-feed result on an unlisted capability also triggers a notice.
    let dyn_op = op_id(3);
    let dyn_res = make_entry(
        5,
        &dyn_op,
        "result",
        at(5),
        json!({"state": "succeeded", "artifacts": [], "claims": []}),
    );
    assert!(is_replicated_change(
        &dyn_res,
        &caps,
        &dynamic_pointers,
        &mut tracked
    ));
}
