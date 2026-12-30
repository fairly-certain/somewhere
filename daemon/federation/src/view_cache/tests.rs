use std::collections::BTreeSet;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{
    Budget, CapabilityName, Cursor, DaemonId, Entry, Epoch, FoldSpec, RegistryBuilder, Seq,
    ViewDecl, ViewPage, canonical_value_len, row_is_unknown,
};

use crate::links::{Answer, Links};
use crate::peers::{Peer, Role};
use crate::replica::Replica;
use crate::sync::Replicas;
use crate::view_cache::CatalogueCache;
use crate::wire;

pub(super) const ME: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
pub(super) const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
pub(super) const READ: &str = "inventory.observe.v1";

pub(super) fn at(s: i64) -> Timestamp {
    Timestamp::from_second(1_794_000_000 + s).unwrap()
}

pub(super) fn machines_decl() -> ViewDecl {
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
    )
}

pub(super) fn daemon_id(index: usize) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut suffix = *b"01M6G4SN3EDVQ0Q013B4DM0000";
    let mut n = index;
    for pos in (22..26).rev() {
        suffix[pos] = ALPHABET[n % 32];
        n /= 32;
    }
    format!("dmn_{}", std::str::from_utf8(&suffix).unwrap())
}

pub(super) fn op_id(index: usize) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut suffix = *b"01M6G4SN3EDVQ0Q013B49P0000";
    let mut n = index;
    for pos in (22..26).rev() {
        suffix[pos] = ALPHABET[n % 32];
        n /= 32;
    }
    format!("op_{}", std::str::from_utf8(&suffix).unwrap())
}

pub(super) fn make_entry(seq: u64, op: &str, kind: &str, ts: Timestamp, members: Value) -> Entry {
    let mut value = json!({"seq": seq, "operation": op, "kind": kind, "at": ts.to_string()});
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).unwrap()
}

pub(super) fn make_frame(
    origin: &str,
    epoch: u64,
    capability: &str,
    entry: Entry,
) -> sw_contract::ReplicationFrame {
    wire::frame_from_entry(
        origin,
        epoch,
        &CapabilityName::new(capability).unwrap(),
        None,
        None,
        &entry,
    )
    .unwrap()
}

pub(super) fn machine_rows(origin_idx: usize, count: usize, extra_state: &str) -> Vec<Value> {
    (0..count)
        .map(|r| {
            let state = if r % 4 == 0 { "running" } else { extra_state };
            json!({
                "name": format!("fake/int-{origin_idx:03}-{r:05}"),
                "machine": format!("fake/int-{origin_idx:03}-{r:05}"),
                "instance": "fake",
                "provider": "fake",
                "observed": state,
                "address": format!("10.0.{}.{}", origin_idx % 250, r % 250),
                "metadata": {
                    "role": "worker",
                    "pool": "default",
                    "description": "synthetic p7 machine row payload for catalogue paging"
                }
            })
        })
        .collect()
}

pub(super) fn inventory_frames(
    origin: &str,
    op: &str,
    seq: u64,
    ts: Timestamp,
    machines: Vec<Value>,
) -> Vec<sw_contract::ReplicationFrame> {
    let digest = format!("sha256:{}", "0".repeat(64));
    vec![
        make_frame(
            origin,
            2,
            READ,
            make_entry(
                seq,
                op,
                "accepted",
                ts,
                json!({
                    "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                    "principal": origin,
                    "key": format!("inventory-{seq}"),
                    "capability": READ,
                    "payload_digest": digest
                }),
            ),
        ),
        make_frame(
            origin,
            2,
            READ,
            make_entry(
                seq + 1,
                op,
                "intent",
                ts,
                json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
            ),
        ),
        make_frame(
            origin,
            2,
            READ,
            make_entry(
                seq + 2,
                op,
                "effect_begun",
                ts,
                json!({"provider": "fake", "worker": "w1", "restart": 0}),
            ),
        ),
        make_frame(
            origin,
            2,
            READ,
            make_entry(
                seq + 3,
                op,
                "result",
                ts,
                json!({"state": "succeeded", "artifacts": [], "machines": machines}),
            ),
        ),
    ]
}

pub(super) fn snapshot_for(
    origin: &str,
    origin_idx: usize,
    rows_per_replica: usize,
    ts: Timestamp,
) -> sw_contract::ReplicationSnapshot {
    let empty = ReplicaFold::new([machines_decl()]);
    let registry = RegistryBuilder::new(1).build().unwrap();
    let mut tmp = Replica::new(origin, empty.clone());
    let init = sw_contract::ReplicationSnapshot {
        origin: wire::parse_contract_id(origin, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        seq: 0,
        offset: 0,
        next: 0,
        total: 0,
        generations: Vec::new(),
        views: Vec::new(),
        frames: Vec::new(),
        artifacts: Vec::new(),
    };
    tmp.snapshot(init, &empty, ME, HEARTBEAT).unwrap();
    let frames = inventory_frames(
        origin,
        &op_id(origin_idx + 1),
        1,
        ts,
        machine_rows(origin_idx, rows_per_replica, "stopped"),
    );
    tmp.receive(
        &sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(origin, "origin").unwrap(),
            epoch: wire::nonzero_u64(2, "epoch").unwrap(),
            build: "dev".into(),
            after: 0,
            through: 4,
            last: 4,
            frames,
            artifacts: Vec::new(),
        },
        &registry,
        ME,
        HEARTBEAT,
    )
    .unwrap();
    let beat = make_frame(
        origin,
        2,
        HEARTBEAT,
        make_entry(
            5,
            &op_id(10_000 + origin_idx),
            "result",
            ts,
            json!({"state": "succeeded", "artifacts": []}),
        ),
    );
    let views = tmp
        .fold()
        .states()
        .iter()
        .map(|s| wire::view_state_to_wire(s).unwrap())
        .collect();
    sw_contract::ReplicationSnapshot {
        origin: wire::parse_contract_id(origin, "origin").unwrap(),
        epoch: wire::nonzero_u64(2, "epoch").unwrap(),
        build: "dev".into(),
        seq: 5,
        offset: 0,
        next: 0,
        total: 2,
        generations: Vec::new(),
        views,
        frames: vec![beat],
        artifacts: Vec::new(),
    }
}

pub(super) fn peer_with_roles(daemon: &str, roles: Vec<Role>, enrolled_at: Timestamp) -> Peer {
    Peer {
        daemon: daemon.to_owned(),
        epoch: 2,
        node: format!("n-{daemon}"),
        login: None,
        tags: Vec::new(),
        roles,
        display_name: None,
        address: Some(format!("{daemon}.example.ts.net")),
        endpoints: Vec::new(),
        build: Some("dev".into()),
        this: false,
        enrolled_at,
        revoked_at: None,
        quarantined: None,
        node_role: crate::peer_claim::NodeRole::default(),
        account_scopes: Vec::new(),
        release: None,
        protocols: None,
        contexts: Vec::new(),
        bundles: Vec::new(),
        update_status: None,
    }
}

fn empty_own_page(now: Timestamp) -> ViewPage {
    let decl = machines_decl();
    let me: DaemonId = ME.parse().unwrap();
    let cursor = Cursor {
        authority: me,
        epoch: Epoch::new(1),
        seq: Seq::new(1),
    };
    sw_kernel::KeyedLatest::<String, Value>::new(decl.fold.spec())
        .view(
            &decl.fold,
            cursor,
            Budget {
                rows: None,
                bytes: None,
            },
            0,
            now,
        )
        .unwrap()
}

/// F36: Full multi-page scan over 100 replicas x 100 rows (10,000 rows) in 1 MiB pages
/// merges once, slices all continuation pages in O(page_size), matches `sw_kernel::cut`
/// semantics identically, and invalidates incrementally when a single replica updates.
#[test]
fn paged_machines_scan_100_replicas_x_100_rows_serves_all_pages_from_one_merge() {
    let now = at(100);
    let replicas = Replicas::new(None, vec![machines_decl()]);
    let empty = ReplicaFold::new([machines_decl()]);
    let links = Links::default();
    let mut origins = Vec::with_capacity(100);

    for i in 0..100 {
        let origin = daemon_id(i + 1);
        let snap = snapshot_for(&origin, i, 100, at(95));
        replicas.apply_snapshot_for_test(&origin, snap, &empty, ME, HEARTBEAT);
        let peer = peer_with_roles(&origin, vec![Role::Authority], at(0));
        links.know(&peer, at(1));
        links.record(
            &origin,
            now,
            Ok(Answer {
                at: now,
                epoch: 2,
                build: "dev".into(),
                api: None,
                heartbeat_at: Some(at(95)),
                meta: Default::default(),
            }),
        );
        origins.push(origin);
    }

    let cache = CatalogueCache::default();
    let budget = Budget {
        rows: None,
        bytes: Some(1 << 20),
    };

    // Full multi-page scan across all 10,000 rows.
    let mut offset = 0;
    let mut pages = 0;
    let mut all_keys = Vec::with_capacity(10_000);
    let mut first_page_omissions = None;
    loop {
        let page = cache.slice_page(
            &replicas,
            &links,
            "machines",
            empty_own_page(now),
            Map::new(),
            budget,
            offset,
            now,
        );
        pages += 1;
        if pages == 1 {
            first_page_omissions = Some(page.omissions.clone());
        }
        assert!(!page.rows.is_empty(), "every page advances");
        for row in &page.rows {
            all_keys.push(row["key"].as_str().unwrap().to_owned());
            assert_eq!(row["reachable"], json!(true));
            assert_eq!(row["owner_freshness"], json!("current"));
        }
        match page.omissions.continuation {
            Some(cont) => {
                assert_eq!(cont.offset, all_keys.len());
                offset = cont.offset;
            }
            None => {
                assert_eq!(page.omissions.rows, 0);
                assert_eq!(page.omissions.bytes, 0);
                break;
            }
        }
    }

    assert_eq!(all_keys.len(), 10_000);
    assert!(
        pages >= 4,
        "10,000 rows span multiple 1 MiB pages (got {pages})"
    );
    let unique: BTreeSet<&String> = all_keys.iter().collect();
    assert_eq!(
        unique.len(),
        10_000,
        "zero duplicate or skipped rows across pages"
    );
    // Only 100 replica projections and 1 merge for the entire multi-page scan!
    assert_eq!(cache.stats(), (100, 1));

    // Verify exact parity with `sw_kernel::cut` on page 1.
    let merged = cache.merged(&replicas, &links, "machines", now);
    let raw_rows: Vec<Value> = merged.iter_rows().map(|r| r.value.clone()).collect();
    let expected = sw_kernel::cut(
        &raw_rows,
        canonical_value_len,
        row_is_unknown,
        budget,
        empty_own_page(now).cursor,
        0,
    );
    assert_eq!(first_page_omissions.unwrap(), expected.omissions);

    // Second full multi-page scan hits the warm cache with zero rebuilds.
    let mut offset2 = 0;
    let mut total2 = 0;
    loop {
        let page = cache.slice_page(
            &replicas,
            &links,
            "machines",
            empty_own_page(now),
            Map::new(),
            budget,
            offset2,
            now,
        );
        total2 += page.rows.len();
        match page.omissions.continuation {
            Some(cont) => offset2 = cont.offset,
            None => break,
        }
    }
    assert_eq!(total2, 10_000);
    assert_eq!(cache.stats(), (100, 1));

    // Updating ONE replica (#42) rebuilds ONLY that replica (100 -> 101), not the other 99!
    let updated_origin = &origins[42];
    let registry = RegistryBuilder::new(1).build().unwrap();
    let mut updated_machines = machine_rows(42, 100, "stopped");
    updated_machines.push(json!({
        "name": "fake/int-042-extra",
        "machine": "fake/int-042-extra",
        "instance": "fake",
        "provider": "fake",
        "observed": "running"
    }));
    let delta_frames =
        inventory_frames(updated_origin, &op_id(20_042), 6, at(101), updated_machines);
    replicas.apply_page_for_test(
        updated_origin,
        &sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(updated_origin, "origin").unwrap(),
            epoch: wire::nonzero_u64(2, "epoch").unwrap(),
            build: "dev".into(),
            after: 5,
            through: 9,
            last: 9,
            frames: delta_frames,
            artifacts: Vec::new(),
        },
        &registry,
        ME,
        HEARTBEAT,
    );
    let mut offset3 = 0;
    let mut total3 = 0;
    let mut saw_extra = false;
    loop {
        let page = cache.slice_page(
            &replicas,
            &links,
            "machines",
            empty_own_page(at(101)),
            Map::new(),
            budget,
            offset3,
            at(101),
        );
        for row in &page.rows {
            if row["key"] == "fake/int-042-extra" {
                saw_extra = true;
            }
        }
        total3 += page.rows.len();
        match page.omissions.continuation {
            Some(cont) => offset3 = cont.offset,
            None => break,
        }
    }
    assert_eq!(total3, 10_001);
    assert!(saw_extra);
    assert_eq!(
        cache.stats(),
        (101, 2),
        "single-replica update rebuilds only 1 of 100 replicas"
    );

    // Flipping one peer's link reachability (2 consecutive failures past coyote-time grace)
    // invalidates only that replica.
    links.record(updated_origin, at(102), Err("timeout".into()));
    links.record(updated_origin, at(103), Err("timeout".into()));
    let page = cache.slice_page(
        &replicas,
        &links,
        "machines",
        empty_own_page(at(103)),
        Map::new(),
        Budget {
            rows: None,
            bytes: None,
        },
        0,
        at(103),
    );
    let unreachable_count = page
        .rows
        .iter()
        .filter(|r| r["owner"] == updated_origin.as_str() && r["reachable"] == json!(false))
        .count();
    assert_eq!(unreachable_count, 101);
    assert_eq!(cache.stats(), (102, 3));

    // Idle eviction frees cached views after 60 s without reads.
    cache.evict_idle(at(170));
    let _ = cache.merged(&replicas, &links, "machines", at(170));
    assert_eq!(cache.stats(), (202, 4));
}
