//! Regression tests and synthetic store-size benchmarks for F28:
//! - Content-addressed deduplication of replicated artifacts across repeated inventory reads
//!   (both on the authority replication wire and in `swd.replicas.db`).
//! - Authority compaction tombstones reaching and reclaiming obsolete replica artifacts so
//!   catalogue store size plateaus under sustained inventory churn.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_core::{Clock, Composer, DriverConfig, Open, driver};
use sw_federation::authority::{DEFAULT_BYTES, Permit, Served};
use sw_federation::replica::{Position, Replica};
use sw_federation::store::Replicas as ReplicaStore;
use sw_federation::wire;
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Entry,
    EvidenceId, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, Principal, Rate,
    Receipt, Recurrence, RegistryBuilder, Retention, RngIds, SchemaDoc, SourceBudget, Submitted,
    ViewDecl,
};

const CATALOGUE_ID: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
const ORIGIN_A: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW";
const ORIGIN_B: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMX";
const READ_CAP: &str = "inventory.observe.v1";

#[derive(Debug)]
struct TestClock(Mutex<Timestamp>);

impl TestClock {
    fn new(ts: Timestamp) -> Self {
        Self(Mutex::new(ts))
    }

    fn advance(&self, span: SignedDuration) -> Timestamp {
        let mut guard = self.0.lock().expect("clock lock");
        *guard += span;
        *guard
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().expect("clock lock")
    }

    fn sleep(&self, _span: SignedDuration) -> EffectFuture<'_, ()> {
        Box::pin(async {})
    }

    fn manual(&self) -> bool {
        true
    }
}

fn machines_view_decl() -> ViewDecl {
    ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(READ_CAP).expect("cap"),
        "/machines",
    )
}

fn build_inventory_payload(machine_count: usize, revision: usize) -> Value {
    let machines: Vec<Value> = (0..machine_count)
        .map(|i| {
            json!({
                "name": format!("local/int-{i:04}"),
                "state": "running",
                "revision": revision,
                "ip": format!("10.42.{}.{}", i / 256, i % 256),
                "image": "ubuntu-24.04-dev",
            })
        })
        .collect();
    json!({
        "instance": "local",
        "revision": revision,
        "machines": machines,
    })
}

fn ts(sec: i64) -> Timestamp {
    "2026-11-28T01:00:00Z".parse::<Timestamp>().expect("ts") + SignedDuration::from_secs(sec)
}

fn entry_json(seq: u64, op: OperationId, kind: &str, members: Value) -> Entry {
    let mut value = json!({
        "seq": seq,
        "operation": op.to_string(),
        "kind": kind,
        "at": ts(seq as i64).to_string(),
    });
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).expect("valid entry")
}

fn result_frame(
    origin: &str,
    op: OperationId,
    seq: u64,
    ev: EvidenceId,
    digest: &str,
    bytes: usize,
) -> sw_contract::ReplicationFrame {
    let e = entry_json(
        seq,
        op,
        "result",
        json!({
            "state": "succeeded",
            "summary": "read machines",
            "artifacts": [{
                "ref": ev.to_string(),
                "content": digest,
                "bytes": bytes,
            }],
            "output_artifact": ev.to_string(),
        }),
    );
    wire::frame_from_entry(
        origin,
        1,
        &CapabilityName::new(READ_CAP).expect("cap"),
        None,
        None,
        &e,
    )
    .expect("wire frame")
}

fn opening_frames(
    origin: &str,
    op: OperationId,
    seq_start: u64,
) -> Vec<sw_contract::ReplicationFrame> {
    let digest = format!("sha256:{}", "0".repeat(64));
    let cap = CapabilityName::new(READ_CAP).expect("cap");
    let accepted = entry_json(
        seq_start,
        op,
        "accepted",
        json!({
            "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
            "principal": origin,
            "key": format!("inv-{op}"),
            "capability": READ_CAP,
            "payload_digest": digest,
        }),
    );
    let intent = entry_json(
        seq_start + 1,
        op,
        "intent",
        json!({
            "effect": "repeatable_read",
            "arguments": {"instance": "local"},
            "parent": null,
            "retention": "latest_only",
        }),
    );
    vec![
        wire::frame_from_entry(origin, 1, &cap, None, None, &accepted).expect("accepted"),
        wire::frame_from_entry(origin, 1, &cap, None, None, &intent).expect("intent"),
    ]
}

fn policy_for_test() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

/// End-to-end F28 benchmark + regression test on a real Authority `Daemon` + `Served` +
/// `Replica` + `swd.replicas.db`:
/// - Runs 50 repeated `inventory.observe.v1` reads across 400 machines (~45 KiB each).
/// - Verifies that content-addressed dedupe skips re-shipping identical artifact bodies on
///   reads 2..50 and holds `swd.replicas.db`'s `artifact_blobs` flat at 1 blob (~45 KiB)
///   instead of 50 copies (~2.25 MiB).
/// - Reopens `swd.replicas.db` from disk and verifies subsequent deduped reads fold cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f28_repeated_inventory_reads_dedupe_wire_and_plateau_replica_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_db = dir.path().join("authority.db");
    let replica_db = dir.path().join("swd.replicas.db");

    let clock = Arc::new(TestClock::new(ts(0)));
    let machine_count = 400usize;
    let revision = Arc::new(Mutex::new(1usize));
    let rev_handler = revision.clone();

    struct InventoryExec {
        machine_count: usize,
        revision: Arc<Mutex<usize>>,
    }

    impl Execute for InventoryExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let rev = *self.revision.lock().expect("rev");
            let body = build_inventory_payload(self.machine_count, rev);
            let machine_count = self.machine_count;
            Box::pin(async move {
                let map = body.as_object().cloned().expect("inventory object");
                Ok(Receipt {
                    provider: "local".into(),
                    native: json!({"rev": rev}),
                    output: map,
                    summary: format!("listed {machine_count} machines"),
                    resource_generation: None,
                })
            })
        }
    }

    let cap = CapabilityName::new(READ_CAP).expect("cap");
    let mut composer = Composer::new();
    let mut decl = CapabilityDecl::new(
        cap.clone(),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out schema"),
        Effect::RepeatableRead(Arc::new(InventoryExec {
            machine_count,
            revision: rev_handler,
        })),
        sw_core::DAEMON_PROVIDER,
    )
    .recurring(Recurrence {
        interval: SignedDuration::from_secs(30),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("instance:local".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    decl.evidence = true;
    decl.retention = Retention::LatestOnly;
    decl.publishes = vec!["machines".into()];
    composer.capability(decl).fold(machines_view_decl());

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &auth_db,
            policy: policy_for_test(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open authority");
    let daemon = started.daemon.clone();
    let authority_origin = daemon.info().id.to_string();

    // Start recurring latest_only inventory read.
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new("inv-local").expect("key"),
        capability: cap.clone(),
        arguments: json!({"instance": "local"}),
        context: Default::default(),
        preconditions: Default::default(),
        expires: None,
    };
    let Submitted::Accepted {
        operation: op_id, ..
    } = daemon.submit(intent).await.expect("submit")
    else {
        panic!("expected accepted");
    };

    let wait_for_runs = |expected_runs: u64| {
        let daemon = daemon.clone();
        async move {
            let mut changes = daemon.feed().changes();
            loop {
                changes.borrow_and_update();
                if let Ok(Some(read)) = daemon.operation(op_id).await
                    && read.record.runs >= expected_runs
                    && !read.record.effect_open
                {
                    return read.record.last_seq.get();
                }
                changes.changed().await.expect("feed closed");
            }
        }
    };

    let served = Served::default();
    let permit = Permit::of(&daemon);
    let empty_fold = ReplicaFold::new([machines_view_decl()]);
    let mut replica = Replica::new(&authority_origin, empty_fold.clone());
    // Bootstrap with initial snapshot at seq 0 -> Following.
    let snap = served
        .snapshot(&daemon, &permit, CATALOGUE_ID, None, 0, DEFAULT_BYTES)
        .await
        .expect("initial snapshot");
    let _ = replica
        .snapshot(snap, &empty_fold, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("apply snapshot");

    let mut store = ReplicaStore::open(&replica_db).expect("open replica store");
    if let Some(delta) = replica.take_save_delta() {
        store.save_delta(&delta).expect("save initial");
    }

    let total_reads = 40usize;
    let mut wire_artifacts_shipped = 0usize;
    let mut wire_artifact_bytes = 0usize;
    let mut single_artifact_bytes = 0usize;
    let mut after = match replica.position() {
        Position::Following { seq } => *seq,
        other => panic!("expected following, got {other:?}"),
    };

    for run in 1..=total_reads {
        if run > 1 {
            clock.advance(SignedDuration::from_secs(30));
            daemon.tick();
        }
        let target_seq = wait_for_runs(run as u64).await;
        loop {
            let page = served
                .page_for_catalogue(&daemon, CATALOGUE_ID, &permit, after, DEFAULT_BYTES * 2)
                .await
                .expect("serve page");
            for art in &page.artifacts {
                let sz = art.body.to_string().len();
                if single_artifact_bytes == 0 {
                    single_artifact_bytes = sz;
                }
                wire_artifacts_shipped += 1;
                wire_artifact_bytes += sz;
            }
            let receipt = replica
                .receive(&page, daemon.registry(), CATALOGUE_ID, sw_kernel::HEARTBEAT)
                .expect("receive page");
            if let Some(delta) = replica.take_save_delta() {
                store.save_delta(&delta).expect("save delta");
            }
            after = wire::u64_of(page.through);
            if receipt.caught_up && after >= target_seq {
                break;
            }
        }
    }

    let stats = store.artifact_stats().expect("stats");
    let naive_bytes = single_artifact_bytes * total_reads;
    eprintln!(
        "F28 identical-reads ({total_reads} reads x {machine_count} machines, {single_artifact_bytes} B/artifact): \
         naive={naive_bytes} B ({total_reads} artifacts), \
         deduped_wire={wire_artifact_bytes} B ({wire_artifacts_shipped} shipped), \
         store_blobs={} ({} B), store_refs={}",
        stats.blobs, stats.blob_bytes, stats.refs
    );

    assert!(single_artifact_bytes > 30_000, "expected >30 KiB artifact");
    assert_eq!(
        wire_artifacts_shipped, 1,
        "identical inventory content must be shipped once across {total_reads} reads"
    );
    assert_eq!(
        stats.blobs, 1,
        "content-addressed replica store must hold 1 blob across {total_reads} reads"
    );
    assert_eq!(
        stats.blob_bytes, single_artifact_bytes,
        "stored artifact bytes must plateau at 1x instead of {total_reads}x"
    );
    assert!(
        wire_artifact_bytes * 20 < naive_bytes,
        "wire bytes must drop by >95% ({wire_artifact_bytes} vs naive {naive_bytes})"
    );

    // Verify all 400 machines folded accurately into the replica's machines View.
    let (_, latest) = replica.fold().view("machines").expect("machines view");
    assert_eq!(latest.values().count(), machine_count);

    // Reopen swd.replicas.db from disk and confirm the content-addressed cache survives
    // restart so the very next deduped read (0 artifacts on the wire) folds cleanly!
    drop(store);
    let mut reopened_store = ReplicaStore::open(&replica_db).expect("reopen replica store");
    let mut loaded = reopened_store.load(&empty_fold).expect("load replicas");
    assert_eq!(loaded.len(), 1);
    let mut restored = loaded.remove(0);
    assert_eq!(restored.artifacts().stats().blobs, 1);

    clock.advance(SignedDuration::from_secs(30));
    daemon.tick();
    let target_seq = wait_for_runs((total_reads + 1) as u64).await;
    let mut post_restart_shipped = 0usize;
    loop {
        let page = served
            .page_for_catalogue(&daemon, CATALOGUE_ID, &permit, after, DEFAULT_BYTES * 2)
            .await
            .expect("serve post-restart page");
        post_restart_shipped += page.artifacts.len();
        let receipt = restored
            .receive(&page, daemon.registry(), CATALOGUE_ID, sw_kernel::HEARTBEAT)
            .expect("receive post-restart page");
        if let Some(delta) = restored.take_save_delta() {
            reopened_store
                .save_delta(&delta)
                .expect("save post-restart");
        }
        after = wire::u64_of(page.through);
        if receipt.caught_up && after >= target_seq {
            break;
        }
    }
    assert_eq!(
        post_restart_shipped, 0,
        "reopened replica must still resolve confirmed digest from swd.replicas.db"
    );
    let (_, latest_after) = restored.fold().view("machines").expect("machines view");
    assert_eq!(latest_after.values().count(), machine_count);

    daemon.stop();
}

/// Proves that:
/// 1. Distinct inventory revisions store 1 blob per distinct content digest (and dedupe when
///    different refs carry identical content).
/// 2. Authority compaction tombstones (`Body::Resnapshot` + `Tombstone`) reach the replica,
///    delete obsolete `artifact_refs`, and garbage-collect unreferenced `artifact_blobs` so
///    catalogue store size strictly plateaus across repeated compaction cycles.
/// 3. Settled non-recurring Operations and `drop_origin` reclaim unreferenced blobs while
///    preserving blobs still referenced by another origin.
#[test]
fn f28_tombstones_settled_ops_and_multi_origin_dedupe_reclaim_store_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("swd.replicas.db");
    let mut store = ReplicaStore::open(&db_path).expect("open store");
    let registry = RegistryBuilder::new(1).build().expect("registry");
    let empty_fold = ReplicaFold::new([machines_view_decl()]);

    let op_a = OperationId::from_parts(ts(0), 1);
    let mut rep_a = Replica::new(ORIGIN_A, empty_fold.clone());
    // Bootstrap rep_a into Following(0) via empty snapshot.
    rep_a
        .snapshot(
            sw_contract::ReplicationSnapshot {
                origin: wire::parse_contract_id(ORIGIN_A, "origin").expect("origin"),
                epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
                build: "dev".into(),
                seq: 0,
                offset: 0,
                next: 0,
                total: 0,
                generations: Vec::new(),
                views: Vec::new(),
                frames: Vec::new(),
                artifacts: Vec::new(),
            },
            &empty_fold,
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect("bootstrap");
    if let Some(delta) = rep_a.take_save_delta() {
        store.save_delta(&delta).expect("save bootstrap");
    }

    // Opening Accepted + Intent at seq 1..2.
    let open_page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(ORIGIN_A, "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "dev".into(),
        after: 0,
        through: 2,
        last: 2,
        frames: opening_frames(ORIGIN_A, op_a, 1),
        artifacts: Vec::new(),
    };
    rep_a
        .receive(&open_page, &registry, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("opening");
    if let Some(delta) = rep_a.take_save_delta() {
        store.save_delta(&delta).expect("save opening");
    }

    // Feed 10 distinct revisions (each ~35 KiB across 300 machines) with distinct refs,
    // plus a duplicate content read with a different ref to prove cross-ref content dedupe.
    let mut seq = 2u64;
    let mut rev_seqs = Vec::new();
    let mut single_bytes = 0usize;
    for rev in 1..=10usize {
        seq += 1;
        let payload = build_inventory_payload(300, rev);
        let text = payload.to_string();
        single_bytes = text.len();
        let digest = sw_federation::blobs::compute_digest(text.as_bytes());
        let ev = EvidenceId::from_parts(ts(seq as i64), rev as u128);
        let frame = result_frame(ORIGIN_A, op_a, seq, ev, &digest, text.len());
        let page = sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(ORIGIN_A, "origin").expect("origin"),
            epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
            build: "dev".into(),
            after: wire::i64_of(seq - 1),
            through: wire::i64_of(seq),
            last: wire::i64_of(seq),
            frames: vec![frame],
            artifacts: vec![sw_contract::ReplicatedArtifact {
                ref_: ev.to_string(),
                body: payload,
            }],
        };
        rep_a
            .receive(&page, &registry, CATALOGUE_ID, sw_kernel::HEARTBEAT)
            .expect("receive rev");
        if let Some(delta) = rep_a.take_save_delta() {
            store.save_delta(&delta).expect("save rev");
        }
        rev_seqs.push(seq);
    }

    // Also receive an 11th read with a BRAND-NEW EvidenceId ref but IDENTICAL content to rev 10,
    // shipped WITHOUT body in `page.artifacts`: must dedupe and resolve from cache!
    seq += 1;
    let payload_10 = build_inventory_payload(300, 10);
    let digest_10 = sw_federation::blobs::compute_digest(payload_10.to_string().as_bytes());
    let ev_dup = EvidenceId::from_parts(ts(seq as i64), 999);
    let dup_page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(ORIGIN_A, "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "dev".into(),
        after: wire::i64_of(seq - 1),
        through: wire::i64_of(seq),
        last: wire::i64_of(seq),
        frames: vec![result_frame(
            ORIGIN_A,
            op_a,
            seq,
            ev_dup,
            &digest_10,
            payload_10.to_string().len(),
        )],
        artifacts: Vec::new(),
    };
    rep_a
        .receive(&dup_page, &registry, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("receive dup by content digest");
    if let Some(delta) = rep_a.take_save_delta() {
        store.save_delta(&delta).expect("save dup");
    }

    let before_tombstone = store.artifact_stats().expect("stats before tombstone");
    assert_eq!(
        before_tombstone.blobs, 10,
        "10 distinct digests across 11 reads"
    );
    assert_eq!(before_tombstone.refs, 11, "11 reference links");

    // Apply authority compaction tombstone deleting seq 3..=11 (revs 1..=9), keeping seq 12 & 13
    // (rev 10, the newest run).
    seq += 1;
    let kept_seq = rev_seqs[9]; // rev 10
    let tombstone = sw_contract::Tombstone {
        from: wire::nonzero_u64(rev_seqs[0], "from").expect("from"),
        through: wire::nonzero_u64(rev_seqs[8], "through").expect("through"),
        kept: Vec::new(),
    };
    let resnapshot_entry = entry_json(
        seq,
        op_a,
        "resnapshot",
        json!({
            "replaced": {"from": rev_seqs[0], "through": rev_seqs[8], "entries": 9},
            "restarts": 0,
        }),
    );
    let resnapshot = wire::frame_from_entry(
        ORIGIN_A,
        1,
        &CapabilityName::new(READ_CAP).expect("cap"),
        None,
        Some(tombstone),
        &resnapshot_entry,
    )
    .expect("resnapshot frame");
    let tomb_page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(ORIGIN_A, "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "dev".into(),
        after: wire::i64_of(seq - 1),
        through: wire::i64_of(seq),
        last: wire::i64_of(seq),
        frames: vec![resnapshot],
        artifacts: Vec::new(),
    };
    rep_a
        .receive(&tomb_page, &registry, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("apply tombstone");
    if let Some(delta) = rep_a.take_save_delta() {
        store.save_delta(&delta).expect("save tombstone");
    }

    let after_tombstone = store.artifact_stats().expect("stats after tombstone");
    eprintln!(
        "F28 tombstone GC (300 machines, ~{single_bytes} B/rev): \
         before={} blobs ({} B, {} refs) -> after={} blobs ({} B, {} refs)",
        before_tombstone.blobs,
        before_tombstone.blob_bytes,
        before_tombstone.refs,
        after_tombstone.blobs,
        after_tombstone.blob_bytes,
        after_tombstone.refs,
    );
    assert_eq!(
        after_tombstone.blobs, 1,
        "compaction tombstone must reclaim all 9 obsolete blobs, keeping only rev 10"
    );
    assert_eq!(after_tombstone.refs, 2, "rev 10 original + dup ref survive");
    assert_eq!(rep_a.artifacts().stats().blobs, 1);
    assert!(
        rep_a
            .fold()
            .journal(op_a)
            .iter()
            .any(|e| e.seq.get() == kept_seq),
        "kept rev 10 entry remains in journal"
    );
    assert_eq!(
        rep_a
            .fold()
            .view("machines")
            .expect("view")
            .1
            .values()
            .count(),
        300,
        "machines view keeps all 300 rows after compaction"
    );

    // Multi-origin dedupe + drop_origin safety: Origin B stores the EXACT SAME content digest
    // as Origin A's surviving rev 10.
    let op_b = OperationId::from_parts(ts(100), 2);
    let mut rep_b = Replica::new(ORIGIN_B, empty_fold.clone());
    rep_b
        .snapshot(
            sw_contract::ReplicationSnapshot {
                origin: wire::parse_contract_id(ORIGIN_B, "origin").expect("origin"),
                epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
                build: "dev".into(),
                seq: 0,
                offset: 0,
                next: 0,
                total: 0,
                generations: Vec::new(),
                views: Vec::new(),
                frames: Vec::new(),
                artifacts: Vec::new(),
            },
            &empty_fold,
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect("bootstrap B");
    let mut frames_b = opening_frames(ORIGIN_B, op_b, 1);
    let ev_b = EvidenceId::from_parts(ts(103), 555);
    frames_b.push(result_frame(
        ORIGIN_B,
        op_b,
        3,
        ev_b,
        &digest_10,
        payload_10.to_string().len(),
    ));
    rep_b
        .receive(
            &sw_contract::ReplicationPage {
                origin: wire::parse_contract_id(ORIGIN_B, "origin").expect("origin"),
                epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
                build: "dev".into(),
                after: 0,
                through: 3,
                last: 3,
                frames: frames_b,
                artifacts: vec![sw_contract::ReplicatedArtifact {
                    ref_: ev_b.to_string(),
                    body: payload_10,
                }],
            },
            &registry,
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect("receive B");
    if let Some(delta) = rep_b.take_save_delta() {
        store.save_delta(&delta).expect("save B");
    }

    let both_origins = store.artifact_stats().expect("stats both origins");
    assert_eq!(
        both_origins.blobs, 1,
        "two origins with identical artifact content must share 1 blob row in swd.replicas.db"
    );
    assert_eq!(both_origins.refs, 3);

    // Dropping Origin A must NOT delete the shared blob while Origin B still references it!
    store.drop_origin(ORIGIN_A).expect("drop A");
    let after_drop_a = store.artifact_stats().expect("stats after drop A");
    assert_eq!(
        after_drop_a.blobs, 1,
        "shared blob survives drop of Origin A"
    );
    assert_eq!(after_drop_a.refs, 1);

    // Settling op_b drops Origin B's refs and GCs the last blob down to 0!
    let settled_entry = entry_json(4, op_b, "settled", json!({"leases_released": []}));
    let settled_page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(ORIGIN_B, "origin").expect("origin"),
        epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
        build: "dev".into(),
        after: 3,
        through: 4,
        last: 4,
        frames: vec![
            wire::frame_from_entry(
                ORIGIN_B,
                1,
                &CapabilityName::new(READ_CAP).expect("cap"),
                None,
                None,
                &settled_entry,
            )
            .expect("settled frame"),
        ],
        artifacts: Vec::new(),
    };
    rep_b
        .receive(&settled_page, &registry, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("settle B");
    if let Some(delta) = rep_b.take_save_delta() {
        store.save_delta(&delta).expect("save settle B");
    }
    let after_settle_b = store.artifact_stats().expect("stats after settle B");
    assert_eq!(
        after_settle_b.blobs, 0,
        "settled op GCs last unreferenced blob"
    );
    assert_eq!(after_settle_b.refs, 0);
    assert_eq!(after_settle_b.blob_bytes, 0);
}

/// Real end-to-end compaction test: runs an Authority `Daemon` with `OwnSchedules::compaction`
/// enabled across multiple distinct inventory revisions, triggers real `kernel.log.compact.v1`,
/// replicates the resulting `Body::Resnapshot` + `Tombstone` frames through `Served::page_for_catalogue`,
/// verifies obsolete replica blobs are reclaimed in `swd.replicas.db` so store size plateaus,
/// AND confirms that when an earlier evicted revision reappears later, the authority cleanly
/// re-ships its artifact body (proving `DedupeTracker` invalidated evicted digests on tombstone).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f28_real_authority_compaction_tombstones_prune_replica_and_reship_reappearing_digest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_db = dir.path().join("authority.db");
    let replica_db = dir.path().join("swd.replicas.db");

    let clock = Arc::new(TestClock::new(ts(0)));
    let machine_count = 300usize;
    let revision = Arc::new(Mutex::new(1usize));
    let rev_handler = revision.clone();

    struct RevInventoryExec {
        machine_count: usize,
        revision: Arc<Mutex<usize>>,
    }

    impl Execute for RevInventoryExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let rev = *self.revision.lock().expect("rev");
            let body = build_inventory_payload(self.machine_count, rev);
            let machine_count = self.machine_count;
            Box::pin(async move {
                let map = body.as_object().cloned().expect("inventory object");
                Ok(Receipt {
                    provider: "local".into(),
                    native: json!({"rev": rev}),
                    output: map,
                    summary: format!("listed {machine_count} machines rev {rev}"),
                    resource_generation: None,
                })
            })
        }
    }

    let cap = CapabilityName::new(READ_CAP).expect("cap");
    let mut composer = Composer::new();
    let mut decl = CapabilityDecl::new(
        cap.clone(),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out schema"),
        Effect::RepeatableRead(Arc::new(RevInventoryExec {
            machine_count,
            revision: rev_handler,
        })),
        sw_core::DAEMON_PROVIDER,
    )
    .recurring(Recurrence {
        interval: SignedDuration::from_secs(100),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("instance:local".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    decl.evidence = true;
    decl.retention = Retention::LatestOnly;
    decl.publishes = vec!["machines".into()];
    composer.capability(decl).fold(machines_view_decl());

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &auth_db,
            policy: policy_for_test(),
            kernel: KernelConfig {
                own: sw_kernel::OwnSchedules {
                    heartbeat: false,
                    compaction: true,
                },
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(77)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open authority");
    let daemon = started.daemon.clone();
    let authority_origin = daemon.info().id.to_string();

    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new("inv-compact").expect("key"),
        capability: cap.clone(),
        arguments: json!({"instance": "local"}),
        context: Default::default(),
        preconditions: Default::default(),
        expires: None,
    };
    let Submitted::Accepted {
        operation: op_id, ..
    } = daemon.submit(intent).await.expect("submit")
    else {
        panic!("expected accepted");
    };

    let wait_for_runs = |expected_runs: u64| {
        let daemon = daemon.clone();
        async move {
            let mut changes = daemon.feed().changes();
            loop {
                changes.borrow_and_update();
                if let Ok(Some(read)) = daemon.operation(op_id).await
                    && read.record.runs >= expected_runs
                    && !read.record.effect_open
                {
                    return read.record.last_seq.get();
                }
                changes.changed().await.expect("feed closed");
            }
        }
    };

    let served = Served::default();
    let permit = Permit::of(&daemon);
    let empty_fold = ReplicaFold::new([machines_view_decl()]);
    let mut replica = Replica::new(&authority_origin, empty_fold.clone());
    let snap = served
        .snapshot(&daemon, &permit, CATALOGUE_ID, None, 0, DEFAULT_BYTES)
        .await
        .expect("initial snapshot");
    let _ = replica
        .snapshot(snap, &empty_fold, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("apply snapshot");
    let mut store = ReplicaStore::open(&replica_db).expect("open replica store");
    if let Some(delta) = replica.take_save_delta() {
        store.save_delta(&delta).expect("save initial");
    }
    let mut after = match replica.position() {
        Position::Following { seq } => *seq,
        other => panic!("expected following, got {other:?}"),
    };

    async fn sync_to(
        daemon: &sw_core::Daemon,
        served: &Served,
        permit: &Permit,
        after: &mut u64,
        replica: &mut Replica,
        store: &mut ReplicaStore,
        target_seq: u64,
    ) -> (usize, usize) {
        let mut shipped = 0usize;
        let mut tombstones_seen = 0usize;
        loop {
            let page = served
                .page_for_catalogue(daemon, CATALOGUE_ID, permit, *after, DEFAULT_BYTES * 2)
                .await
                .expect("serve page");
            shipped += page.artifacts.len();
            tombstones_seen += page.frames.iter().filter(|f| f.tombstone.is_some()).count();
            let receipt = replica
                .receive(&page, daemon.registry(), CATALOGUE_ID, sw_kernel::HEARTBEAT)
                .expect("receive page");
            if let Some(delta) = replica.take_save_delta() {
                store.save_delta(&delta).expect("save delta");
            }
            *after = wire::u64_of(page.through);
            if receipt.caught_up && *after >= target_seq {
                break;
            }
        }
        (shipped, tombstones_seen)
    }

    // Run 7 distinct revisions (revs 1..=7 at t = 0, 100, ..., 600s; next inventory run at t = 700s).
    let mut current_runs = 0u64;
    for rev in 1..=7usize {
        *revision.lock().expect("rev") = rev;
        if rev > 1 {
            clock.advance(SignedDuration::from_secs(100));
            daemon.tick();
        }
        current_runs += 1;
        let target = wait_for_runs(current_runs).await;
        let _ = sync_to(
            &daemon,
            &served,
            &permit,
            &mut after,
            &mut replica,
            &mut store,
            target,
        )
        .await;
    }
    let pre_compact = store.artifact_stats().expect("pre-compact stats");
    assert_eq!(
        pre_compact.blobs, 7,
        "7 distinct revisions accumulated before compaction"
    );

    // Advance clock from t = 600s to t = 665s: past compaction's 600..660s window while
    // `inv-compact` is idle (waiting until t = 700s), so real `kernel.log.compact.v1` compacts it!
    clock.advance(SignedDuration::from_secs(65));
    daemon.tick();
    // Wait deterministically for the due `kernel.log.compact.v1` run (run #2) to commit.
    let compact_cap = CapabilityName::new(sw_kernel::COMPACT_CAPABILITY).expect("cap");
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let compact_ops = daemon
            .operations_of(vec![compact_cap.clone()])
            .await
            .expect("compact ops");
        if compact_ops.iter().any(|o| o.runs >= 2 && !o.effect_open) {
            break;
        }
        changes.changed().await.expect("feed closed");
    }
    let latest = daemon.feed().newest().map_or(0, |c| c.seq.get());
    let (_, tombstones_total) = if latest > after {
        sync_to(
            &daemon,
            &served,
            &permit,
            &mut after,
            &mut replica,
            &mut store,
            latest,
        )
        .await
    } else {
        (0, 0)
    };
    assert!(
        tombstones_total > 0,
        "real authority compaction must deliver at least one Tombstone frame to replica"
    );

    let post_compact = store.artifact_stats().expect("post-compact stats");
    eprintln!(
        "F28 real authority compaction: before={} blobs ({} B) -> after={} blobs ({} B), tombstones={}",
        pre_compact.blobs,
        pre_compact.blob_bytes,
        post_compact.blobs,
        post_compact.blob_bytes,
        tombstones_total
    );
    assert!(
        post_compact.blobs <= 2,
        "real authority compaction must reclaim obsolete replica blobs down to <=2 (previous + newest), got {}",
        post_compact.blobs
    );
    assert!(
        post_compact.blob_bytes < pre_compact.blob_bytes / 2,
        "stored artifact bytes must drop sharply after compaction"
    );

    // Now revert the inventory back to rev 1 (which was evicted by compaction!):
    // Authority's DedupeTracker MUST have invalidated rev 1's digest when emitting the tombstone,
    // so it re-ships rev 1 fresh and the replica folds rev 1 cleanly!
    *revision.lock().expect("rev") = 1;
    let runs_now = daemon
        .operation(op_id)
        .await
        .expect("op")
        .expect("some")
        .record
        .runs;
    clock.advance(SignedDuration::from_secs(40)); // t = 705s >= 700s
    daemon.tick();
    let target = wait_for_runs(runs_now + 1).await;
    let (reshipped, _) = sync_to(
        &daemon,
        &served,
        &permit,
        &mut after,
        &mut replica,
        &mut store,
        target,
    )
    .await;
    assert_eq!(
        reshipped, 1,
        "evicted rev 1 digest must be re-shipped fresh after compaction tombstone"
    );
    let (_, latest_view) = replica.fold().view("machines").expect("machines view");
    assert_eq!(latest_view.values().count(), machine_count);
    let sample_rev = latest_view
        .values()
        .next()
        .and_then(|(_, row)| row.current.get("revision"))
        .and_then(Value::as_u64);
    assert_eq!(
        sample_rev,
        Some(1),
        "re-shipped rev 1 must fold accurately into replica machines View"
    );

    daemon.stop();
}

/// Regression test for review finding #1 & #2 & #3:
/// - One-shot (non-recurring) Operations emit `Result(A, D)` + `Settled(A)` in the same page:
///   replica GCs `D` on `Settled(A)`, and the authority MUST NOT confirm `D` or skip `D` for a
///   subsequent one-shot Operation `B` carrying identical content `D` (neither across pages nor
///   within the same page).
/// - Legacy peers (`Served::page`) receive full per-reference artifact bodies.
/// - A replica receiving a frame whose required artifact digest is absent from both the page and
///   its cache refuses with `SW_REPLICA_RESNAPSHOT` and resets to `Unplaced` without recording
///   any dangling `artifact_refs` row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f28_oneshot_settled_same_page_legacy_peer_and_dangling_digest_recovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let auth_db = dir.path().join("authority.db");
    let replica_db = dir.path().join("swd.replicas.db");
    let clock = Arc::new(TestClock::new(ts(0)));
    let machine_count = 200usize;

    struct OneShotExec {
        machine_count: usize,
    }

    impl Execute for OneShotExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let body = build_inventory_payload(self.machine_count, 1);
            let count = self.machine_count;
            Box::pin(async move {
                Ok(Receipt {
                    provider: "local".into(),
                    native: json!({"ok": true}),
                    output: body.as_object().cloned().expect("obj"),
                    summary: format!("one-shot {count}"),
                    resource_generation: None,
                })
            })
        }
    }

    let cap = CapabilityName::new(READ_CAP).expect("cap");
    let mut composer = Composer::new();
    let mut decl = CapabilityDecl::new(
        cap.clone(),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(OneShotExec { machine_count })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.evidence = true;
    decl.publishes = vec!["machines".into()];
    composer.capability(decl).fold(machines_view_decl());

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &auth_db,
            policy: policy_for_test(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(99)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let authority_origin = daemon.info().id.to_string();

    let submit_oneshot = |key: &str| {
        let daemon = daemon.clone();
        let cap = cap.clone();
        let key = key.to_owned();
        async move {
            let intent = Intent {
                principal: Principal::Daemon(daemon.info().id),
                delegation: None,
                parent: None,
                key: IntentKey::new(&key).expect("key"),
                capability: cap,
                arguments: json!({"instance": "local"}),
                context: Default::default(),
                preconditions: Default::default(),
                expires: None,
            };
            let Submitted::Accepted { operation, .. } = daemon.submit(intent).await.expect("sub")
            else {
                panic!("expected accepted");
            };
            let mut changes = daemon.feed().changes();
            loop {
                changes.borrow_and_update();
                if let Ok(Some(read)) = daemon.operation(operation).await
                    && read.record.settled()
                {
                    return read.record.last_seq.get();
                }
                changes.changed().await.expect("feed closed");
            }
        }
    };

    let served = Served::default();
    let permit = Permit::of(&daemon);
    let empty_fold = ReplicaFold::new([machines_view_decl()]);
    let mut replica = Replica::new(&authority_origin, empty_fold.clone());
    let snap = served
        .snapshot(&daemon, &permit, CATALOGUE_ID, None, 0, DEFAULT_BYTES)
        .await
        .expect("snap");
    let _ = replica
        .snapshot(snap, &empty_fold, CATALOGUE_ID, sw_kernel::HEARTBEAT)
        .expect("apply snap");
    let mut store = ReplicaStore::open(&replica_db).expect("store");
    let mut after = match replica.position() {
        Position::Following { seq } => *seq,
        other => panic!("expected following, got {other:?}"),
    };

    // One-shot op1 settles -> Result(op1, D) + Settled(op1) in the SAME page!
    let seq1 = submit_oneshot("oneshot-1").await;
    let page1 = served
        .page_for_catalogue(&daemon, CATALOGUE_ID, &permit, after, DEFAULT_BYTES * 4)
        .await
        .expect("page1");
    assert!(wire::u64_of(page1.through) >= seq1);
    assert_eq!(page1.artifacts.len(), 1, "op1 ships D");
    replica
        .receive(
            &page1,
            daemon.registry(),
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect("receive page1");
    if let Some(delta) = replica.take_save_delta() {
        store.save_delta(&delta).expect("save1");
    }
    assert_eq!(
        store.artifact_stats().expect("stats1").blobs,
        0,
        "settled one-shot op1 must immediately GC its artifact blob"
    );
    after = wire::u64_of(page1.through);

    // Now submit BOTH op2 and op3 with IDENTICAL content D, and serve them in ONE page:
    // Both op2 and op3 settle; neither may hit a dangling digest!
    let _seq2 = submit_oneshot("oneshot-2").await;
    let seq3 = submit_oneshot("oneshot-3").await;
    let page2 = served
        .page_for_catalogue(&daemon, CATALOGUE_ID, &permit, after, DEFAULT_BYTES * 4)
        .await
        .expect("page2");
    assert!(wire::u64_of(page2.through) >= seq3);
    assert_eq!(
        page2.artifacts.len(),
        2,
        "op2 must ship D (op1 was GC'd) and op3 must also ship D (op2 settled & GC'd D earlier in same page)"
    );
    replica
        .receive(
            &page2,
            daemon.registry(),
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect("receive page2 with zero missing-digest errors");
    if let Some(delta) = replica.take_save_delta() {
        store.save_delta(&delta).expect("save2");
    }
    assert_eq!(store.artifact_stats().expect("stats2").blobs, 0);
    assert_eq!(
        replica
            .fold()
            .view("machines")
            .expect("view")
            .1
            .values()
            .count(),
        machine_count
    );

    // Legacy peer path (`Served::page`) ships full per-reference artifact bodies across all 3 ops.
    let legacy_page = served
        .page(&daemon, &permit, 0, DEFAULT_BYTES * 8)
        .await
        .expect("legacy page");
    assert_eq!(
        legacy_page.artifacts.len(),
        3,
        "legacy peer receives all 3 distinct artifact refs without digest dedupe"
    );

    // Defense-in-depth: a page omitting a required artifact digest not in cache must refuse
    // with SW_REPLICA_RESNAPSHOT and leave 0 dangling refs.
    let op_bad = OperationId::from_parts(ts(500), 777);
    let missing_ev = EvidenceId::from_parts(ts(501), 778);
    let missing_digest = format!("sha256:{}", "a".repeat(64));
    let p2_through = wire::u64_of(page2.through);
    let mut bad_frames = opening_frames(&authority_origin, op_bad, p2_through + 1);
    bad_frames.push(result_frame(
        &authority_origin,
        op_bad,
        p2_through + 3,
        missing_ev,
        &missing_digest,
        4096,
    ));
    let bad_page = sw_contract::ReplicationPage {
        origin: wire::parse_contract_id(&authority_origin, "origin").expect("origin"),
        epoch: wire::nonzero_u64(daemon.info().epoch.get(), "epoch").expect("epoch"),
        build: daemon.info().build.clone(),
        after: page2.through,
        through: wire::i64_of(p2_through + 3),
        last: wire::i64_of(p2_through + 3),
        frames: bad_frames,
        artifacts: Vec::new(),
    };
    let err = replica
        .receive(
            &bad_page,
            daemon.registry(),
            CATALOGUE_ID,
            sw_kernel::HEARTBEAT,
        )
        .expect_err("missing required artifact must trigger SW_REPLICA_RESNAPSHOT");
    assert_eq!(
        err.reason,
        sw_federation::replica::reason::SW_REPLICA_RESNAPSHOT
    );
    assert!(matches!(replica.position(), Position::Unplaced));
    assert_eq!(
        replica.artifacts().stats().refs,
        0,
        "zero dangling refs recorded"
    );

    daemon.stop();
}
