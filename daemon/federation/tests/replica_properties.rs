//! Property-based (`proptest!`) state-machine proofs for authority -> replica replication:
//! - Liveness: arbitrary authority writes, restarts (including empty epochs), page byte splits,
//!   out-of-order coalesced heartbeats from N-1 senders, resnapshots, and SQLite persistence
//!   reloads ALWAYS converge to the exact authority state without wedging.
//! - Safety: every rollback (live authority epoch, historical forward frame epoch, future frame
//!   epoch > page epoch, snapshot epoch, snapshot sequence, or resource generation) is refused
//!   atomically with `SW_REPLICA_GENERATION` and zero state mutation.

use std::collections::BTreeSet;

use jiff::Timestamp;
use proptest::prelude::*;
use serde_json::{Value, json};
use sw_federation::replica::{Ask, Position, Replica, reason};
use sw_federation::store;
use sw_federation::wire;
use sw_kernel::replica::ReplicaFold;
use sw_kernel::{CapabilityName, Entry, FoldSpec, OperationId, RegistryBuilder, ViewDecl};

const ME: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
const ORIGIN: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW";
const HEARTBEAT: &str = "kernel.daemon.heartbeat.v1";
const READ: &str = "inventory.observe.v1";

#[derive(Debug, Clone)]
enum AuthorityStep {
    /// Emit an inventory observation naming `machines` (subset of vm-0..vm-4).
    Observe(Vec<u8>),
    /// Emit a heartbeat result advancing wall time.
    Heartbeat,
    /// Restart the authority, bumping live epoch by `1..=5` (possibly with zero entries after).
    Restart(u64),
    /// Emit an empty filtered log entry (advances seq without shipping a frame).
    FilteredOp,
    /// Bump a resource generation on `vm-{slot}`.
    BumpGen(u8),
}

fn step_strategy() -> impl Strategy<Value = AuthorityStep> {
    prop_oneof![
        4 => prop::collection::vec(0u8..5, 0..=4).prop_map(AuthorityStep::Observe),
        3 => Just(AuthorityStep::Heartbeat),
        3 => (1u64..=5).prop_map(AuthorityStep::Restart),
        2 => Just(AuthorityStep::FilteredOp),
        2 => (0u8..3).prop_map(AuthorityStep::BumpGen),
    ]
}

fn empty_fold() -> ReplicaFold {
    ReplicaFold::new([ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(READ).expect("valid read capability"),
        "/machines",
    )])
}

fn registry() -> sw_kernel::Registry {
    RegistryBuilder::new(1).build().expect("valid registry")
}

fn make_op_id(counter: u128) -> OperationId {
    OperationId::from_parts(
        Timestamp::from_second(1_794_000_000).expect("valid base timestamp"),
        counter + 1,
    )
}

fn make_entry(seq: u64, op: OperationId, kind: &str, secs: i64, members: Value) -> Entry {
    let at = Timestamp::from_second(1_794_000_000 + secs).expect("valid entry timestamp");
    let mut value = json!({
        "seq": seq,
        "operation": op.to_string(),
        "kind": kind,
        "at": at.to_string(),
    });
    if let (Some(out), Some(add)) = (value.as_object_mut(), members.as_object()) {
        out.extend(add.clone());
    }
    Entry::from_json(value).expect("valid entry json")
}

fn machine_rows(replica: &Replica) -> BTreeSet<String> {
    replica
        .fold()
        .view("machines")
        .map(|(_, latest)| latest.values().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
struct SimLog {
    live_epoch: u64,
    seq: u64,
    op_counter: u128,
    time_secs: i64,
    frames: Vec<sw_contract::ReplicationFrame>,
    expected_machines: BTreeSet<String>,
    expected_heartbeat: Option<Timestamp>,
    generations: std::collections::BTreeMap<String, u64>,
}

impl SimLog {
    fn new(initial_epoch: u64) -> Self {
        Self {
            live_epoch: initial_epoch,
            seq: 0,
            op_counter: 0,
            time_secs: 10,
            frames: Vec::new(),
            expected_machines: BTreeSet::new(),
            expected_heartbeat: None,
            generations: std::collections::BTreeMap::new(),
        }
    }

    fn apply(&mut self, step: AuthorityStep) {
        match step {
            AuthorityStep::Restart(delta) => {
                self.live_epoch += delta;
            }
            AuthorityStep::FilteredOp => {
                self.seq += 1;
            }
            AuthorityStep::Heartbeat => {
                self.seq += 1;
                self.op_counter += 1;
                self.time_secs += 5;
                let op = make_op_id(self.op_counter);
                let entry = make_entry(
                    self.seq,
                    op,
                    "result",
                    self.time_secs,
                    json!({"state": "succeeded", "artifacts": []}),
                );
                self.expected_heartbeat = Some(entry.at);
                self.frames.push(
                    wire::frame_from_entry(
                        ORIGIN,
                        self.live_epoch,
                        &CapabilityName::new(HEARTBEAT).expect("valid heartbeat capability"),
                        None,
                        None,
                        &entry,
                    )
                    .expect("hb frame"),
                );
            }
            AuthorityStep::Observe(slots) => {
                let mut names: BTreeSet<String> =
                    slots.into_iter().map(|i| format!("vm-{i}")).collect();
                if names.is_empty() {
                    names.insert("vm-0".into());
                }
                let rows: Vec<Value> = names.iter().map(|n| json!({"name": n})).collect();
                self.op_counter += 1;
                self.time_secs += 1;
                let op = make_op_id(self.op_counter);
                let digest = format!("sha256:{}", "0".repeat(64));
                let specs = [
                    (
                        "accepted",
                        json!({
                            "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                            "principal": ORIGIN,
                            "key": format!("obs-{}", self.op_counter),
                            "capability": READ,
                            "payload_digest": digest
                        }),
                    ),
                    (
                        "intent",
                        json!({"effect": "repeatable_read", "arguments": {}, "parent": null}),
                    ),
                    (
                        "effect_begun",
                        json!({"provider": "local", "worker": "w1", "restart": 0}),
                    ),
                    (
                        "result",
                        json!({"state": "succeeded", "artifacts": [], "machines": rows}),
                    ),
                ];
                for (kind, members) in specs {
                    self.seq += 1;
                    let entry = make_entry(self.seq, op, kind, self.time_secs, members);
                    self.frames.push(
                        wire::frame_from_entry(
                            ORIGIN,
                            self.live_epoch,
                            &CapabilityName::new(READ).expect("valid read capability"),
                            None,
                            None,
                            &entry,
                        )
                        .expect("obs frame"),
                    );
                }
                self.expected_machines = names;
            }
            AuthorityStep::BumpGen(slot) => {
                self.seq += 1;
                self.op_counter += 1;
                self.time_secs += 1;
                let op = make_op_id(self.op_counter);
                let id = format!("local/vm-{slot}");
                let next_gen = self.generations.get(&id).copied().unwrap_or(0) + 1;
                self.generations.insert(id.clone(), next_gen);
                let entry = make_entry(
                    self.seq,
                    op,
                    "note",
                    self.time_secs,
                    json!({"by": "prop@test", "text": "gen"}),
                );
                self.frames.push(
                    wire::frame_from_entry(
                        ORIGIN,
                        self.live_epoch,
                        &CapabilityName::new(READ).expect("valid read capability"),
                        Some(wire::resource_generation(id, next_gen)),
                        None,
                        &entry,
                    )
                    .expect("gen frame"),
                );
            }
        }
    }

    fn build_page(
        &self,
        after: u64,
        max_frames: usize,
        reverse_heartbeat: bool,
    ) -> sw_contract::ReplicationPage {
        let mut frames: Vec<sw_contract::ReplicationFrame> = self
            .frames
            .iter()
            .filter(|f| f.seq.get() > after)
            .take(max_frames.max(1))
            .cloned()
            .collect();
        let through = if frames.len() < self.frames.iter().filter(|f| f.seq.get() > after).count() {
            frames.last().map_or(self.seq, |f| f.seq.get())
        } else {
            self.seq
        };
        // Optionally simulate an N-1 authority whose in-place heartbeat coalescing placed the
        // newest heartbeat before earlier frames in the same page.
        if reverse_heartbeat
            && let Some(hb_pos) = frames
                .iter()
                .rposition(|f| f.capability.as_str() == HEARTBEAT)
            && hb_pos > 0
        {
            let hb = frames.remove(hb_pos);
            frames.insert(0, hb);
        }
        sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
            epoch: wire::nonzero_u64(self.live_epoch, "epoch").expect("epoch"),
            build: "proptest".into(),
            after: wire::i64_of(after),
            through: wire::i64_of(through),
            last: wire::i64_of(self.seq),
            frames,
            artifacts: Vec::new(),
        }
    }

    fn build_snapshot(&self, empty: &ReplicaFold) -> sw_contract::ReplicationSnapshot {
        let mut authority = Replica::new(ORIGIN, empty.emptied());
        // Drive an ephemeral clean replica through the entire log to capture the canonical View.
        let mut boot = sw_contract::ReplicationSnapshot {
            origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
            epoch: wire::nonzero_u64(1, "epoch").expect("epoch"),
            build: "proptest".into(),
            seq: 0,
            offset: 0,
            next: 0,
            total: 0,
            generations: Vec::new(),
            views: Vec::new(),
            frames: Vec::new(),
            artifacts: Vec::new(),
        };
        boot.epoch = wire::nonzero_u64(
            self.frames
                .first()
                .map_or(self.live_epoch, |f| f.epoch.get()),
            "epoch",
        )
        .expect("epoch");
        let _ = authority.snapshot(boot, empty, ME, HEARTBEAT);
        let full_page = sw_contract::ReplicationPage {
            origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
            epoch: wire::nonzero_u64(self.live_epoch, "epoch").expect("epoch"),
            build: "proptest".into(),
            after: 0,
            through: wire::i64_of(self.seq),
            last: wire::i64_of(self.seq),
            frames: self.frames.clone(),
            artifacts: Vec::new(),
        };
        let _ = authority.receive(&full_page, &registry(), ME, HEARTBEAT);
        let newest_hb = self
            .frames
            .iter()
            .rev()
            .find(|f| f.capability.as_str() == HEARTBEAT)
            .cloned()
            .into_iter()
            .collect();
        let views = authority
            .fold()
            .states()
            .iter()
            .map(|s| wire::view_state_to_wire(s).expect("wire view"))
            .collect();
        sw_contract::ReplicationSnapshot {
            origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
            epoch: wire::nonzero_u64(self.live_epoch, "epoch").expect("epoch"),
            build: "proptest".into(),
            seq: wire::i64_of(self.seq),
            offset: 0,
            next: 0,
            total: 1,
            generations: self
                .generations
                .iter()
                .map(|(id, &generation)| wire::resource_generation(id.clone(), generation))
                .collect(),
            views,
            frames: newest_hb,
            artifacts: Vec::new(),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Liveness proof: across arbitrary authority writes, restarts (including empty epochs),
    /// small page budgets, N-1 out-of-order coalesced heartbeats, mid-stream resnapshots, and
    /// SQLite reload cycles, a replica ALWAYS converges without wedging.
    #[test]
    fn replica_converges_across_arbitrary_restarts_page_splits_coalescing_and_sql_reloads(
        initial_epoch in 1u64..=10,
        steps in prop::collection::vec(step_strategy(), 1..=30),
        page_sizes in prop::collection::vec(1usize..=5, 1..=20),
        reverse_hb_flags in prop::collection::vec(any::<bool>(), 1..=20),
        reload_step in 0usize..=10,
        resnapshot_step in 0usize..=10,
    ) {
        let mut log = SimLog::new(initial_epoch);
        for step in steps {
            log.apply(step);
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("swd.replicas.db");
        let mut replica_store = store::Replicas::open(&db_path).expect("open replica store");
        let empty = empty_fold();
        let reg = registry();

        // Start replica at seq 0 via an initial empty snapshot at initial_epoch.
        let mut replica = Replica::new(ORIGIN, empty.clone());
        let init_snap = sw_contract::ReplicationSnapshot {
            origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
            epoch: wire::nonzero_u64(initial_epoch, "epoch").expect("epoch"),
            build: "proptest".into(),
            seq: 0,
            offset: 0,
            next: 0,
            total: 0,
            generations: Vec::new(),
            views: Vec::new(),
            frames: Vec::new(),
            artifacts: Vec::new(),
        };
        prop_assert!(
            replica
                .snapshot(init_snap, &empty, ME, HEARTBEAT)
                .expect("initial snapshot accepted")
        );

        for turn in 0usize..128 {
            if turn == resnapshot_step && turn > 0 {
                replica.resnapshot();
            }
            match replica.ask() {
                Ask::Snapshot { .. } => {
                    let snap = log.build_snapshot(&empty);
                    prop_assert!(replica.snapshot(snap, &empty, ME, HEARTBEAT).is_ok());
                }
                Ask::Page { after } => {
                    let budget = page_sizes[turn % page_sizes.len()];
                    let rev_hb = reverse_hb_flags[turn % reverse_hb_flags.len()];
                    let p = log.build_page(after, budget, rev_hb);
                    let receipt = replica.receive(&p, &reg, ME, HEARTBEAT);
                    prop_assert!(
                        receipt.is_ok(),
                        "monotonic authority history must never wedge replica: {:?}",
                        receipt
                    );
                    if receipt.expect("checked receipt is ok").caught_up {
                        break;
                    }
                }
            }
            if turn == reload_step {
                if let Some(delta) = replica.take_save_delta() {
                    replica_store.save_delta(&delta).expect("save replica delta");
                }
                let reloaded = replica_store.load(&empty).expect("reload replica store");
                if let Some(r) = reloaded.into_iter().find(|r| r.origin == ORIGIN) {
                    replica = r;
                }
            }
        }

        prop_assert_eq!(replica.epoch(), log.live_epoch);
        prop_assert_eq!(replica.high_water_seq(), log.seq);
        prop_assert_eq!(replica.ask(), Ask::Page { after: log.seq });
        prop_assert_eq!(machine_rows(&replica), log.expected_machines);
        prop_assert_eq!(replica.heartbeat_at(), log.expected_heartbeat);
    }

    /// Safety proof: any live authority epoch rollback, forward historical epoch rollback,
    /// future frame epoch > page epoch, snapshot epoch rollback, snapshot seq rollback, or
    /// resource generation rollback is rejected atomically with zero replica mutation.
    #[test]
    fn replica_atomically_refuses_every_epoch_sequence_and_generation_rollback(
        base_epoch in 2u64..=50,
        restart_bump in 1u64..=10,
        rollback_kind in 0u8..6,
    ) {
        let mut log = SimLog::new(base_epoch);
        log.apply(AuthorityStep::Observe(vec![1, 2]));
        log.apply(AuthorityStep::BumpGen(1));
        log.apply(AuthorityStep::BumpGen(1)); // generation = 2 on local/vm-1
        log.apply(AuthorityStep::Restart(restart_bump));
        log.apply(AuthorityStep::Observe(vec![1, 2, 3]));

        let empty = empty_fold();
        let reg = registry();
        let mut replica = Replica::new(ORIGIN, empty.clone());
        let snap = log.build_snapshot(&empty);
        prop_assert!(
            replica
                .snapshot(snap, &empty, ME, HEARTBEAT)
                .expect("seed snapshot accepted")
        );

        let before_ask = replica.ask();
        let before_epoch = replica.epoch();
        let before_cursor_epoch = replica.cursor_epoch();
        let before_hw = replica.high_water_seq();
        let before_rows = machine_rows(&replica);

        let err = match rollback_kind {
            // 0: Live page epoch rollback
            0 => {
                let mut p = log.build_page(log.seq, 4, false);
                p.epoch = wire::nonzero_u64(before_epoch - 1, "epoch").expect("epoch");
                replica
                    .receive(&p, &reg, ME, HEARTBEAT)
                    .expect_err("live page epoch rollback must fail")
            }
            // 1: Historical forward frame epoch rollback below cursor_epoch
            1 => {
                let op = make_op_id(999);
                let bad_entry = make_entry(
                    log.seq + 1,
                    op,
                    "note",
                    999,
                    json!({"by": "prop@test", "text": "x"}),
                );
                let bad_frame = wire::frame_from_entry(
                    ORIGIN,
                    before_cursor_epoch.expect("seeded cursor_epoch") - 1,
                    &CapabilityName::new(READ).expect("valid read capability"),
                    None,
                    None,
                    &bad_entry,
                )
                .expect("bad frame");
                let p = sw_contract::ReplicationPage {
                    origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
                    epoch: wire::nonzero_u64(before_epoch, "epoch").expect("epoch"),
                    build: "proptest".into(),
                    after: wire::i64_of(log.seq),
                    through: wire::i64_of(log.seq + 1),
                    last: wire::i64_of(log.seq + 1),
                    frames: vec![bad_frame],
                    artifacts: Vec::new(),
                };
                replica
                    .receive(&p, &reg, ME, HEARTBEAT)
                    .expect_err("historical frame epoch rollback must fail")
            }
            // 2: Future frame epoch strictly above page.epoch
            2 => {
                let op = make_op_id(999);
                let bad_entry = make_entry(
                    log.seq + 1,
                    op,
                    "note",
                    999,
                    json!({"by": "prop@test", "text": "x"}),
                );
                let bad_frame = wire::frame_from_entry(
                    ORIGIN,
                    before_epoch + 1,
                    &CapabilityName::new(READ).expect("valid read capability"),
                    None,
                    None,
                    &bad_entry,
                )
                .expect("bad frame");
                let p = sw_contract::ReplicationPage {
                    origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
                    epoch: wire::nonzero_u64(before_epoch, "epoch").expect("epoch"),
                    build: "proptest".into(),
                    after: wire::i64_of(log.seq),
                    through: wire::i64_of(log.seq + 1),
                    last: wire::i64_of(log.seq + 1),
                    frames: vec![bad_frame],
                    artifacts: Vec::new(),
                };
                replica
                    .receive(&p, &reg, ME, HEARTBEAT)
                    .expect_err("future frame epoch above page epoch must fail")
            }
            // 3: Resource generation rollback in a forward frame
            3 => {
                let op = make_op_id(999);
                let bad_entry = make_entry(
                    log.seq + 1,
                    op,
                    "note",
                    999,
                    json!({"by": "prop@test", "text": "x"}),
                );
                let bad_frame = wire::frame_from_entry(
                    ORIGIN,
                    before_epoch,
                    &CapabilityName::new(READ).expect("valid read capability"),
                    Some(wire::resource_generation("local/vm-1", 1)), // held is 2
                    None,
                    &bad_entry,
                )
                .expect("bad frame");
                let p = sw_contract::ReplicationPage {
                    origin: wire::parse_contract_id(ORIGIN, "origin").expect("origin"),
                    epoch: wire::nonzero_u64(before_epoch, "epoch").expect("epoch"),
                    build: "proptest".into(),
                    after: wire::i64_of(log.seq),
                    through: wire::i64_of(log.seq + 1),
                    last: wire::i64_of(log.seq + 1),
                    frames: vec![bad_frame],
                    artifacts: Vec::new(),
                };
                replica
                    .receive(&p, &reg, ME, HEARTBEAT)
                    .expect_err("resource generation rollback must fail")
            }
            // 4: Snapshot epoch rollback
            4 => {
                let mut bad_snap = log.build_snapshot(&empty);
                bad_snap.epoch = wire::nonzero_u64(before_epoch - 1, "epoch").expect("epoch");
                replica
                    .snapshot(bad_snap, &empty, ME, HEARTBEAT)
                    .expect_err("snapshot epoch rollback must fail")
            }
            // 5: Snapshot sequence rollback
            _ => {
                let mut bad_snap = log.build_snapshot(&empty);
                bad_snap.seq = wire::i64_of(before_hw - 1);
                replica
                    .snapshot(bad_snap, &empty, ME, HEARTBEAT)
                    .expect_err("snapshot sequence rollback must fail")
            }
        };

        prop_assert_eq!(err.reason, reason::SW_REPLICA_GENERATION);
        if rollback_kind < 4 {
            prop_assert_eq!(replica.ask(), before_ask);
            prop_assert!(
                matches!(replica.position(), Position::Following { .. }),
                "position must remain Following after refused page"
            );
        }
        prop_assert_eq!(replica.epoch(), before_epoch);
        prop_assert_eq!(replica.cursor_epoch(), before_cursor_epoch);
        prop_assert_eq!(replica.high_water_seq(), before_hw);
        prop_assert_eq!(machine_rows(&replica), before_rows);
    }
}
