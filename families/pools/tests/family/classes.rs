//! The pools family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb is checked against the effect class its type declares, in the world the
//! family's other tests build: core's real driver loop on the manual clock, over stand-ins for
//! the machines and access families' capabilities.
//!
//! The world is observed as the pool View's rows, folded from the Operations as the family's
//! read folds them, each member's count of resets included, and the list of calls the
//! stand-ins answered, a repeat kept as a repeat.
//!
//! `pool.fill.v1` is run whole through the daemon, children and all, each run a new
//! Operation: a second fill must find nothing to make and ask the stand-ins nothing. The
//! reset's own effect is run as the driver runs it once its children settled, with the
//! children's outcomes given: the children's effects are the stand-ins'. The borrow, the
//! return and the reset write nothing a direct run can change: their effect is the result the
//! kernel records and the pool's read folds, so their laws compare the two runs' answers.

use crate::world;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{Composer, Daemon, DriverConfig, FamilyDaemonSlot, Open, Started, driver};
use sw_family_pools::{Ledger, Record, Settings, register};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ChildOutcome, EffectError, Intent, IntentKey, Interacted,
    KernelConfig, OperationId, OperationState, Receipt, RngIds, Submitted, TerminalKind,
};
use sw_verb::laws::{self, Case, Row, Table};
use world::{Calls, person, policy, pools, stand_in};

/// The fake world: the daemon over the stand-ins, its manual clock, and what they were asked.
struct World {
    daemon: Daemon,
    family_daemon: FamilyDaemonSlot,
    clock: Arc<ManualClock>,
    calls: Calls,
    capabilities: Vec<CapabilityName>,
    keys: AtomicU32,
}

/// A reset's child, settled with `output`.
fn child(key: &str, capability: &str, output: Value) -> ChildOutcome {
    ChildOutcome {
        key: IntentKey::new(key).expect("a key"),
        operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 11),
        capability: CapabilityName::new(capability).expect("a name"),
        state: TerminalKind::Succeeded,
        output: output.as_object().cloned().unwrap_or_default(),
        summary: format!("{key} ran."),
        error: None,
    }
}

impl laws::Driven for World {
    async fn restless(&self) -> Vec<String> {
        self.daemon
            .restless()
            .await
            .expect("what keeps the world from rest")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    async fn step(&self) {
        let mut changes = self.daemon.feed().changes();
        self.daemon.tick();
        // Real time bounds only how long a wait for the next commit lasts: the daemon's
        // clock is the manual one.
        // ast-grep-ignore: no-real-timeout-in-test-files -- debt(timeout): a step waits out 25 ms when no commit follows the tick
        let _ = tokio::time::timeout(Duration::from_millis(25), changes.changed()).await;
    }
}

impl World {
    /// Submits `capability` with `arguments` under a new key, and its record once the world
    /// is at rest.
    async fn submitted(&self, capability: &str, arguments: Value) -> sw_kernel::Operation {
        let n = self.keys.fetch_add(1, Ordering::SeqCst);
        let intent = Intent {
            principal: person(),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!("classes-{n}")).expect("a key"),
            capability: CapabilityName::new(capability).expect("a name"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let id = match self.daemon.submit(intent).await.expect("submitted") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("{capability} was not accepted: {other:?}"),
        };
        laws::come_to_rest(self).await;
        self.record(id).await
    }

    /// Moves the clock past a returned borrow's look again and brings the world to rest: the
    /// borrow wakes, finds its return and settles before any law observes the world.
    async fn wake_settled(&self, borrow: OperationId) {
        self.clock.advance(SignedDuration::from_mins(11));
        laws::come_to_rest(self).await;
        let state = self.record(borrow).await.state;
        assert!(
            matches!(state, OperationState::Settled(_)),
            "the returned borrow {borrow} is still {state:?} once the world is at rest"
        );
    }

    async fn record(&self, id: OperationId) -> sw_kernel::Operation {
        self.daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded")
            .record
    }
}

impl laws::World for World {
    async fn observe(&self) -> Value {
        laws::come_to_rest(self).await;
        let ops = self
            .family_daemon
            .get()
            .expect("the daemon is open")
            .operations_of(self.capabilities.clone())
            .await
            .expect("the Operations");
        let ledger = Ledger::of(ops.iter().map(Record::of));
        let (rows, due) = ledger.rows(&pools(2));
        let calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        json!({"pool": rows, "due": due, "asked": *calls})
    }

    async fn run(&self, decl: &CapabilityDecl, case: &Case) -> Result<Interacted, EffectError> {
        if decl.name.as_str() != sw_family_pools::FILL {
            return laws::drive(self, decl, case).await;
        }
        let op = self
            .submitted(decl.name.as_str(), case.arguments().clone())
            .await;
        let result = op.result.expect("a settled composite has its result");
        match result.error {
            Some(e) => Err(EffectError::new(e.code, e.reason, e.message)),
            None => Ok(Interacted::Done(Receipt {
                provider: "kernel".into(),
                native: Value::Null,
                output: result.output,
                summary: result.summary,
                resource_generation: None,
            })),
        }
    }
}

fn open(dir: &std::path::Path) -> (World, Vec<Arc<CapabilityDecl>>, Started) {
    let calls = Calls::default();
    let mut composer = Composer::new();
    let family_daemon = composer.family_daemon();
    composer.adapter("stub");
    for capability in [
        "machine.fork.v1",
        "machine.stop.v1",
        "machine.start.v1",
        "machine.checkpoint.v1",
        "machine.revert.v1",
        "access.revoke.v1",
    ] {
        composer.capability(stand_in(capability, &calls, None));
    }
    let settings = Settings {
        pools: pools(2),
        follow: false,
    };
    register(&mut composer, settings).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let started = driver::open(
        &composition,
        Open {
            path: &dir.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(43)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let decls: Vec<Arc<CapabilityDecl>> = composition
        .registry
        .decls()
        .filter(|d| d.provider == sw_family_pools::ADAPTER)
        .cloned()
        .collect();
    let world = World {
        daemon: started.daemon.clone(),
        family_daemon,
        clock,
        calls,
        capabilities: composition
            .registry
            .decls()
            .map(|d| d.name.clone())
            .collect(),
        keys: AtomicU32::new(0),
    };
    (world, decls, started)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_registered_verb_keeps_its_class() {
    let dir = tempfile::tempdir().expect("a directory");
    let (world, decls, started) = open(dir.path());
    let decl = |name: &str| {
        decls
            .iter()
            .find(|d| d.name.as_str() == name)
            .unwrap_or_else(|| panic!("{name} is registered"))
            .clone()
    };
    let pool = json!({"pool": "eval"});

    // The rows, in the order the world needs them: the fill first, so the reads find members;
    // then a borrow of eval-1 returned, whose reset the reset row runs again; then a borrow of
    // eval-2 that lends it, which the borrow row runs again under its own Operation.
    // Each fill a new Operation, which is stricter than the class: the kernel reruns one fill
    // under its Operation with the children it already dispatched. A new fill reports what
    // it made, so its answer is not compared; the world after it is the check.
    let fill = Row::Write(vec![
        Case::new(pool.clone())
            .varies(
                "/done/output",
                "a second fill is a new Operation and reports the members it made: none",
            )
            .varies("/done/summary", "it says so"),
    ]);
    let reads = [
        (
            "pool.fill.read.v1",
            Row::Read(vec![Case::new(pool.clone())]),
        ),
        ("pool.observe.v1", Row::Read(vec![Case::new(json!({}))])),
        (
            "pool.grants.read.v1",
            Row::Read(vec![Case::new(json!({"machine": "eval-1"}))]),
        ),
    ];
    let mut names: Vec<&str> = vec![
        "pool.fill.v1",
        "pool.reset.v1",
        "pool.borrow.v1",
        "pool.return.v1",
    ];
    names.extend(reads.iter().map(|(n, _)| *n));
    let mut table = Table::new("family-pools", decls.iter().map(|d| d.name.as_str()), names);

    table.check(&world, &decl("pool.fill.v1"), &fill).await;
    for (name, row) in &reads {
        table.check(&world, &decl(name), row).await;
    }

    let args = json!({"pool": "eval", "member": "eval-1"});
    let b1 = world.submitted("pool.borrow.v1", args).await.id;
    world
        .submitted("pool.return.v1", json!({"borrow": b1.to_string()}))
        .await;
    world.wake_settled(b1).await;
    let reset = json!({"pool": "eval", "member": "eval-1", "instance": "docker",
                       "checkpoint": "seal", "borrow": b1.to_string()});
    let children = vec![
        child("revoke-gitlab", "access.revoke.v1", json!({})),
        child(
            "revert",
            "machine.revert.v1",
            json!({"revert": {"machine": "eval-1", "capture": "c-1"}}),
        ),
        child("start", "machine.start.v1", json!({})),
    ];
    let reset = Case::new(reset).children(children).in_receipt(
        "a reset's own effect composes its settled children's results into the reset the pool \
         folds; the revoke and the revert are the stand-ins' effects",
    );
    table
        .check(&world, &decl("pool.reset.v1"), &Row::Write(vec![reset]))
        .await;

    // A borrow of eval-2, returned and settled, so its run under its own Operation finishes:
    // the wait it holds while lent is the kernel's, which the return ends.
    let args = json!({"pool": "eval", "member": "eval-2"});
    let b2 = world.submitted("pool.borrow.v1", args.clone()).await.id;
    world
        .submitted("pool.return.v1", json!({"borrow": b2.to_string()}))
        .await;
    world.wake_settled(b2).await;
    let borrow = Case::new(args).operation(b2).in_receipt(
        "a borrow lends by the kernel's record of its Operation, and settles with the result \
         the pool's read folds: what it answers is its effect",
    );
    table
        .check(&world, &decl("pool.borrow.v1"), &Row::Write(vec![borrow]))
        .await;
    let back = Case::new(json!({"borrow": b2.to_string()})).in_receipt(
        "a return is the kernel's record of its result, which the borrow and the pool's read \
         take: what it answers is its effect",
    );
    table
        .check(&world, &decl("pool.return.v1"), &Row::Write(vec![back]))
        .await;

    world.daemon.stop();
    let Started { thread, .. } = started;
    thread.join().expect("the driver ends");
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
