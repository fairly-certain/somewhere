//! The client fixtures replayed against the core and a fake daemon on a Unix socket, and
//! against the Rust `forged-harness` on a real socket when `SOMEWHERE_SWD_HARNESS` names it,
//! and the stream, cache and Operation Intent behaviour the fixtures do not script.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod harness;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sw_client_core::fake::DaemonCounters;
use sw_client_core::fake::{FakeDaemon, settle};
use sw_client_core::fixture::{
    ClientAction, ClientFixture, DaemonFault, ExpectedDaemon, load_client_fixture,
};
use sw_client_core::{
    Core, CoreConfig, CoreError, Frame, HostClock, IntentState, OperationRecord, Outcome,
    OutputEnd, OutputListener, OutputQuery, ReconcileReason, RetryPolicy, StreamListener,
    StreamState, ViewPage, default_config,
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture_path(name: &str) -> String {
    root()
        .join("docs/proposals/forge/core-platform/fixtures")
        .join(name)
        .display()
        .to_string()
}

/// The failure deadline of every wait on an event here: the event ends the wait, and a
/// bound that runs out fails the test naming what did not happen.
const BOUND: Duration = Duration::from_secs(30);

/// A clock the test moves; a sleep advances it at once. A test may hold it: a sleep then
/// parks until the test releases it, so the test can act while the core waits.
struct ManualClock {
    now: AtomicI64,
    parking: Watched<Parking>,
}

#[derive(Default)]
struct Parking {
    held: bool,
    parked: u32,
}

impl ManualClock {
    fn new(ms: i64) -> Self {
        ManualClock {
            now: AtomicI64::new(ms),
            parking: Watched::default(),
        }
    }

    fn advance(&self, ms: u64) {
        self.now.fetch_add(ms as i64, Ordering::SeqCst);
    }

    /// From now on a sleep parks until [`ManualClock::release`].
    fn hold(&self) {
        self.parking.update(|p| p.held = true);
    }

    /// Lets every parked sleep go on.
    fn release(&self) {
        self.parking.update(|p| p.held = false);
    }

    /// Waits for a sleep to park on the held clock.
    fn wait_parked(&self, what: &str) {
        drop(self.parking.wait(what, |p| p.parked > 0));
    }
}

impl HostClock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }

    fn sleep_ms(&self, ms: u64) {
        self.parking.update(|p| p.parked += 1);
        drop(
            self.parking
                .wait("the test to release the clock", |p| !p.held),
        );
        self.parking.update(|p| p.parked -= 1);
        self.advance(ms);
    }
}

/// A record that callbacks write and a test waits on: each write wakes the waiter.
#[derive(Default)]
struct Watched<T> {
    value: Mutex<T>,
    changed: Condvar,
}

impl<T> Watched<T> {
    /// The record, locked. A test that failed while holding it poisoned it; the record is
    /// still whole, so a callback after that goes on and the test's own failure is the one
    /// reported.
    fn lock(&self) -> MutexGuard<'_, T> {
        self.value.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, change: impl FnOnce(&mut T)) {
        change(&mut self.lock());
        self.changed.notify_all();
    }

    /// Waits up to [`BOUND`] for `done` to hold of the record, and answers it locked.
    fn wait(&self, what: &str, mut done: impl FnMut(&T) -> bool) -> MutexGuard<'_, T> {
        let (record, waited) = self
            .changed
            .wait_timeout_while(self.lock(), BOUND, |t| !done(t))
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() {
            drop(record);
            panic!("timed out waiting for {what}");
        }
        record
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "fcc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("a temporary directory");
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fake daemon, a clock and a core's configuration, from a fixture's setup.
struct World {
    _dir: Dir,
    fixture: ClientFixture,
    clock: Arc<ManualClock>,
    fake: Arc<FakeDaemon>,
    config: CoreConfig,
}

impl World {
    fn new(name: &str) -> Self {
        let fixture = load_client_fixture(fixture_path(name)).expect("the fixture parses");
        let dir = Dir::new();
        let socket = dir.0.join("sw-api.sock").display().to_string();
        let store = dir.0.join("client.db").display().to_string();
        let clock = Arc::new(ManualClock::new(fixture.setup.clock_ms));
        let fake = FakeDaemon::start(
            socket.clone(),
            root().display().to_string(),
            fixture.setup.clone(),
            clock.clone(),
        )
        .expect("the fake daemon starts");
        let config = World::config(&fixture, socket, store);
        World {
            _dir: dir,
            fixture,
            clock,
            fake,
            config,
        }
    }

    /// A core's configuration for the fixture's client on `socket`.
    fn config(fixture: &ClientFixture, socket: String, store: String) -> CoreConfig {
        CoreConfig {
            receipt_ttl_ms: fixture.setup.receipt_ttl_ms,
            request_timeout_ms: 2000,
            liveness_ms: 2000,
            retry: RetryPolicy {
                base_ms: 10,
                cap_ms: 300_000,
                stable_ms: 30_000,
            },
            seed: Some(1),
            ..default_config(socket, store, fixture.setup.client.clone())
        }
    }

    fn core(&self) -> Arc<Core> {
        Core::with_clock(self.config.clone(), self.clock.clone()).expect("the core opens")
    }
}

/// The daemon side of a replay: the scripted fake on the socket, or the Rust `forged-harness`
/// behind a proxy.
trait Daemons {
    /// Moves the daemon's clock with the client's.
    fn advance(&self, ms: u64);
    /// Applies a fixture's daemon fault, or says why it could not.
    fn apply(&self, fault: &DaemonFault) -> Result<(), String>;
    /// What the daemon now on the socket has done, as the step expects it.
    fn counters(&self, want: &ExpectedDaemon) -> DaemonCounters;
    /// Whether `actual` is the daemon or Operation the fixture names `named`.
    fn names(&self, named: &str, actual: &str) -> bool;
}

/// The scripted fake shares the client's clock and writes the samples' IDs.
struct Fake<'a>(&'a World);

impl Daemons for Fake<'_> {
    fn advance(&self, _ms: u64) {}

    fn apply(&self, fault: &DaemonFault) -> Result<(), String> {
        self.0.fake.apply(fault.clone()).map_err(|e| e.to_string())
    }

    fn counters(&self, _want: &ExpectedDaemon) -> DaemonCounters {
        self.0.fake.counters()
    }

    fn names(&self, named: &str, actual: &str) -> bool {
        named == actual
    }
}

impl Daemons for harness::Live {
    fn advance(&self, ms: u64) {
        harness::Live::advance(self, ms);
    }

    fn apply(&self, fault: &DaemonFault) -> Result<(), String> {
        harness::Live::apply(self, fault)
    }

    fn counters(&self, want: &ExpectedDaemon) -> DaemonCounters {
        harness::Live::counters(self, want)
    }

    fn names(&self, named: &str, actual: &str) -> bool {
        harness::Live::names(self, named, actual)
    }
}

/// Replays a fixture's steps through the core against `daemons`, and answers every
/// expectation that failed.
fn replay(
    fixture: &ClientFixture,
    clock: &ManualClock,
    daemons: &dyn Daemons,
    open: &dyn Fn() -> Arc<Core>,
) -> Vec<String> {
    assert!(!fixture.steps.is_empty());
    let mut core = open();
    let mut failures = Vec::new();
    for step in &fixture.steps {
        clock.advance(step.advance_ms);
        daemons.advance(step.advance_ms);
        for fault in &step.daemon {
            if let Err(e) = daemons.apply(fault) {
                failures.push(format!("{}: {fault:?}: {e}", step.name));
            }
        }
        let mut last: Option<(Outcome, Option<ReconcileReason>, Option<bool>)> = None;
        for action in &step.client {
            match action {
                ClientAction::Submit {
                    key,
                    capability,
                    arguments,
                } => {
                    let s = core
                        .submit(capability.clone(), arguments.clone(), Some(key.clone()))
                        .unwrap_or_else(|e| panic!("{}: submit: {e}", step.name));
                    last = Some((s.outcome, s.reason, Some(s.new_operation)));
                }
                ClientAction::SubmitSame { key } => {
                    let row = core
                        .intents()
                        .expect("the store's Intents")
                        .into_iter()
                        .find(|r| &r.key == key)
                        .unwrap_or_else(|| panic!("{}: no Intent {key}", step.name));
                    let s = core
                        .submit(row.capability, row.arguments, Some(key.clone()))
                        .unwrap_or_else(|e| panic!("{}: submit_same: {e}", step.name));
                    last = Some((s.outcome, s.reason, Some(s.new_operation)));
                }
                ClientAction::SaveDraft {
                    key,
                    capability,
                    arguments,
                } => {
                    core.save_draft(capability.clone(), arguments.clone(), Some(key.clone()))
                        .unwrap_or_else(|e| panic!("{}: save_draft: {e}", step.name));
                }
                ClientAction::Reconcile => {
                    let results = core
                        .reconcile()
                        .unwrap_or_else(|e| panic!("{}: reconcile: {e}", step.name));
                    if let Some(r) = results.last() {
                        last = Some((r.outcome, r.reason, None));
                    }
                }
                ClientAction::Restart => {
                    // No harness child of another test may hold a copy of the store's lock.
                    let forking = harness::forking();
                    drop(core);
                    core = open();
                    drop(forking);
                }
                ClientAction::Cancel { key } => {
                    let operation = core
                        .intents()
                        .expect("the store's Intents")
                        .into_iter()
                        .find(|r| &r.key == key)
                        .and_then(|r| r.operation)
                        .unwrap_or_else(|| panic!("{}: {key} names no Operation", step.name));
                    let c = core
                        .cancel(operation)
                        .unwrap_or_else(|e| panic!("{}: cancel: {e}", step.name));
                    last = Some((c.outcome, None, None));
                }
                ClientAction::Probe => {
                    core.probe()
                        .unwrap_or_else(|e| panic!("{}: probe: {e}", step.name));
                }
            }
        }
        let mut fail = |what: String| failures.push(format!("{}: {what}", step.name));
        let e = &step.expect;
        if let Some(outcome) = e.outcome {
            match last {
                Some((got, _, _)) if got == outcome => {}
                other => fail(format!("outcome {outcome:?}, got {other:?}")),
            }
        }
        if let Some(reason) = e.reason
            && last.and_then(|l| l.1) != Some(reason)
        {
            fail(format!("reason {reason:?}, got {last:?}"));
        }
        if let Some(new) = e.new_operation
            && last.and_then(|l| l.2) != Some(new)
        {
            fail(format!("new_operation {new}, got {last:?}"));
        }
        let rows = core.intents().expect("the store's Intents");
        for want in &e.intents {
            let parent = |got: &Option<String>| match (&want.parent, got) {
                (None, None) => true,
                (Some(named), Some(actual)) => daemons.names(named, actual),
                _ => false,
            };
            match rows.iter().find(|r| r.key == want.key && parent(&r.parent)) {
                None => fail(format!("no Intent {}", want.key)),
                Some(got) => {
                    if got.state != want.state {
                        fail(format!(
                            "{} is {:?}, not {:?} ({:?})",
                            want.key, got.state, want.state, got.detail
                        ));
                    }
                    if want
                        .authority
                        .as_ref()
                        .is_some_and(|a| !daemons.names(a, &got.authority))
                    {
                        fail(format!("{} has authority {}", want.key, got.authority));
                    }
                    if let Some(named) = &want.operation
                        && !got
                            .operation
                            .as_ref()
                            .is_some_and(|actual| daemons.names(named, actual))
                    {
                        fail(format!("{} names {:?}", want.key, got.operation));
                    }
                }
            }
        }
        if let Some(n) = e.drafts {
            let drafts = rows
                .iter()
                .filter(|r| r.state == IntentState::Draft)
                .count() as u32;
            if drafts != n {
                fail(format!("{drafts} drafts, not {n}"));
            }
        }
        if let Some(d) = &e.daemon {
            let c = daemons.counters(d);
            let checks: [(&str, Option<u64>, u64); 5] = [
                ("intents_posted", d.intents_posted, c.intents_posted),
                ("lookups", d.lookups, c.lookups),
                ("operations", d.operations, c.operations),
                ("effects", d.effects, c.effects),
                ("unguarded", d.unguarded, c.unguarded),
            ];
            for (name, want, got) in checks {
                if let Some(want) = want
                    && want != got
                {
                    fail(format!("daemon {name} {got}, not {want}"));
                }
            }
            if d.id.as_ref().is_some_and(|id| !daemons.names(id, &c.id)) {
                fail(format!("daemon {} on the socket", c.id));
            }
            if d.epoch.is_some_and(|epoch| epoch != c.epoch) {
                fail(format!("daemon epoch {}", c.epoch));
            }
        }
        if let Some(s) = &e.session {
            let daemon = core.daemon().expect("the session's daemon");
            if let Some(named) = &s.daemon
                && !daemon.as_ref().is_some_and(|d| daemons.names(named, &d.id))
            {
                fail(format!("session daemon {daemon:?}"));
            }
            if s.epoch.is_some() && s.epoch != daemon.as_ref().and_then(|d| d.epoch) {
                fail(format!("session epoch {daemon:?}"));
            }
        }
        for fault in &step.then {
            if let Err(e) = daemons.apply(fault) {
                failures.push(format!("{}: then {fault:?}: {e}", step.name));
            }
        }
    }
    failures
}

#[test]
fn client_s1_replays() {
    let world = World::new("client-s1.yaml");
    let failures = replay(&world.fixture, &world.clock, &Fake(&world), &|| {
        world.core()
    });
    assert!(
        failures.is_empty(),
        "client-s1.yaml:\n  {}",
        failures.join("\n  ")
    );
    assert_eq!(
        world.fake.counters().unguarded,
        0,
        "every request carried the API header"
    );
}

/// client-s1.yaml against the Rust `forged-harness` on a real socket, as
/// `make swd-rust` runs it: the same steps through the same core.
#[test]
fn client_s1_replays_against_the_harness() {
    let Some(binary) = harness::binary() else {
        eprintln!("SOMEWHERE_SWD_HARNESS is unset: make swd-rust replays against the Rust forged");
        return;
    };
    let fixture = load_client_fixture(fixture_path("client-s1.yaml")).expect("the fixture parses");
    let dir = harness::Dir::new("fcs");
    let socket = dir.0.join("sw-api.sock");
    let clock = Arc::new(ManualClock::new(fixture.setup.clock_ms));
    let live = harness::Live::start(
        binary,
        socket.clone(),
        &fixture.setup.daemon_id,
        &sw_client_core::core::rfc3339(fixture.setup.clock_ms),
    );
    let config = World::config(
        &fixture,
        socket.display().to_string(),
        dir.0.join("client.db").display().to_string(),
    );
    let open = || Core::with_clock(config.clone(), clock.clone()).expect("the core opens");
    let failures = replay(&fixture, &clock, &live, &open);
    eprintln!(
        "client-s1.yaml against forged-harness: {} steps, {} failed; {}",
        fixture.steps.len(),
        failures.len(),
        live.summary()
    );
    assert!(
        failures.is_empty(),
        "client-s1.yaml against forged-harness:\n  {}",
        failures.join("\n  ")
    );
    assert_eq!(live.unguarded(), 0, "every request carried the API header");
}

/// The core's subscription to the machines View against `forged-harness`: it reads the View,
/// follows `/v1/events` after its cursor, and a wake's accepted and settled frames reach the
/// listener within a second, with no View read in between.
#[test]
fn a_subscription_against_the_harness_sees_a_wake_within_a_second() {
    let Some(binary) = harness::binary() else {
        return;
    };
    let fixture = load_client_fixture(fixture_path("client-s1.yaml")).expect("the fixture parses");
    let dir = harness::Dir::new("fcs");
    let socket = dir.0.join("sw-api.sock");
    let clock = Arc::new(ManualClock::new(fixture.setup.clock_ms));
    let _live = harness::Live::start(
        binary,
        socket.clone(),
        &fixture.setup.daemon_id,
        &sw_client_core::core::rfc3339(fixture.setup.clock_ms),
    );
    let config = World::config(
        &fixture,
        socket.display().to_string(),
        dir.0.join("client.db").display().to_string(),
    );
    let core = Core::with_clock(config, clock).expect("the core opens");
    let listener = Arc::new(Collect::default());
    let _sub = core.subscribe("machines".into(), None, listener.clone());
    let snapshots = listener
        .wait("the connected stream", |l| {
            l.states
                .iter()
                .any(|s| matches!(s, StreamState::Connected { .. }))
        })
        .snapshots
        .len();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): a wake must arrive within a second of real time
    let sent = Instant::now();
    let submitted = core
        .submit(
            "machine.start.v1".into(),
            r#"{"machine":"apple/int-9299"}"#.into(),
            Some("sub-1".into()),
        )
        .expect("the wake is sent");
    let operation = submitted.operation.expect("the wake's Operation").id;
    let mut accepted = None;
    let log = listener.wait("the wake's settled frame", |l| {
        let ours = |event: &str| {
            l.frames
                .iter()
                .any(|f| f.event == event && f.data.contains(operation.as_str()))
        };
        if accepted.is_none() && ours("accepted") {
            accepted = Some(sent.elapsed());
        }
        ours("settled")
    });
    let settled = sent.elapsed();
    eprintln!(
        "the core's machines subscription against forged-harness: accepted after {accepted:?}, settled after {settled:?}"
    );
    assert!(
        accepted.is_some_and(|a| a < Duration::from_secs(1)) && settled < Duration::from_secs(1),
        "accepted after {accepted:?}, settled after {settled:?}"
    );
    assert_eq!(
        log.snapshots.len(),
        snapshots,
        "the rows changed through frames, with no View read"
    );
}

/// What a stream told its listener.
#[derive(Default)]
struct Log {
    frames: Vec<Frame>,
    snapshots: Vec<ViewPage>,
    operations: Vec<OperationRecord>,
    states: Vec<StreamState>,
}

type Collect = Watched<Log>;

impl StreamListener for Collect {
    fn on_frame(&self, frame: Frame) {
        self.update(|l| l.frames.push(frame));
    }
    fn on_snapshot(&self, page: ViewPage) {
        self.update(|l| l.snapshots.push(page));
    }
    fn on_operation(&self, operation: OperationRecord) {
        self.update(|l| l.operations.push(operation));
    }
    fn on_state(&self, state: StreamState) {
        self.update(|l| l.states.push(state));
    }
}

/// Waits up to [`BOUND`] for `done` to hold of what the fake has seen.
fn wait_for_fake(
    fake: &FakeDaemon,
    what: &str,
    done: impl FnMut(&sw_client_core::fake::waiting::FakeSeen<'_>) -> bool,
) {
    assert!(fake.wait(BOUND, done), "timed out waiting for {what}");
}

const START: &str = r#"{"machine":"apple/int-9313","resource_generation":14}"#;

#[test]
fn a_subscription_reads_the_view_then_resumes_after_the_last_id() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let listener = Arc::new(Collect::default());
    let sub = core.subscribe("machines".into(), None, listener.clone());
    let first = listener
        .wait("the first page", |l| !l.snapshots.is_empty())
        .snapshots[0]
        .clone();
    assert!(!first.cached);
    assert!(first.body.contains("res_apple_int-9313"));
    let view_cursor = first.cursor.clone().unwrap();
    wait_for_fake(&world.fake, "a resume after the View's cursor", |s| {
        s.counters.stream_afters.contains(&view_cursor)
    });

    core.submit(
        "machine.start.v1".into(),
        START.into(),
        Some("sub-1".into()),
    )
    .unwrap();
    let last = listener
        .wait("the accepted Operation's seven entries", |l| {
            l.frames.len() >= 7
        })
        .frames
        .last()
        .unwrap()
        .id
        .clone()
        .unwrap();
    wait_for_fake(&world.fake, "a resume after the last frame's id", |s| {
        s.counters.stream_afters.contains(&last)
    });
    world.fake.advance_journal(2);
    let frames = listener
        .wait("the frames after the resume", |l| l.frames.len() >= 9)
        .frames
        .clone();
    let ids: Vec<_> = frames.iter().map(|f| f.id.clone().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.dedup();
    assert_eq!(
        ids, sorted,
        "no frame is delivered twice across reconnections"
    );
    assert_eq!(frames[0].event, "accepted");
    assert_eq!(frames[8].event, "note");
    assert_eq!(sub.cursor(), frames.last().unwrap().id);
    assert!(
        listener
            .lock()
            .states
            .iter()
            .any(|s| matches!(s, StreamState::Reconnecting { .. }))
    );
    sub.cancel();
    assert!(!sub.is_active());
    assert_eq!(world.fake.counters().unguarded, 0);
}

#[test]
fn a_cursor_the_daemon_cannot_continue_is_answered_with_a_resnapshot() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let listener = Arc::new(Collect::default());
    let stale = format!("{}:0:5", world.fixture.setup.daemon_id);
    let sub = core.subscribe("machines".into(), Some(stale.clone()), listener.clone());
    let page = listener
        .wait("the re-read View", |l| !l.snapshots.is_empty())
        .snapshots[0]
        .clone();
    let now = page.cursor.clone().unwrap();
    wait_for_fake(
        &world.fake,
        "the stream continuing from the resnapshot cursor",
        |s| s.counters.stream_afters.contains(&now),
    );
    assert_eq!(world.fake.counters().stream_afters[0], stale);
    assert!(
        listener.lock().frames.is_empty(),
        "a resnapshot is not an entry"
    );
    sub.cancel();
}

#[test]
fn operation_events_follow_the_journal_until_settled() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let s = core
        .submit("machine.start.v1".into(), START.into(), Some("ev-1".into()))
        .unwrap();
    assert_eq!(s.outcome, Outcome::Accepted);
    assert!(s.new_operation);
    let op = s.operation.unwrap().id;
    let listener = Arc::new(Collect::default());
    let sub = core.events(op.clone(), None, listener.clone());
    let log = listener.wait("the end of the stream", |l| {
        l.states
            .iter()
            .any(|s| matches!(s, StreamState::Ended { .. }))
    });
    let kinds: Vec<String> = log.frames.iter().map(|f| f.event.clone()).collect();
    assert_eq!(
        kinds,
        [
            "accepted",
            "intent",
            "effect_begun",
            "receipt",
            "result",
            "published",
            "settled"
        ]
    );
    assert!(log.states.contains(&StreamState::Ended {
        reason: "settled".into()
    }));
    assert_eq!(log.operations[0].id, op);
    drop(log);
    sub.cancel();
}

#[test]
fn a_cancel_stays_requested_until_the_operation_confirms_it() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let op = core
        .submit(
            "machine.start.v1".into(),
            START.into(),
            Some("cancel-me".into()),
        )
        .unwrap()
        .operation
        .unwrap()
        .id;
    let status = core.cancel(op.clone()).unwrap();
    assert_eq!(status.outcome, Outcome::Accepted);
    assert_eq!(
        status.intent.state,
        IntentState::Accepted,
        "requested, not confirmed"
    );
    assert!(status.operation.unwrap().cancel_requested);
    let again = core.cancel(op.clone()).unwrap();
    assert_eq!(
        again.intent.key, status.intent.key,
        "one cancel Intent per client"
    );

    settle(&world.fake, &op, "cancelled");
    let record = core.operation(op.clone()).unwrap();
    assert!(record.terminal);
    let rows = core.intents().unwrap();
    let cancel = rows
        .iter()
        .find(|r| r.parent.as_deref() == Some(op.as_str()))
        .unwrap();
    assert_eq!(cancel.state, IntentState::Settled);
    assert_eq!(cancel.detail.as_deref(), Some("cancelled"));
    let root = rows.iter().find(|r| r.key == "cancel-me").unwrap();
    assert_eq!(root.state, IntentState::Settled);
}

#[test]
fn an_answer_for_a_superseded_attempt_is_refused() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let op = core
        .submit("machine.start.v1".into(), START.into(), Some("ask".into()))
        .unwrap()
        .operation
        .unwrap()
        .id;
    let s = core
        .answer(op, "attempt-1".into(), r#"{"reply":"once"}"#.into())
        .unwrap();
    assert_eq!(s.outcome, Outcome::Refused);
    assert_eq!(s.refusal.unwrap().code, "attempt-superseded");
    assert_eq!(s.intent.state, IntentState::Refused);
}

#[test]
fn a_code_answers_the_open_attempt_once_and_the_store_keeps_it_without_the_code() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let op = core
        .submit("machine.start.v1".into(), START.into(), Some("code".into()))
        .unwrap()
        .operation
        .unwrap()
        .id;
    let row = serde_json::json!({
        "answer_key": "attempt-1", "action": "machine.start.v1", "replies": [], "on_expiry": "fail",
        "interaction": {"kind": "code_entry", "subject": "work-vpn", "purpose": "p", "attempt": "attempt-1",
            "place": "app", "secret_path": "stdin_once"}
    });
    world.fake.raise(op.clone(), row.to_string()).unwrap();
    let s = core
        .answer(
            op.clone(),
            "attempt-1".into(),
            r#"{"code":"123456"}"#.into(),
        )
        .unwrap();
    assert_eq!(s.outcome, Outcome::Accepted);
    let delivered = world.fake.delivered();
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        delivered[0].arguments, r#"{"code":"123456"}"#,
        "the code went in the body"
    );
    let rows = core.intents().unwrap();
    let kept = rows
        .iter()
        .find(|r| r.parent.as_deref() == Some(op.as_str()) && r.key == "attempt-1")
        .unwrap();
    assert!(
        !kept.arguments.contains("123456"),
        "the store keeps the answer without the code: {}",
        kept.arguments
    );
    let again = core
        .answer(op, "attempt-1".into(), r#"{"code":"654321"}"#.into())
        .unwrap_err();
    assert!(
        matches!(again, CoreError::KeyReused { .. }),
        "one answer per attempt"
    );
}

#[test]
fn the_cache_answers_while_the_daemon_is_unreachable() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let live = core.view("machines".into(), None, None, None).unwrap();
    assert!(!live.cached);
    world.fake.apply(DaemonFault::Partition).unwrap();
    world.clock.advance(60_000);
    let cached = core.view("machines".into(), None, None, None).unwrap();
    assert!(cached.cached);
    assert_eq!(cached.age_ms, 60_000);
    assert_eq!(cached.body, live.body);
    assert!(matches!(
        core.view("registry".into(), None, None, None),
        Err(CoreError::Unreachable { .. })
    ));
}

#[test]
fn a_view_of_a_subject_asks_for_it_and_is_cached_apart() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let vpn = core
        .view_of("readiness".into(), "vpn".into(), None, None, None)
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&vpn.body).unwrap();
    assert_eq!(value["arguments"]["subject"], "vpn");
    assert_eq!(value["rows"].as_array().map(Vec::len), Some(2));
    assert!(matches!(
        core.view_of("readiness".into(), "aws".into(), None, None, None),
        Err(CoreError::Refused { .. })
    ));
    world.fake.apply(DaemonFault::Partition).unwrap();
    let cached = core
        .view_of("readiness".into(), "vpn".into(), None, None, None)
        .unwrap();
    assert!(cached.cached);
    assert_eq!(cached.body, vpn.body);
    assert!(matches!(
        core.view("readiness".into(), None, None, None),
        Err(CoreError::Unreachable { .. })
    ));
}

#[test]
fn a_view_with_arguments_sends_them_and_is_cached_apart() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let arguments = |branch: &str| {
        std::collections::HashMap::from([
            ("repo".to_string(), "frontend".to_string()),
            ("branch".to_string(), branch.to_string()),
        ])
    };
    let plan = core
        .view_with("pipelines".into(), arguments("INT-9313"), None, None, None)
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&plan.body).unwrap();
    assert_eq!(value["view"], "pipelines");
    assert!(matches!(
        core.view_with(
            "pipelines".into(),
            std::collections::HashMap::from([("cursor".to_string(), "x".to_string())]),
            None,
            None,
            None
        ),
        Err(CoreError::Invalid { .. })
    ));
    world.fake.apply(DaemonFault::Partition).unwrap();
    let cached = core
        .view_with("pipelines".into(), arguments("INT-9313"), None, None, None)
        .unwrap();
    assert!(cached.cached);
    assert_eq!(cached.body, plan.body);
    assert!(matches!(
        core.view_with("pipelines".into(), arguments("INT-1"), None, None, None),
        Err(CoreError::Unreachable { .. })
    ));
}

#[test]
fn the_observation_views_decode_at_contract_9() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let notifications = core.view("notifications".into(), None, None, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&notifications.body).unwrap();
    assert_eq!(value["contract_version"], 9);
    assert_eq!(value["rules"][0]["id"], "pipeline-finished");
    assert_eq!(value["rows"][0]["alert"], true);
    let pipelines = core.view("pipelines".into(), None, None, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&pipelines.body).unwrap();
    assert_eq!(
        value["rows"][0]["current"]["project"],
        "development/frontend/frontend"
    );
    let view = core.view("vpn".into(), None, None, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&view.body).unwrap();
    assert_eq!(value["view"], "vpn");
    assert!(!value["rows"].as_array().unwrap().is_empty(), "vpn");
}

#[test]
fn the_namespace_view_keeps_each_meaning_and_its_contradictions() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let view = core
        .view_of("namespace".into(), "staging/ns-20".into(), None, None, None)
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&view.body).unwrap();
    assert_eq!(value["arguments"]["subject"], "staging/ns-20");
    let meanings: std::collections::BTreeSet<&str> = value["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["meaning"].as_str().unwrap())
        .collect();
    assert_eq!(
        meanings.into_iter().collect::<Vec<_>>(),
        ["intended", "last_deployed", "running"]
    );
    assert_eq!(value["contradictions"][0]["cause"], "unknown");
    assert!(
        core.view_of("namespace".into(), "staging/ns-99".into(), None, None, None)
            .is_err()
    );
}

#[test]
fn views_page_by_continuation() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let first = core.view("machines".into(), None, Some(1), None).unwrap();
    let next = first
        .continuation
        .clone()
        .expect("one row of two leaves a continuation");
    let second = core
        .view("machines".into(), Some(next), Some(1), None)
        .unwrap();
    assert!(second.continuation.is_none());
    assert!(first.body.contains("res_apple_int-9299"));
    assert!(second.body.contains("res_apple_int-9313"));
}

#[test]
fn another_payload_under_a_key_is_refused_without_sending() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    core.submit("machine.start.v1".into(), START.into(), Some("k".into()))
        .unwrap();
    let posted = world.fake.counters().intents_posted;
    let other = core.submit(
        "machine.start.v1".into(),
        r#"{"machine":"apple/int-9299"}"#.into(),
        Some("k".into()),
    );
    assert!(matches!(other, Err(CoreError::KeyReused { .. })));
    assert_eq!(world.fake.counters().intents_posted, posted);
    // The same Intent again names the same Operation.
    let again = core
        .submit("machine.start.v1".into(), START.into(), Some("k".into()))
        .unwrap();
    assert_eq!(again.outcome, Outcome::Accepted);
    assert!(!again.new_operation);
    assert_eq!(world.fake.counters().operations, 1);
}

#[test]
fn an_unknown_capability_or_undeclared_argument_sends_nothing() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    assert!(matches!(
        core.submit("machine.delete.v1".into(), "{}".into(), None),
        Err(CoreError::UnknownCapability { .. })
    ));
    assert!(matches!(
        core.submit(
            "machine.start.v1".into(),
            r#"{"machine":"m","force":true}"#.into(),
            None
        ),
        Err(CoreError::SchemaMismatch { .. })
    ));
    assert_eq!(world.fake.counters().intents_posted, 0);
    assert!(core.intents().unwrap().is_empty());
}

#[test]
fn give_way_goes_to_the_daemons_lifetime_operation() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let submission = core.give_way().unwrap();
    assert_eq!(submission.outcome, Outcome::Accepted, "{submission:?}");
    let id = world.fake.counters().id;
    assert_eq!(submission.intent.parent.as_deref(), Some(id.as_str()));
    assert_eq!(submission.intent.capability, "kernel.operation.give-way.v1");
    assert_eq!(world.fake.counters().give_ways, 1);
}

#[test]
fn a_trigger_asks_an_observation_for_its_next_read_each_time() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let view = core.view("pipelines".into(), None, None, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&view.body).unwrap();
    let observation = value["arguments"]["operations"][0].as_str().unwrap();
    let first = core.trigger(observation.into()).unwrap();
    let second = core.trigger(observation.into()).unwrap();
    assert_eq!(first.outcome, Outcome::Accepted, "{first:?}");
    assert_eq!(second.outcome, Outcome::Accepted, "{second:?}");
    assert_eq!(first.intent.capability, "kernel.operation.trigger.v1");
    assert_eq!(first.intent.parent.as_deref(), Some(observation));
    assert_ne!(
        first.intent.key, second.intent.key,
        "each refresh is its own Intent"
    );
    let delivered = world.fake.delivered();
    assert_eq!(delivered.len(), 2);
    assert!(
        delivered
            .iter()
            .all(|d| d.operation == observation && d.capability == "kernel.operation.trigger.v1")
    );
}

#[test]
fn waiting_for_the_daemon_probes_through_the_retry_owner_within_its_deadline() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    let running = core.probe().unwrap();
    // Another build than the one named answers at once.
    let answered = core.wait_for_daemon(None, 5_000).unwrap();
    assert_eq!(answered.map(|d| d.id), Some(running.id.clone()));
    // The named build still answering is waited out to the deadline, on the core's clock.
    let start = world.clock.now_ms();
    assert_eq!(
        core.wait_for_daemon(running.build.clone(), 5_000).unwrap(),
        None
    );
    assert!(world.clock.now_ms() - start >= 5_000);
    // An unreachable socket is retried with backoff until the daemon answers again. The
    // clock is held, so the core's first wait parks until the daemon is back, and the
    // deadline is not spent on the test's clock before the healer runs.
    world.fake.apply(DaemonFault::Partition).unwrap();
    world.clock.hold();
    let clock = world.clock.clone();
    let fake = world.fake.clone();
    let healer = std::thread::spawn(move || {
        clock.wait_parked("the probe's wait before its retry");
        fake.apply(DaemonFault::Heal).unwrap();
        clock.release();
    });
    let before = world.clock.now_ms();
    let back = core.wait_for_daemon(None, 86_400_000).unwrap();
    assert_eq!(back.map(|d| d.id), Some(running.id));
    healer.join().unwrap();
    assert!(
        world.clock.now_ms() > before,
        "the retry waited out its backoff on the core's clock"
    );
}

/// What a raw-output stream told its listener.
#[derive(Default)]
struct Told {
    frames: Vec<(String, String)>,
    end: Option<OutputEnd>,
}

type Output = Watched<Told>;

impl OutputListener for Output {
    fn on_frame(&self, kind: String, frame: String) {
        self.update(|t| t.frames.push((kind, frame)));
    }
    fn on_end(&self, end: OutputEnd) {
        self.update(|t| t.end = Some(end));
    }
}

fn follow(components: &[&str]) -> OutputQuery {
    OutputQuery {
        components: components.iter().map(|c| c.to_string()).collect(),
        cursor: None,
        filter: None,
        since: None,
        follow: true,
        delegation: None,
    }
}

const BEHIND: &str =
    r#"{"kind":"behind","cursors":{"mis":{"id":"ino:7","offset":200}},"detail":"slow"}"#;

#[test]
fn output_skips_keep_alives_reads_again_after_behind_and_ends_on_an_error_frame() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    world.fake.serve_output(
        "apple/int-9313".into(),
        vec![
            [
                "",
                r#"{"kind":"line","component":"mis","message":"started"}"#,
                "",
                r#"{"kind":"cursor","cursors":{"mis":{"id":"ino:7","offset":100}},"owner":"dmn_00000000000000000000000001"}"#,
                r#"{"kind":"line","component":"mis","message":"busy"}"#,
                BEHIND,
            ]
            .join("\n"),
            [
                r#"{"kind":"line","component":"mis","message":"after"}"#,
                r#"{"kind":"some-later-kind"}"#,
                r#"{"kind":"error","error":{"code":"authority-unavailable","message":"dmn_02 is unavailable"}}"#,
            ]
            .join("\n"),
        ],
    );
    let out = Arc::new(Output::default());
    let mut query = follow(&["mis"]);
    query.filter = Some("a b".into());
    query.delegation = Some("dec_01M6GZ0NM81S1D9JQ8GS4GHR70".into());
    let stream = core
        .output("apple/int-9313".into(), query, out.clone())
        .unwrap();
    let told = out.wait("the stream ends", |t| t.end.is_some());
    let kinds: Vec<String> = told.frames.iter().map(|f| f.0.clone()).collect();
    assert_eq!(
        kinds,
        ["line", "cursor", "line", "behind", "line"],
        "keep-alives and unknown kinds skipped"
    );
    match told.end.clone().unwrap() {
        OutputEnd::Failed { error } => assert!(error.contains("authority-unavailable"), "{error}"),
        other => panic!("ended {other:?}"),
    }
    drop(told);
    assert_eq!(
        stream.cursor().as_deref(),
        Some(r#"{"mis":{"id":"ino:7","offset":200}}"#),
        "the behind frame's cursors are kept"
    );
    let reads = world.fake.output_reads();
    assert_eq!(reads.len(), 2, "one read, then one from the behind cursors");
    assert_eq!(reads[0].machine, "apple/int-9313");
    assert_eq!(reads[0].components.as_deref(), Some("mis"));
    assert_eq!(reads[0].cursor, None);
    assert_eq!(reads[0].filter.as_deref(), Some("a b"));
    assert!(reads[0].follow);
    assert_eq!(
        reads[1].cursor.as_deref(),
        Some(r#"{"mis":{"id":"ino:7","offset":200}}"#)
    );
    assert!(
        reads
            .iter()
            .all(|r| r.delegation.as_deref() == Some("dec_01M6GZ0NM81S1D9JQ8GS4GHR70"))
    );
    assert_eq!(
        world.fake.counters().stream_afters.len(),
        0,
        "no event stream was opened"
    );
}

#[test]
fn output_refusals_end_the_stream_and_a_cancel_stops_a_follow() {
    let world = World::new("client-s1.yaml");
    let core = world.core();
    world.fake.serve_output(
        "int-9313".into(),
        vec![r#"HTTP 429 {"contract_version":9,"error":{"code":"budget-exceeded","reason":"SW_BUDGET_EMPTY","message":"every raw-output stream of this daemon is in use (16)"}}"#.into()],
    );
    let refused = Arc::new(Output::default());
    let _stream = core
        .output("int-9313".into(), follow(&[]), refused.clone())
        .unwrap();
    let end = refused
        .wait("the refusal ends", |t| t.end.is_some())
        .end
        .clone();
    match end.unwrap() {
        OutputEnd::Refused { refusal } => {
            assert_eq!(refusal.status, 429);
            assert_eq!(refusal.reason.as_deref(), Some("SW_BUDGET_EMPTY"));
        }
        other => panic!("ended {other:?}"),
    }
    assert_eq!(
        world.fake.output_reads()[0].components,
        None,
        "the daemon's default"
    );
    // A follow reads five keep-alives, then a behind frame, then reads again; nothing more is
    // scripted, so the fake holds the third read open with keep-alives. The behind frame and
    // the third read prove the core read past all five keep-alives.
    world.fake.serve_output(
        "int-9313".into(),
        vec![["", "", "", "", "", BEHIND].join("\n")],
    );
    let held = Arc::new(Output::default());
    let stream = core
        .output("int-9313".into(), follow(&["fe"]), held.clone())
        .unwrap();
    let told = held.wait("the behind frame after the keep-alives", |t| {
        !t.frames.is_empty() || t.end.is_some()
    });
    assert_eq!(told.end, None, "five keep-alives do not end a follow");
    let kinds: Vec<&str> = told.frames.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(kinds, ["behind"], "keep-alives are not frames");
    drop(told);
    wait_for_fake(&world.fake, "the read again after the behind frame", |s| {
        s.output_reads.len() == 3
    });
    assert!(stream.is_active());
    stream.cancel();
    assert_eq!(held.lock().end, Some(OutputEnd::Cancelled));
    assert!(!stream.is_active());
    // A read without follow ends after the daemon ends it.
    world.fake.serve_output(
        "int-9313".into(),
        vec![r#"{"kind":"cursor","cursors":{}}"#.into()],
    );
    let once = Arc::new(Output::default());
    let _once = core
        .output(
            "int-9313".into(),
            OutputQuery {
                follow: false,
                ..follow(&["mis"])
            },
            once.clone(),
        )
        .unwrap();
    let end = once.wait("the read ends", |t| t.end.is_some()).end.clone();
    assert_eq!(end, Some(OutputEnd::Finished));
}
