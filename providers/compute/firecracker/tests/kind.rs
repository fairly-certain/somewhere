//! The Firecracker kind against `sw-machined`: first the exchanges recorded live from the
//! runtime on 7 November 2026, decoded as the kind's wire types and replayed through its
//! client (rust-r2.md, risk 6), then the instance over a fake runtime that answers as the
//! recordings do, and the provider conformance suite over that fake runtime.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod runtime;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use runtime::{FakeRuntime, recorded};
use serde_json::{Value, json};
use sw_compute::{
    Action, CaptureRequest, Deps, Fault, FaultKind, Faults, HttpRequest, HttpResponse,
    InstanceConfig, InstanceId, InstanceRegistry, InventoryQuery, LifecycleAction, MachineState,
    ManualClock, OperationContext, ProcessError, Provenance, ProviderError, ProviderKind,
    RestoreInto, RunReply, RunRequest, Spec, TransitionRequest, UnixHttp, reason,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{CapabilityName, Disposition, EffectFuture, OperationId, RestartCount};
use sw_provider_firecracker::wire::{
    ApiError, CloneStage, GenerationClone, GenerationCloneExt as _, LaunchAttempt, LaunchPage,
    Observations, Status, StatusExt as _, StopReceipt,
};
use sw_provider_firecracker::{Runtime, RuntimeError, generation, request_id};

const SCRATCH: &str = "face0000000000000000000000000078";
const IMPORTED: &[&str] = &[
    "face0000000000000000000000000028",
    "face0000000000000000000000000078",
    "face0000000000000000000000000064",
];

/// Drives a future to completion on the current thread using a thread-park waker.
fn now<T>(future: impl std::future::Future<Output = T>) -> T {
    struct ThreadWaker(std::thread::Thread);
    impl std::task::Wake for ThreadWaker {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(std::sync::Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

fn body<T: serde::de::DeserializeOwned>(name: &str) -> T {
    serde_json::from_value(recorded(name)["response"]["body"].clone())
        .unwrap_or_else(|e| panic!("{name} does not decode: {e}"))
}

/// Each word the runtime observes a machine in maps to a named state, and a row shows the
/// runtime's own word for every state that is not stopped or running.
#[test]
fn a_runtime_word_maps_to_a_named_machine_state() {
    use sw_provider_firecracker::state;
    assert_eq!(state("running"), MachineState::Running);
    assert_eq!(state("stopped"), MachineState::Stopped);
    assert_eq!(
        state("suspended"),
        MachineState::Paused {
            native: "suspended".into()
        }
    );
    for broken in ["failed", "destroyed"] {
        assert_eq!(
            state(broken),
            MachineState::Broken {
                native: broken.into()
            }
        );
    }
    for moving in [
        "starting",
        "stopping",
        "suspending",
        "resuming",
        "destroying",
        "unknown",
    ] {
        assert_eq!(
            state(moving),
            MachineState::Moving {
                native: moving.into()
            }
        );
    }
    assert_eq!(state("").word(), "unknown");
}

#[test]
fn every_recorded_exchange_decodes_as_the_kinds_wire_types() {
    let status: Status = body("status");
    assert_eq!(status.protocol, 1);
    assert!(status.missing().is_empty(), "{:?}", status.missing());

    for name in [
        "observations-after-stop",
        "observations-running",
        "observations-stopped",
    ] {
        let observed: Observations = body(name);
        assert!(observed.completed_at >= observed.started_at);
        assert!(observed.machines.iter().any(|o| o.machine.id == SCRATCH));
    }
    let running: Observations = body("observations-running");
    let scratch = running
        .machines
        .iter()
        .find(|o| o.machine.id == SCRATCH)
        .expect("the scratch machine");
    assert_eq!(
        (scratch.state.as_str(), scratch.desired.as_str()),
        ("running", "running")
    );
    assert!(scratch.control_ready);
    assert_eq!(scratch.machine.spec.name, "int-0002");
    assert_eq!(
        generation(scratch).0,
        u64::try_from(
            "2026-11-07T16:24:07.462614879Z"
                .parse::<jiff::Timestamp>()
                .expect("an instant")
                .as_millisecond()
        )
        .expect("positive"),
        "the Generation is the journal's newest change"
    );
    let stopped: Observations = body("observations-stopped");
    let after = stopped
        .machines
        .iter()
        .find(|o| o.machine.id == SCRATCH)
        .expect("the scratch machine");
    assert_eq!(after.state, "stopped");
    assert!(generation(after) > generation(scratch), "the stop moved it");
    assert!(
        stopped
            .machines
            .iter()
            .any(|o| o.state == "suspended" && o.suspension.is_some()),
        "a suspended machine names its suspension"
    );

    let request = recorded("start")["request"]["body"]["request_id"].clone();
    let started: LaunchAttempt = body("start");
    assert_eq!(started.machine_id, SCRATCH);
    assert_eq!(json!(started.request_id), request);
    assert_eq!(started.stage, "running");
    assert!(started.process.control_ready && started.booted());
    let again: LaunchAttempt = body("start-again");
    assert_eq!(again.id, started.id, "the same request is the same launch");

    let page: LaunchPage = body("launches-page");
    assert!(
        page.attempts
            .iter()
            .any(|a| a.id == started.id && a.request_id == started.request_id),
        "the history holds the launch under its request"
    );

    let stop: StopReceipt = body("stop");
    let launch = stop.launch.expect("the stopped launch");
    assert_eq!(
        (launch.id.as_str(), launch.stage.as_str()),
        (started.id.as_str(), "stopped")
    );
    let already: StopReceipt = body("stop-again");
    assert_eq!(
        (already.machine_id.as_str(), already.launch),
        (SCRATCH, None)
    );
    let cleanup: StopReceipt = body("stop-after-failed-start");
    assert_eq!(
        cleanup.launch.and_then(|l| l.error_code).as_deref(),
        Some("preparation-incomplete")
    );

    // Recorded on 10 November 2026, with int-0006 the first ticket machine cloned from a
    // published application base.
    let published: Observations = body("observations-published");
    let clones: Vec<GenerationClone> = body("generation-clones");
    let int_0006 = clones
        .iter()
        .find(|c| c.publication().is_some())
        .expect("the published clone");
    assert_eq!(int_0006.clone_stage(), CloneStage::Ready);
    assert_eq!(int_0006.machine.spec.purpose, "generation-clone");
    assert_eq!(
        published
            .machines
            .iter()
            .find(|o| o.machine.id == int_0006.machine.id)
            .map(|o| &o.machine),
        Some(&int_0006.machine),
        "the clone names the machine the observation does"
    );
    assert!(
        clones
            .iter()
            .any(|c| c.publication().is_none() && c.candidate_id.is_some()),
        "a verification clone names its candidate and no publication"
    );
    assert!(
        clones.iter().any(|c| c.clone_stage() != CloneStage::Ready),
        "a clone still being made"
    );

    let unknown: ApiError = body("start-unknown");
    assert_eq!(unknown.code, "machine-not-found");
    let mismatch: ApiError = body("status-without-protocol");
    assert_eq!(mismatch.code, "protocol-mismatch");
}

/// Answers each request with the recorded exchange for its method and path, and records the
/// requests it saw.
#[derive(Debug, Default)]
struct Replay {
    by_route: BTreeMap<(String, String), Value>,
    seen: Mutex<Vec<HttpRequest>>,
}

impl Replay {
    fn of(names: &[&str]) -> Arc<Self> {
        let mut by_route = BTreeMap::new();
        for name in names {
            let exchange = recorded(name);
            let request = &exchange["request"];
            let path = request["path"].as_str().unwrap_or_default();
            // A launch page is asked for from the first page on.
            let path = if path.starts_with("/v1/launches/page") {
                "/v1/launches/page?cursor=".to_owned()
            } else {
                path.to_owned()
            };
            by_route.insert(
                (
                    request["method"].as_str().unwrap_or_default().to_owned(),
                    path,
                ),
                exchange["response"].clone(),
            );
        }
        Arc::new(Self {
            by_route,
            seen: Mutex::new(Vec::new()),
        })
    }

    /// The recorded exchanges `names`, with the answer to `GET path` carrying `body`.
    fn changed(names: &[&str], path: &str, body: Value) -> Arc<Self> {
        let mut replay = Arc::into_inner(Self::of(names)).expect("one owner");
        replay
            .by_route
            .get_mut(&("GET".to_owned(), path.to_owned()))
            .expect("a recorded route")["body"] = body;
        Arc::new(replay)
    }
}

impl UnixHttp for Replay {
    fn request(
        &self,
        request: HttpRequest,
    ) -> EffectFuture<'_, Result<HttpResponse, ProcessError>> {
        let answer = self
            .by_route
            .get(&(request.method.clone(), request.path.clone()))
            .map(|response| HttpResponse {
                status: u16::try_from(response["status"].as_u64().unwrap_or(0)).unwrap_or(0),
                headers: Vec::new(),
                body: response["body"].to_string().into_bytes(),
            })
            .ok_or_else(|| ProcessError::Io {
                program: "replay".into(),
                message: format!("nothing recorded for {} {}", request.method, request.path),
            });
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
        Box::pin(async move { answer })
    }
}

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(
        "2026-11-07T16:30:00Z".parse().expect("an instant"),
    ))
}

#[test]
fn the_client_reads_the_recorded_runtime_and_sends_its_protocol() {
    let replay = Replay::of(&[
        "status",
        "observations-running",
        "start",
        "stop",
        "start-unknown",
    ]);
    let runtime = Runtime::new(replay.clone(), "/run/sw-machined/api.sock".into(), clock());
    let status = now(runtime.known(None)).expect("a known runtime");
    assert_eq!(status.registry_schema, 70);
    let observed = now(runtime.observations(None)).expect("observations");
    assert_eq!(observed.machines.len(), 7);
    let request = "face0000000000000000000000000098";
    let started = now(runtime.start(SCRATCH, request, None)).expect("a start");
    assert_eq!(started.request_id, request);
    let stopped = now(runtime.stop(SCRATCH, false, None)).expect("a stop");
    assert_eq!(stopped.machine_id, SCRATCH);
    let refused = now(runtime.start(
        "00000000000000000000000000000000",
        "00000000000000000000000000000001",
        None,
    ))
    .expect_err("an unknown machine");
    assert!(
        matches!(&refused, RuntimeError::Refused { status: 404, code, .. } if code == "machine-not-found"),
        "{refused:?}"
    );
    assert!(!refused.ambiguous(), "a refusal is an answer");
    let seen = replay.seen.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(seen.iter().all(|r| {
        r.headers
            .iter()
            .any(|(n, v)| n == "X-Sw-Runtime-Protocol" && v == "1")
    }));
    let start = seen
        .iter()
        .find(|r| r.path.ends_with("/start"))
        .expect("the start");
    let sent: Value =
        serde_json::from_slice(start.body.as_deref().unwrap_or_default()).expect("a JSON body");
    assert_eq!(sent, json!({"request_id": request}));
}

#[test]
fn a_runtime_of_another_protocol_is_refused_before_anything_runs() {
    let replay = Replay::of(&["status-without-protocol"]);
    let runtime = Runtime::new(replay, "/run/sw-machined/api.sock".into(), clock());
    // The recorded refusal for a missing header answers every status read here.
    let refused = now(runtime.known(None)).expect_err("no status");
    assert!(
        matches!(&refused, RuntimeError::Refused { status: 426, .. })
            || matches!(&refused, RuntimeError::Unanswered { .. }),
        "{refused:?}"
    );
    let mut status: Status = body("status");
    status.protocol = 2;
    status.capabilities.retain(|c| c != "paged-launch-history");
    assert_eq!(status.missing(), ["paged-launch-history"]);
}

fn instance(
    http: Arc<dyn UnixHttp>,
    clock: Arc<ManualClock>,
    machines: &[&str],
) -> sw_compute::Instance {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_firecracker::factory().expect("the factory"))
        .expect("registered");
    let deps = Deps {
        clock,
        process: None,
        http: Some(http),
        secrets: None,
    };
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("firecracker").expect("a kind"),
                configuration: json!({"imported_machine_ids": machines}),
            },
            &deps,
        )
        .expect("configured")
        .clone()
}

#[test]
fn the_inventory_lists_the_configured_machines_from_the_recorded_observations() {
    let replay = Replay::of(&["status", "observations-running", "generation-clones"]);
    let instance = instance(replay, clock(), IMPORTED);
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert!(page.complete());
    let names: Vec<(&str, &str)> = page
        .resources
        .iter()
        .map(|r| (r.name.as_str(), r.state.word()))
        .collect();
    assert_eq!(
        names,
        [
            ("int-0001", "suspended"),
            ("int-0002", "running"),
            ("int-0005", "suspended")
        ],
        "only the configured machines, never a builder, a fixture or a destroyed one"
    );
    let scratch = &page.resources[1];
    assert_eq!(scratch.id.0, "res_firecracker_int-0002");
    assert_eq!(scratch.external_id.as_deref(), Some(SCRATCH));
    assert_eq!(
        (scratch.platform.os.as_str(), scratch.platform.arch.as_str()),
        ("linux", "amd64")
    );
    assert_eq!(scratch.memory_mib, Some(10240));
    assert!(
        page.resources
            .iter()
            .all(|r| r.provenance == Some(Provenance::ConfiguredImport))
    );
}

/// The machines of the recorded runtime read that the instance must list with no
/// configuration, read from the recordings rather than through the kind: every unretired
/// machine whose generation-clone record names a publication and stands ready.
fn published_machines(observations: &Value, clones: &Value) -> BTreeSet<String> {
    let ready: BTreeSet<&str> = clones
        .as_array()
        .expect("clones")
        .iter()
        .filter(|c| c["publication_id"].as_str().is_some_and(|p| !p.is_empty()))
        .filter(|c| c["stage"] == "ready")
        .filter_map(|c| c["machine"]["id"].as_str())
        .collect();
    observations["machines"]
        .as_array()
        .expect("machines")
        .iter()
        .filter(|o| o["retirement"].is_null())
        .filter(|o| {
            o["machine"]["id"]
                .as_str()
                .is_some_and(|id| ready.contains(id))
        })
        .filter_map(|o| o["machine"]["spec"]["name"].as_str().map(str::to_owned))
        .collect()
}

/// Appends `metric` to `SOMEWHERE_SCORECARD` under the run kind rust when it names a file.
fn record(metric: &str, value: usize, n: usize) {
    let Ok(path) = std::env::var("SOMEWHERE_SCORECARD") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let line = json!({
        "metric": metric,
        "value": value,
        "unit": "count",
        "stat": "value",
        "n": n,
        "run": "rust",
        "commit": std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default(),
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the record's wall-clock stamp
        "at": jiff::Timestamp::now().to_string(),
    });
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("the scorecard file");
    std::io::Write::write_all(&mut file, format!("{line}\n").as_bytes()).expect("write");
}

/// The measure F128 moves (`fleet.machines.unlisted`): of the machines the runtime observes
/// for this host as ticket machines cloned from a published base, how many the inventory,
/// and so the machines View, leaves out when the configuration names none of them. Before
/// F128 it was every one of them; the first, int-0006, was listed only once its ID was added
/// to `firecracker.imported_machine_ids` by hand.
#[test]
fn the_inventory_lists_every_published_clone_the_runtime_observes_without_configuration() {
    let replay = Replay::of(&["status", "observations-published", "generation-clones"]);
    let instance = instance(replay, clock(), &[]);
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert!(page.complete());
    let expected = published_machines(
        &recorded("observations-published")["response"]["body"],
        &recorded("generation-clones")["response"]["body"],
    );
    assert_eq!(
        expected,
        BTreeSet::from(["int-0006".to_owned()]),
        "the recording holds the published clone the measure counts"
    );
    let listed: BTreeSet<String> = page.resources.iter().map(|r| r.name.clone()).collect();
    let unlisted = expected.difference(&listed).count();
    record("fleet.machines.unlisted", unlisted, expected.len());
    assert_eq!(unlisted, 0, "listed {listed:?} of {expected:?}");
    assert_eq!(listed, expected, "and nothing else without configuration");
    let int_0006 = page.find("int-0006").expect("listed");
    assert_eq!(int_0006.state, MachineState::Running);
    assert_eq!(
        int_0006.external_id.as_deref(),
        Some("face000000000000000000000000006e")
    );
    let Some(Provenance::PublishedClone(source)) = &int_0006.provenance else {
        panic!("{:?}", int_0006.provenance);
    };
    assert_eq!(
        (source.publication_id.as_str(), source.candidate_id.as_str()),
        (
            "face000000000000000000000000004b",
            "face0000000000000000000000000075"
        )
    );
}

#[test]
fn records_that_disagree_list_nothing_and_name_the_records() {
    let mut clones = recorded("generation-clones")["response"]["body"].clone();
    let list = clones.as_array_mut().expect("clones");
    let mut twin = list
        .iter()
        .find(|c| c["publication_id"].is_string())
        .expect("the published clone")
        .clone();
    twin["id"] = json!("11111111111111111111111111111111");
    list.push(twin);
    let replay = Replay::changed(
        &["status", "observations-published", "generation-clones"],
        "/v1/generation-clones",
        clones,
    );
    let instance = instance(replay.clone(), clock(), IMPORTED);
    let page = now(instance
        .inventory
        .as_ref()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("a page");
    assert!(page.resources.is_empty(), "not even the configured imports");
    assert!(!page.complete());
    let detail = page.coverage[0].detail.clone().unwrap_or_default();
    assert!(
        detail.contains("both name machine face000000000000000000000000006e"),
        "{detail}"
    );
    let refused = now(instance
        .lifecycle
        .as_ref()
        .expect("a lifecycle")
        .transition(&context(&clock(), 1), start("int-0002")))
    .expect_err("refused");
    assert_eq!(refused.reason(), reason::SW_PROVIDER_READ_FAILED);
    assert!(
        replay
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .all(|r| r.method == "GET"),
        "nothing was started"
    );
}

#[test]
fn a_published_clone_starts_and_stops_with_no_configuration() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0006", "stopped")]);
    runtime.publish(SCRATCH);
    let instance = instance(runtime.clone(), clock.clone(), &[]);
    let lifecycle = instance.lifecycle.as_ref().expect("a lifecycle");
    let started =
        now(lifecycle.transition(&context(&clock, 1), start("int-0006"))).expect("started");
    assert_eq!(started.resource.state, MachineState::Running);
    assert!(matches!(
        started.resource.provenance,
        Some(Provenance::PublishedClone(_))
    ));
    assert_eq!(runtime.performed("start"), 1);
    let stopped = now(lifecycle.transition(
        &context(&clock, 2),
        TransitionRequest {
            action: LifecycleAction::Stop,
            ..start("int-0006")
        },
    ))
    .expect("stopped");
    assert_eq!(stopped.resource.state, MachineState::Stopped);
}

#[test]
fn a_configuration_naming_no_runtime_machine_is_refused() {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_firecracker::factory().expect("the factory"))
        .expect("registered");
    let deps = Deps {
        clock: clock(),
        process: None,
        http: Some(Replay::of(&[])),
        secrets: None,
    };
    for configuration in [
        json!({"imported_machine_ids": ["int-0002"]}),
        json!({"arch": "riscv64"}),
        json!({"colour": "red"}),
    ] {
        let refused = registry.configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("firecracker").expect("a kind"),
                configuration: configuration.clone(),
            },
            &deps,
        );
        assert!(refused.is_err(), "{configuration}");
    }
    let without_http = Deps::clock(clock());
    assert!(
        registry
            .configure(
                &InstanceConfig {
                    id: InstanceId::new("local").expect("an ID"),
                    kind: ProviderKind::new("firecracker").expect("a kind"),
                    configuration: json!({}),
                },
                &without_http,
            )
            .is_err(),
        "the kind needs the HTTP client"
    );
}

fn context(clock: &ManualClock, seed: u128) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(sw_compute::Clock::now(clock), seed),
            RestartCount::ZERO,
            1,
        ),
        sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
            jiff::Timestamp::UNIX_EPOCH,
            1,
        )),
        CapabilityName::new("machine.start.v1").expect("a name"),
        None,
    )
}

fn start(name: &str) -> TransitionRequest {
    TransitionRequest {
        resource: name.into(),
        action: LifecycleAction::Start,
        generation: None,
        force: false,
    }
}

#[test]
fn a_start_whose_answer_was_lost_is_found_by_a_daemon_that_remembers_nothing() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    let first = instance(runtime.clone(), clock.clone(), &[SCRATCH]);
    let op = context(&clock, 7);
    runtime.inject(Fault::once(FaultKind::LoseAnswer, Action::START).on("int-0002"));
    let lost = now(first
        .lifecycle
        .as_ref()
        .expect("a lifecycle")
        .transition(&op, start("int-0002")));
    assert!(
        matches!(&lost, Err(ProviderError::OutcomeUnknown { operation, .. }) if *operation == op.attempt.operation),
        "{lost:?}"
    );
    // The daemon restarts: a new instance, which holds nothing of the first.
    let second = instance(runtime.clone(), clock.clone(), &[SCRATCH]);
    let lifecycle = second.lifecycle.as_ref().expect("a lifecycle");
    let found =
        now(lifecycle.reconcile(&op.lookup(), &start("int-0002"))).expect("a reconcile read");
    let Disposition::Completed { outcome, .. } = found else {
        panic!("the lost start reads {found:?}");
    };
    let resource = sw_compute::resource_of(&outcome).expect("the resource");
    assert_eq!(resource.state, MachineState::Running);
    assert_eq!(runtime.performed("start"), 1);
    let other = context(&clock, 8);
    let absent =
        now(lifecycle.reconcile(&other.lookup(), &start("int-0002"))).expect("a reconcile read");
    assert!(
        matches!(
            absent,
            Disposition::Absent {
                basis: sw_kernel_types::AbsenceBasis::AttemptRecord,
                ..
            }
        ),
        "an Operation that never started reads absent with its proof: {absent:?}"
    );
    assert_eq!(request_id(&op.attempt).len(), 32);
    assert_ne!(request_id(&op.attempt), request_id(&other.attempt));
}

/// O6 found it live: a daemon killed after a stop's `effect_begun`, before the runtime was
/// asked, looked the stop up while the runtime observed the running machine `unknown`, its
/// guest's control channel not answering for a moment. The lookup answered unknown, though
/// the machine still desired running: the runtime records a stop as desired stopped before
/// anything else, so no stop had reached it.
#[test]
fn a_stop_never_received_reads_absent_while_the_runtime_cannot_reach_the_guest() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "running")]);
    let instance = instance(runtime.clone(), clock.clone(), &[SCRATCH]);
    let lifecycle = instance.lifecycle.as_ref().expect("a lifecycle");
    runtime.observe(SCRATCH, "unknown");
    let stop = TransitionRequest {
        resource: "int-0002".into(),
        action: LifecycleAction::Stop,
        generation: None,
        force: false,
    };
    let read =
        now(lifecycle.reconcile(&context(&clock, 7).lookup(), &stop)).expect("a reconcile read");
    assert!(
        matches!(
            read,
            Disposition::Absent {
                basis: sw_kernel_types::AbsenceBasis::ConvergingState,
                ..
            }
        ),
        "a stop the runtime never recorded reads absent: {read:?}"
    );
    assert_eq!(runtime.performed("stop"), 0);
}

#[test]
fn the_request_id_is_the_attempt_and_not_its_fence() {
    let clock = clock();
    let op = context(&clock, 7);
    let fenced = sw_kernel_types::faults::attempt(
        op.attempt.operation,
        op.attempt.restart,
        op.attempt.fence.get() + 1,
    );
    assert_eq!(
        request_id(&op.attempt),
        request_id(&fenced),
        "a fence moved by a lost worker is the same attempt"
    );
    let rerun = sw_kernel_types::faults::attempt(op.attempt.operation, RestartCount::new(1), 1);
    assert_ne!(
        request_id(&op.attempt),
        request_id(&rerun),
        "another run is another attempt"
    );
}

#[test]
fn a_lookup_after_the_runtime_changed_generation_is_unknown_and_not_absent() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    let instance = instance(runtime.clone(), clock.clone(), &[SCRATCH]);
    let lifecycle = instance.lifecycle.as_ref().expect("a lifecycle");
    let op = context(&clock, 7);
    let first =
        now(lifecycle.reconcile(&op.lookup(), &start("int-0002"))).expect("a reconcile read");
    let Disposition::Absent { proof, .. } = first else {
        panic!("a request the runtime never saw reads {first:?}");
    };
    assert!(proof.as_str().contains("registry schema 70"), "{proof}");
    runtime.upgrade(71);
    let after =
        now(lifecycle.reconcile(&op.lookup(), &start("int-0002"))).expect("a reconcile read");
    assert!(
        matches!(after, Disposition::Unknown { .. }),
        "an upgrade between two reads may have dropped the request: {after:?}"
    );
    assert_eq!(runtime.performed("start"), 0);
}

#[test]
fn an_empty_history_proves_absence_within_one_runtime_generation_only() {
    use sw_provider_firecracker::{HistoryAbsence, RequestRetention, RuntimeGeneration};
    let one = RuntimeGeneration {
        protocol: 1,
        registry_schema: 4,
    };
    let next = RuntimeGeneration {
        protocol: 1,
        registry_schema: 5,
    };
    let retention = RequestRetention::ASSUMED;
    assert_eq!(retention, RequestRetention::WithinOneGeneration);
    let proven = |answer: HistoryAbsence| matches!(answer, HistoryAbsence::Proven(revision) if revision.contains("registry schema 4") && revision.contains("through 41"));
    assert!(
        proven(retention.absence("r", 41, None, one)),
        "the first read"
    );
    assert!(
        proven(retention.absence("r", 41, Some(one), one)),
        "the same generation"
    );
    assert_eq!(
        retention.absence("r", 41, Some(one), next),
        HistoryAbsence::GenerationChanged {
            before: one,
            now: next
        },
        "an upgrade seen between two reads proves nothing"
    );
}

#[test]
fn a_saved_machine_and_a_changed_one_are_refused_before_any_effect() {
    let clock = clock();
    let runtime = FakeRuntime::new(
        clock.clone(),
        &[
            (SCRATCH, "int-0002", "stopped"),
            ("face0000000000000000000000000028", "int-0001", "suspended"),
        ],
    );
    let instance = instance(
        runtime.clone(),
        clock.clone(),
        &[SCRATCH, "face0000000000000000000000000028"],
    );
    let lifecycle = instance.lifecycle.as_ref().expect("a lifecycle");
    let saved = now(lifecycle.transition(&context(&clock, 1), start("int-0001")));
    let refusal = saved
        .as_ref()
        .err()
        .and_then(ProviderError::refusal)
        .cloned();
    assert_eq!(
        refusal.map(|r| r.reason),
        Some(reason::SW_PROVIDER_ACTION_UNSUPPORTED),
        "{saved:?}"
    );
    let changed = now(lifecycle.transition(
        &context(&clock, 2),
        TransitionRequest {
            generation: Some(sw_compute::ResourceGeneration(1)),
            ..start("int-0002")
        },
    ));
    assert_eq!(
        changed
            .as_ref()
            .err()
            .and_then(ProviderError::refusal)
            .map(|r| r.reason.clone()),
        Some(reason::SW_PROVIDER_TARGET_CHANGED),
        "{changed:?}"
    );
    let absent = now(lifecycle.transition(&context(&clock, 3), start("int-0000")));
    assert_eq!(
        absent
            .as_ref()
            .err()
            .and_then(ProviderError::refusal)
            .map(|r| r.reason.clone()),
        Some(reason::SW_PROVIDER_TARGET_ABSENT),
        "{absent:?}"
    );
    assert_eq!(runtime.performed("start"), 0);
    assert_eq!(runtime.state_of(SCRATCH).as_deref(), Some("stopped"));
}

#[test]
fn the_conformance_suite_passes_over_a_fake_runtime_socket() {
    let clock = clock();
    // A suspended machine keeps its RAM state, so it takes neither a start nor a stop, which
    // the unsupported-actions line holds the kind to.
    let suspended = "face0000000000000000000000000028";
    let runtime = FakeRuntime::new(
        clock.clone(),
        &[
            (SCRATCH, "int-0002", "stopped"),
            (suspended, "int-0001", "suspended"),
        ],
    );
    let mut factory = sw_provider_firecracker::factory().expect("the factory");
    let build = factory.build.clone();
    let faults: Arc<dyn Faults> = runtime.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        // The fake runtime takes the suite's fault points at its socket.
        instance.faults = Some(faults.clone());
        Ok(instance)
    });
    let guests = GuestServer::start("idle 60");
    let mut harness = Harness::new(InstanceId::new("local").expect("an ID"), clock.clone());
    harness.configuration = json!({
        "imported_machine_ids": [SCRATCH, suspended],
        "socket": guests.socket()
    });
    harness.seeded = Some("int-0002".into());
    harness.no_partial = Some(
        "the runtime answers its observations whole; one machine's read cannot fail alone".into(),
    );
    harness.synthetic_executor = true;
    // The recorded guest answers `sh -c 'exit N'` with N over forge-guest-protocol directly.
    harness.deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(runtime.clone()),
        secrets: None,
    };
    let report = conformance::run(factory, harness).expect("the suite runs");
    eprint!("{report}");
    assert!(report.failed().is_empty(), "{report}");
    for line in [
        Line::InventoryIdentity,
        Line::UnsupportedActions,
        Line::Timeout,
        Line::Cancellation,
        Line::DuplicateIntent,
        Line::AmbiguousRemoteOutcome,
        Line::PartialObservation,
    ] {
        assert_eq!(
            report.line(line).map(|l| l.outcome()),
            Some(Outcome::Passed),
            "{line}"
        );
    }
    let run = report.line(Line::RunCommand).expect("the run-command line");
    assert_eq!(run.parts.len(), 4);
    for (part, outcome) in &run.parts {
        assert_eq!(*outcome, Outcome::Passed, "{part}: {report}");
    }
    assert_eq!(
        report.line(Line::ResourceLeaks).map(|l| l.outcome()),
        Some(Outcome::Passed),
        "the suite cleaned up every machine it created"
    );
    assert_eq!(
        report.line(Line::ExactTargetDeletion).map(|l| l.outcome()),
        Some(Outcome::Passed),
        "ExactTargetDeletion passes now that Firecracker allocates and deletes"
    );
    let restart = report
        .line(Line::LookupAfterRestart)
        .expect("the lookup-after-restart line");
    for (part, outcome) in &restart.parts {
        assert_eq!(*outcome, Outcome::Passed, "{part}: {report}");
    }
    let captures = report
        .line(Line::CaptureAndRestore)
        .expect("the capture-and-restore line");
    assert_eq!(captures.parts.len(), 8);
    for (part, outcome) in &captures.parts {
        assert_eq!(
            *outcome,
            Outcome::Passed,
            "{part}: the seeded machine is captured, restored and retired: {report}"
        );
    }
    let unsupported = report
        .line(Line::UnsupportedActions)
        .expect("the unsupported-actions line");
    assert!(
        unsupported
            .parts
            .iter()
            .any(|(p, o)| *p == "transition" && *o == Outcome::Passed),
        "the suspended machine's left-out actions are refused: {report}"
    );
    assert_eq!(
        runtime.state_of(SCRATCH).as_deref(),
        Some("stopped"),
        "the suite left it at rest"
    );
    assert_eq!(runtime.state_of(suspended).as_deref(), Some("suspended"));
}

/// One guest-control request observed by [`GuestServer`].
#[derive(Debug, Clone)]
struct RecordedGuestCall {
    machine_id: String,
    request: sw_guest_protocol::request::Request,
    stdin: Vec<u8>,
}

/// A local Unix-socket server speaking `sw-machined`'s chunked HTTP/1.1 guest-control
/// stream (`POST /v1/machines/<id>/guest-control`) and `forge-guest-protocol` v1 frames:
/// answers `forge-idle-probe` with `probe`, `sh -c 'exit N'` with status N, `cat` with its
/// stdin, and any other command with a facts document.
struct GuestServer {
    path: std::path::PathBuf,
    stop: Arc<std::sync::atomic::AtomicBool>,
    calls: Arc<Mutex<Vec<RecordedGuestCall>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GuestServer {
    fn start(probe: &str) -> Self {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use sw_guest_protocol::client::{
            ChunkedReader, ChunkedWriter, GUEST_STREAM_TYPE, RUNTIME_PROTOCOL_HEADER,
        };
        use sw_guest_protocol::frame::{
            self, ERROR_OUTPUT, EXIT, INPUT, INPUT_END, OUTPUT, READY, REQUEST,
        };
        use sw_guest_protocol::request::{Decoded, decode_request};

        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("fc-gc-{}-{id}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind fake guest-control socket");
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let probe = probe.to_owned();

        let thread_stop = Arc::clone(&stop);
        let thread_calls = Arc::clone(&calls);
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else {
                    break;
                };
                let Ok(mut writer_conn) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    continue;
                }
                let target = req_line.split_whitespace().nth(1).unwrap_or_default();
                let machine_id = target
                    .strip_prefix("/v1/machines/")
                    .and_then(|rest| rest.strip_suffix("/guest-control"))
                    .unwrap_or_default()
                    .to_owned();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0
                        || line == "\r\n"
                        || line == "\n"
                    {
                        break;
                    }
                }
                if write!(
                    writer_conn,
                    "HTTP/1.1 200 OK\r\n{RUNTIME_PROTOCOL_HEADER}: 1\r\nContent-Type: {GUEST_STREAM_TYPE}\r\nTransfer-Encoding: chunked\r\n\r\n"
                )
                .is_err()
                    || writer_conn.flush().is_err()
                {
                    continue;
                }
                let mut chunk_reader = ChunkedReader::new(reader);
                let mut chunk_writer = ChunkedWriter::new(writer_conn);
                let Ok((REQUEST, payload)) = frame::read_frame(&mut chunk_reader) else {
                    continue;
                };
                let Decoded::Request(req) = decode_request(&payload) else {
                    continue;
                };
                let _ = frame::write_frame(
                    &mut chunk_writer,
                    READY,
                    br#"{"protocol":1,"boot_id":"boot-fake","version":"test"}"#,
                );
                let _ = chunk_writer.flush();

                let mut stdin = Vec::new();
                while let Ok((kind, data)) = frame::read_frame(&mut chunk_reader) {
                    match kind {
                        INPUT => stdin.extend_from_slice(&data),
                        INPUT_END => break,
                        _ => break,
                    }
                }

                let is_probe = req.argv.iter().any(|a| a == "forge-idle-probe");
                let exit = match req.argv.as_slice() {
                    [sh, c, script] if sh == "sh" && c == "-c" => script
                        .strip_prefix("exit ")
                        .and_then(|n| n.trim().parse::<i32>().ok()),
                    _ => None,
                };
                let (status, stdout, stderr): (i32, Vec<u8>, Vec<u8>) = if is_probe {
                    (0, probe.as_bytes().to_vec(), Vec::new())
                } else if let Some(code) = exit {
                    (code, Vec::new(), Vec::new())
                } else if let Some((out, err)) = sw_conformance::binary_output_reply(&req.argv) {
                    (0, out.to_vec(), err.to_vec())
                } else if let Some(reply) =
                    sw_conformance::stdin_digest_reply(&req.argv, Some(&stdin))
                {
                    (0, reply.into_bytes(), Vec::new())
                } else if req.argv.first().map(String::as_str) == Some("cat") {
                    (0, stdin.clone(), Vec::new())
                } else {
                    (
                        0,
                        br#"{"schema":"sw.session-facts/1"}"#.to_vec(),
                        Vec::new(),
                    )
                };

                thread_calls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(RecordedGuestCall {
                        machine_id,
                        request: *req,
                        stdin,
                    });

                if !stdout.is_empty() {
                    let _ = frame::stream_frames(&mut chunk_writer, OUTPUT, &stdout);
                }
                if !stderr.is_empty() {
                    let _ = frame::stream_frames(&mut chunk_writer, ERROR_OUTPUT, &stderr);
                }
                let _ = frame::write_frame(&mut chunk_writer, EXIT, status.to_string().as_bytes());
                let _ = chunk_writer.finish();
            }
        });

        Self {
            path,
            stop,
            calls,
            thread: Some(thread),
        }
    }

    fn socket(&self) -> String {
        self.path.display().to_string()
    }

    fn calls(&self) -> Vec<RecordedGuestCall> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for GuestServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::os::unix::net::UnixStream::connect(&self.path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn reaching_guests(
    http: Arc<dyn UnixHttp>,
    clock: Arc<ManualClock>,
    guests: &GuestServer,
) -> sw_compute::Instance {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_firecracker::factory().expect("the factory"))
        .expect("registered");
    let deps = Deps {
        clock,
        process: None,
        http: Some(http),
        secrets: None,
    };
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("firecracker").expect("a kind"),
                configuration: json!({
                    "imported_machine_ids": IMPORTED,
                    "socket": guests.socket()
                }),
            },
            &deps,
        )
        .expect("configured")
        .clone()
}

/// What a run answered, with its output read whole.
fn ran(
    executor: &Arc<dyn sw_compute::Executor>,
    clock: &ManualClock,
    request: RunRequest,
) -> Result<Result<sw_compute::RunOutput, MachineState>, ProviderError> {
    match now(executor.run(&context(clock, 41), request))? {
        RunReply::Ran(session) => Ok(Ok(now(session.output())?)),
        RunReply::NotRunning { state } => Ok(Err(state)),
    }
}

#[test]
fn a_command_runs_only_in_a_running_machine_and_never_starts_one() {
    let clock = clock();
    let runtime = FakeRuntime::new(
        clock.clone(),
        &[
            (SCRATCH, "int-0002", "running"),
            (IMPORTED[0], "int-0001", "stopped"),
        ],
    );
    let guests = GuestServer::start("idle 60");
    let instance = reaching_guests(runtime.clone(), clock.clone(), &guests);
    let executor = instance.executor.clone().expect("an executor");
    let facts = |machine: &str| {
        RunRequest::home(
            machine,
            ["forge", "stack", "facts", "-o", "json"],
            jiff::SignedDuration::from_secs(90),
        )
    };
    let output = ran(&executor, &clock, facts("int-0002"))
        .expect("ran")
        .expect("running");
    assert!(output.succeeded());
    assert!(String::from_utf8_lossy(&output.stdout).contains("session-facts"));
    let asked = guests.calls();
    let last = asked.last().expect("one command");
    assert_eq!(last.machine_id, SCRATCH);
    assert_eq!(last.request.method, "exec");
    assert_eq!(last.request.user, "dev");
    assert_eq!(last.request.argv, ["forge", "stack", "facts", "-o", "json"]);
    assert_eq!(
        ran(&executor, &clock, facts("int-0001")).expect("answered"),
        Err(MachineState::Stopped)
    );
    assert_eq!(
        asked.len(),
        guests.calls().len(),
        "nothing ran in a stopped machine"
    );
    assert_eq!(runtime.performed("start"), 0, "nothing was started");
    let absent = ran(&executor, &clock, facts("int-0000")).expect_err("no such machine");
    assert_eq!(absent.reason(), reason::SW_PROVIDER_TARGET_ABSENT);

    let exit = ran(
        &executor,
        &clock,
        RunRequest::home(
            "int-0002",
            ["sh", "-c", "exit 3"],
            jiff::SignedDuration::from_secs(5),
        ),
    )
    .expect("ran")
    .expect("running");
    assert_eq!(exit.status, 3, "a non-zero exit is an answer");
}

/// The guest-control requests sent over `forge-guest-protocol` preserve the exact directory,
/// environment, public_env, machine ID, and argument vector from the recorded K1 phase 4
/// fixture without shelling out to `forge host runtime exec`.
#[test]
fn the_argument_vectors_are_those_sent_before_k1_phase_4() {
    let recorded: Value = serde_json::from_str(include_str!("runtime/argv-before-k1-phase-4.json"))
        .expect("the recorded vectors");
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "running")]);
    let guests = GuestServer::start("idle 60");
    let instance = reaching_guests(runtime, clock.clone(), &guests);
    let executor = instance.executor.clone().expect("an executor");
    for case in recorded.as_array().expect("cases") {
        let want: Vec<String> =
            serde_json::from_value(case["argv"].clone()).expect("an argument vector");
        let argv: Vec<String> = want
            .iter()
            .skip_while(|a| *a != SCRATCH)
            .skip(1)
            .cloned()
            .collect();
        let want_dir = want
            .windows(2)
            .find_map(|w| (w[0] == "--dir").then(|| w[1].clone()))
            .expect("--dir");
        let want_env: BTreeMap<String, String> = want
            .windows(2)
            .filter_map(|w| {
                (w[0] == "--env")
                    .then(|| w[1].split_once('='))
                    .flatten()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
            })
            .collect();
        let want_public: Vec<String> = want
            .windows(2)
            .filter(|w| w[0] == "--public-env")
            .map(|w| w[1].clone())
            .collect();
        let timeout = jiff::SignedDuration::from_secs(15);
        let request = RunRequest::home("int-0002", argv.clone(), timeout);
        let request = match case["run"].as_str() {
            Some("facts in stack/services/api") => request
                .under_home(sw_compute::GuestPath::new("stack/services/api").expect("a path")),
            _ => request,
        };
        ran(&executor, &clock, request)
            .expect("ran")
            .expect("running");
        let sent = guests.calls().pop().expect("one guest call");
        assert_eq!(sent.machine_id, SCRATCH, "{}", case["run"]);
        assert_eq!(sent.request.directory, want_dir, "{}", case["run"]);
        assert_eq!(sent.request.environment, Some(want_env), "{}", case["run"]);
        assert_eq!(sent.request.public_env, want_public, "{}", case["run"]);
        assert_eq!(sent.request.argv, argv, "{}", case["run"]);
        assert!(sent.stdin.is_empty(), "{}", case["run"]);
    }
}

#[test]
fn standard_input_reaches_the_command_and_a_runs_lookup_is_unknown() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "running")]);
    let guests = GuestServer::start("idle 60");
    let instance = reaching_guests(runtime, clock.clone(), &guests);
    let executor = instance.executor.clone().expect("an executor");
    let mut request = RunRequest::home("int-0002", ["cat"], jiff::SignedDuration::from_secs(5));
    request.stdin = Some(b"a secret".to_vec());
    let output = ran(&executor, &clock, request.clone())
        .expect("ran")
        .expect("running");
    assert_eq!(output.stdout, b"a secret");
    let sent = guests.calls().pop().expect("one request");
    assert_eq!(sent.stdin, b"a secret");
    let read = now(executor.reconcile(&context(&clock, 41).lookup(), &request));
    assert!(
        matches!(read, Ok(Disposition::Unknown { .. })),
        "the runtime keeps no record of runs: {read:?}"
    );
}

/// The kind no longer measures idleness: the machines family does, by running the busy probe
/// through this executor (`forge-family-machines`, its idle module, which holds the
/// sequence this kind's own test held before K1's phase 4). An inventory read runs nothing in
/// a guest.
#[test]
fn an_inventory_read_runs_no_command_in_a_guest() {
    let clock = clock();
    let runtime = FakeRuntime::new(
        clock.clone(),
        &[
            (SCRATCH, "int-0002", "running"),
            (IMPORTED[0], "int-0001", "stopped"),
        ],
    );
    let guests = GuestServer::start("idle 3600");
    let instance = reaching_guests(runtime, clock, &guests);
    let page = now(instance
        .inventory
        .clone()
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("read");
    assert_eq!(page.find("int-0002").expect("listed").idle_since, None);
    assert!(guests.calls().is_empty(), "no probe ran");
}

#[test]
fn commands_run_without_a_forge_executable() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "running")]);
    let guests = GuestServer::start("idle 60");
    let instance = reaching_guests(runtime, clock.clone(), &guests);
    assert!(
        instance.executor.is_some(),
        "Phase P1 reaches guests over the runtime socket without --forge or ProcessRunner"
    );
    let page = now(instance
        .inventory
        .expect("an inventory")
        .observe(InventoryQuery::default()))
    .expect("read");
    assert_eq!(page.find("int-0002").expect("listed").idle_since, None);
}

/// Finding F146: a lookup is a new read after the effect, bounded by the client's own read
/// timeout. Asked under a context whose deadline has passed, as a lookup after a held start
/// is, it still reads the runtime, and the fake runtime, which refuses a request with no
/// time left as `forged`'s client does, answers it.
#[test]
fn a_lookup_after_its_effects_deadline_still_reads_the_runtime() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    let instance = instance(runtime, clock.clone(), &[SCRATCH]);
    let mut op = context(&clock, 7);
    op.deadline = Some(sw_compute::Clock::now(clock.as_ref()));
    clock.advance(jiff::SignedDuration::from_mins(2));
    let read = now(instance
        .lifecycle
        .as_ref()
        .expect("a lifecycle")
        .reconcile(&op.lookup(), &start("int-0002")));
    assert!(
        matches!(read, Ok(Disposition::Absent { .. })),
        "a lookup past the effect's deadline reads {read:?}"
    );
}

/// A planted bug: a kind whose lookup is bound by the deadline of the effect it looks up, so
/// a lookup asked after that deadline gives up at once, as a client handed no time left does.
/// It remembers each attempt's effect deadline and fails the lookup once it has passed.
struct LookupUnderTheEffectsDeadline {
    inner: Arc<dyn sw_compute::Lifecycle>,
    clock: Arc<ManualClock>,
    effects: Mutex<BTreeMap<OperationId, jiff::Timestamp>>,
}

impl sw_compute::Lifecycle for LookupUnderTheEffectsDeadline {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<sw_compute::TransitionReceipt, ProviderError>> {
        if let Some(deadline) = op.deadline {
            self.effects
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(op.attempt.operation, deadline);
        }
        self.inner.transition(op, request)
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a sw_compute::LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let effect = self
            .effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&at.attempt.operation)
            .copied();
        if effect.is_some_and(|d| sw_compute::Clock::now(self.clock.as_ref()) >= d) {
            return Box::pin(async {
                Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: "the lookup ran out of its effect's deadline".into(),
                })
            });
        }
        self.inner.reconcile(at, request)
    }
}

#[test]
fn the_suite_fails_a_kind_whose_lookup_is_bound_by_its_effects_deadline() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    let mut factory = sw_provider_firecracker::factory().expect("the factory");
    let build = factory.build.clone();
    let faults: Arc<dyn Faults> = runtime.clone();
    let planted_clock = clock.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        instance.faults = Some(faults.clone());
        instance.lifecycle = instance.lifecycle.take().map(|inner| {
            Arc::new(LookupUnderTheEffectsDeadline {
                inner,
                clock: planted_clock.clone(),
                effects: Mutex::new(BTreeMap::new()),
            }) as Arc<dyn sw_compute::Lifecycle>
        });
        Ok(instance)
    });
    let guests = GuestServer::start("idle 60");
    let mut harness = Harness::new(InstanceId::new("local").expect("an ID"), clock.clone());
    harness.configuration = json!({"imported_machine_ids": [SCRATCH], "socket": guests.socket()});
    harness.seeded = Some("int-0002".into());
    harness.synthetic_executor = true;
    harness.deps = Deps {
        clock: clock.clone(),
        process: None,
        http: Some(runtime.clone()),
        secrets: None,
    };
    let report = conformance::run(factory, harness).expect("the suite runs");
    eprint!("{report}");
    let timeout = report.line(Line::Timeout).expect("the timeout line");
    for part in ["transition_hang_before", "transition_hang_after"] {
        assert!(
            timeout.parts.iter().any(|(p, o)| *p == part
                && matches!(o, Outcome::Failed(why) if why.contains("effect's deadline"))),
            "{part} catches the planted bug: {report}"
        );
    }
}

/// The instance the capture tests act on: one stopped imported machine, int-0002.
fn capturing(runtime: &Arc<FakeRuntime>, clock: &Arc<ManualClock>) -> sw_compute::Instance {
    instance(runtime.clone(), clock.clone(), &[SCRATCH])
}

fn capture_of(name: &str) -> CaptureRequest {
    CaptureRequest::Capture {
        resource: name.into(),
        generation: None,
    }
}

#[test]
fn a_runtime_without_captures_is_refused_before_any_effect_naming_the_feature() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    runtime.without_captures();
    let captures = capturing(&runtime, &clock).captures.expect("captures");
    let refused = now(captures.apply(&context(&clock, 1), capture_of("int-0002")));
    let refusal = refused
        .as_ref()
        .err()
        .and_then(ProviderError::refusal)
        .expect("a refusal");
    assert_eq!(refusal.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    assert!(
        refusal
            .constraint
            .as_deref()
            .is_some_and(|c| c.contains("machine-captures")),
        "{refusal:?}"
    );
    assert!(runtime.captures().is_empty());
}

#[test]
fn a_copy_made_from_a_capture_is_listed_and_holds_its_capture_until_it_goes() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    runtime.publish(SCRATCH);
    let instance = capturing(&runtime, &clock);
    let captures = instance.captures.clone().expect("captures");
    let made = now(captures.apply(&context(&clock, 1), capture_of("int-0002"))).expect("a capture");
    assert!(
        captures.sealed(&made.native) == Some(made.capture.clone()),
        "the seal reads the capture back: {:?}",
        made.native
    );
    let copy = now(captures.apply(
        &context(&clock, 2),
        CaptureRequest::Restore {
            capture: made.capture.clone(),
            into: RestoreInto::new_machine("int-0002-copy".into(), Spec::default()),
        },
    ))
    .expect("a copy");
    assert_eq!(copy.resource.state, MachineState::Stopped);
    let listed = now(instance
        .inventory
        .clone()
        .expect("inventory")
        .observe(InventoryQuery::default()))
    .expect("a listing");
    let copied = listed.find("int-0002-copy").expect("the copy is listed");
    assert!(
        matches!(&copied.provenance, Some(Provenance::PublishedClone(s)) if s.publication_id == "face000000000000000000000000004b"),
        "the copy inherits its source's publication: {:?}",
        copied.provenance
    );
    let retire = CaptureRequest::Retire {
        capture: made.capture.clone(),
        resource: "int-0002".into(),
    };
    let refused = now(captures.apply(&context(&clock, 3), retire.clone()));
    assert_eq!(
        refused
            .as_ref()
            .err()
            .and_then(ProviderError::refusal)
            .map(|r| r.reason.clone()),
        Some(reason::SW_PROVIDER_ACTION_UNSUPPORTED),
        "a capture a machine stands on is not retired: {refused:?}"
    );
    let second =
        now(captures.apply(&context(&clock, 4), capture_of("int-0002"))).expect("a capture");
    let superseded = now(captures.apply(
        &context(&clock, 5),
        CaptureRequest::Restore {
            capture: made.capture.clone(),
            into: RestoreInto::InPlace {
                resource: "int-0002".into(),
                generation: listed.find("int-0002").expect("the source").generation,
            },
        },
    ));
    let refusal = superseded
        .as_ref()
        .err()
        .and_then(ProviderError::refusal)
        .expect("a refusal");
    assert!(
        refusal
            .constraint
            .as_deref()
            .is_some_and(|c| c.contains("newest capture")),
        "{refusal:?}"
    );
    assert_ne!(second.capture, made.capture);
}

#[test]
fn a_copy_given_a_broker_channel_is_listed_with_it() {
    let clock = clock();
    let runtime = FakeRuntime::new(clock.clone(), &[(SCRATCH, "int-0002", "stopped")]);
    let instance = capturing(&runtime, &clock);
    assert!(
        instance.constraints.channel,
        "the kind takes a broker channel"
    );
    let captures = instance.captures.clone().expect("captures");
    let made = now(captures.apply(&context(&clock, 1), capture_of("int-0002"))).expect("a capture");
    let copy = now(captures.apply(
        &context(&clock, 2),
        CaptureRequest::Restore {
            capture: made.capture,
            into: RestoreInto::new_machine(
                "int-0002-fork".into(),
                Spec {
                    channel: Some("/state/access/0123456789abcdef".into()),
                    ..Spec::default()
                },
            ),
        },
    ))
    .expect("a copy");
    assert_eq!(
        copy.resource.channel.as_deref(),
        Some("/state/access/0123456789abcdef"),
        "the runtime relays the copy's guest to the channel forged opens"
    );
}

/// Workspace calls answer a stopped machine's state without a dial or a start, and a guest
/// that refuses the protocol v2 session is served through its v1 exec, asked once per boot.
#[test]
fn workspace_calls_never_wake_a_machine_and_a_v1_guest_falls_back_once() {
    use sw_compute::workspace_fs::{ReadItem, ReadRequest};
    use sw_compute::{RunDir, WorkspaceFsReply};

    let clock = clock();
    let runtime = FakeRuntime::new(
        clock.clone(),
        &[
            (SCRATCH, "int-0002", "running"),
            (IMPORTED[0], "int-0001", "stopped"),
        ],
    );
    let guests = GuestServer::start("idle 60");
    let instance = reaching_guests(runtime.clone(), clock.clone(), &guests);
    let fs = instance
        .workspace_fs
        .clone()
        .expect("a native workspace channel");
    let read = |machine: &str| ReadRequest {
        machine: machine.into(),
        root: RunDir::Home,
        items: vec![ReadItem {
            path: "notes.txt".into(),
            ..ReadItem::default()
        }],
        max_total_bytes: None,
        include_line_numbers: false,
        timeout: jiff::SignedDuration::from_secs(10),
    };
    let stopped = now(fs.read(&context(&clock, 41), read("int-0001"))).expect("answered");
    assert_eq!(
        stopped.map(|_| ()),
        WorkspaceFsReply::NotRunning(MachineState::Stopped)
    );
    assert!(guests.calls().is_empty(), "nothing reached a stopped guest");
    assert_eq!(runtime.performed("start"), 0, "nothing was started");

    for _ in 0..2 {
        let WorkspaceFsReply::Ok(reply) =
            now(fs.read(&context(&clock, 42), read("int-0002"))).expect("answered")
        else {
            panic!("a running machine answered not running");
        };
        assert!(
            reply.items[0].content.contains("session-facts"),
            "{reply:?}"
        );
    }
    let methods: Vec<_> = guests
        .calls()
        .into_iter()
        .map(|c| {
            (
                c.request.protocol,
                c.request.method,
                c.request.argv.get(3).cloned(),
            )
        })
        .collect();
    assert_eq!(
        methods,
        [
            (2, "session".to_owned(), None),
            (1, "exec".to_owned(), Some("forge-read".to_owned())),
            (1, "exec".to_owned(), Some("forge-read".to_owned())),
        ],
        "one refused session, then the fallback's reads"
    );
    let absent = now(fs.read(&context(&clock, 43), read("int-0000"))).expect_err("no machine");
    assert_eq!(absent.reason(), reason::SW_PROVIDER_TARGET_ABSENT);
}
