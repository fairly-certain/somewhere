//! Exercise machine resolution, executor transfer and retained output over two instances
//! of the fake provider, a real daemon, its Unix socket and the shipping client core.
#![cfg(feature = "harness")]
#![allow(
    clippy::disallowed_methods,
    reason = "tests: drives a real daemon and its Unix socket HTTP server under a tempdir"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::support::submit_and_settle;
use serde_json::{Value, json};
use sw_compute::{Clock, Deps, Factory, Instance, InstanceConfig, InstanceId, ManualClock};
use sw_core::driver::{self, Open, Started};
use sw_core::{Composer, Composition, Daemon, DriverConfig};
use sw_family_machines::{Settings, register};
use sw_harness::client_core::{
    Core, default_config,
    exec_output::{ExecOutputError, hydrate_exec_output},
};
use sw_kernel::policy::{Layer, Policy};
use sw_kernel::{
    Budget, Intent, IntentKey, KernelConfig, OperationIntent, OperationState, Principal, Reply,
    RngIds, Submitted, Terminal, ViewRequest,
};
use sw_provider_fake::{Built, EffectFilter, Fake};
use sw_transport::{Owner, Transport};

use crate::support::allow_all_policy;

/// The instant every test's manual clock starts at.
const INSTANT: &str = "2026-12-27T12:00:00Z";

/// The kernel's inline threshold for a bulk text member, which a spilled stream crosses.
const BULK_INLINE: usize = 2048;

/// The two instances of the one kind: the host's runtime and its Android emulator sibling.
const BOAT: &str = "boat";
const EMULATOR: &str = "boat-android-emu";

/// The kind both instances serve, so a name qualified with it has to name one of them.
const KIND: &str = "boat";

/// A composition over two fake instances of one kind, and the fakes behind them.
struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
    thread: Option<std::thread::JoinHandle<sw_core::Exit>>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    fakes: BTreeMap<String, Fake>,
}

impl Rig {
    /// The fake behind instance `id`.
    fn fake(&self, id: &str) -> &Fake {
        self.fakes
            .get(id)
            .unwrap_or_else(|| panic!("no fake for {id}: {:?}", self.fakes.keys()))
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.server.abort();
        self.daemon.stop();
        let exit = self.thread.take().expect("driver handle").join();
        if !std::thread::panicking() {
            assert_eq!(exit.expect("driver thread"), sw_core::Exit::Stopped);
        }
    }
}

/// One fake instance's configuration: the machines it holds, all running, and the guest
/// answers a command prints.
fn configuration(machines: &[&str], answers: Value) -> Value {
    let resources: Vec<Value> = machines
        .iter()
        .map(|name| json!({"name": name, "state": "running"}))
        .collect();
    json!({"resources": resources, "guest": answers})
}

/// A policy that holds every `machine.exec.v1` as an ask answered once, allowing all else.
fn ask_exec_policy() -> Policy {
    let mut policy = allow_all_policy("wave-a-ask");
    policy.layers = vec![Layer::parse(
        "test",
        "layer: user\nversion: 1\nstatements:\n  - id: ask-exec\n    when: {action: ['machine.exec.v1']}\n    effect: ask\n    ask: {replies: [once], deadline: 20m, on_expiry: deny}\n  - {id: allow-rest, when: {action: ['*']}, effect: allow}\n",
    )
    .expect("the ask policy")];
    policy
}

/// The family over two fake instances of `boat`, each built from its own configuration, with
/// the transport's socket bound inside the rig's directory.
fn rig(clock: Arc<dyn Clock>, boat: Value, emulator: Value) -> Rig {
    rig_with_policy(clock, boat, emulator, allow_all_policy("wave-a"))
}

fn rig_with_policy(clock: Arc<dyn Clock>, boat: Value, emulator: Value, policy: Policy) -> Rig {
    let providers: Arc<Mutex<BTreeMap<String, Fake>>> = Arc::default();
    let built: Built = {
        let providers = providers.clone();
        Arc::new(move |id: &InstanceId, fake: &Fake| {
            providers
                .lock()
                .expect("the fake registry")
                .insert(id.as_str().to_owned(), fake.clone());
        })
    };
    let factory: Factory =
        sw_provider_fake::factory_as(KIND, built).expect("the fake kind under boat's name");
    let deps = Deps::clock(clock.clone());
    let build = |id: &str, configuration: Value| -> Instance {
        let config = InstanceConfig {
            id: InstanceId::new(id).expect("an instance ID"),
            kind: factory.kind.clone(),
            configuration,
        };
        (factory.build)(&factory, &config, &deps)
            .unwrap_or_else(|error| panic!("building {id}: {error}"))
    };

    let mut composer = Composer::new();
    composer.instance(build(BOAT, boat));
    composer.instance(build(EMULATOR, emulator));
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("the family registers");
    let composition: Composition = composer.compose(1).expect("the composition");

    let dir = tempfile::tempdir().expect("a directory");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the daemon opens");

    let socket = dir.path().join("sw-api.sock");
    let owner = Owner {
        uid: std::fs::metadata(dir.path()).expect("the state dir").uid(),
        principal: "alice@workstation"
            .parse::<Principal>()
            .expect("a principal"),
    };
    let app = sw_transport::app(Transport::new(daemon.clone()), owner);
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind the socket");
    let server = tokio::spawn(sw_transport::serve(listener, app, std::future::pending()));
    let fakes = providers.lock().expect("the fake registry").clone();
    Rig {
        _dir: dir,
        socket,
        daemon,
        thread: Some(thread),
        server,
        fakes,
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "alice@workstation"
            .parse::<Principal>()
            .expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a capability"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// Runs the capability to settlement and returns its successful output.
async fn output(daemon: &Daemon, key: &str, capability: &str, arguments: Value) -> Value {
    let record = submit_and_settle(daemon, intent(key, capability, arguments))
        .await
        .record;
    assert_eq!(
        record.state,
        OperationState::Settled(Terminal::Succeeded),
        "{key} ({capability}) did not succeed: {:?}",
        record.result
    );
    Value::Object(record.result.expect("a result").output)
}

/// Every row of the `machines` View.
async fn machines(daemon: &Daemon) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: sw_family_machines::VIEW.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the machines View")
        .rows
}

/// The row the `machines` View lists for `machine`, as its canonical ref names it.
fn row<'a>(rows: &'a [Value], machine: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["current"]["machine"] == machine)
        .unwrap_or_else(|| panic!("no row for {machine}: {rows:?}"))
}

/// Reads both instances' inventories, so each name resolves against what it lists.
async fn observe_both(daemon: &Daemon) {
    for (key, instance) in [("inv-boat", BOAT), ("inv-emulator", EMULATOR)] {
        output(
            daemon,
            key,
            sw_names::INVENTORY_OBSERVE_V1,
            json!({"instance": instance}),
        )
        .await;
    }
}

/// A JSON document of exactly `total` bytes, as a guest command would print one.
fn sized_json(total: usize) -> String {
    let (head, tail) = ("{\"payload\":\"", "\"}");
    let fill = total - head.len() - tail.len();
    format!("{head}{}{tail}", "x".repeat(fill))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_instances_of_one_kind_route_exec_by_canonical_ref_and_refuse_a_bare_name_two_list() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(INSTANT.parse().expect("an instant")));
    let rig = rig(
        clock,
        // `boat` holds `dup` alone; its guest says which instance ran the command.
        configuration(
            &["dup"],
            json!([{"when": ["probe-routing"], "stdout": "boat-ran", "status": 0}]),
        ),
        // The emulator holds `emu-1` and its own `dup`.
        configuration(
            &["emu-1", "dup"],
            json!([{"when": ["probe-routing"], "stdout": "emu-ran", "status": 0}]),
        ),
    );
    let daemon = &rig.daemon;
    observe_both(daemon).await;

    // A transfer is forwarded by its machine pointer. Its approval must name
    // the same sibling the effect acts on, even with an older client spelling.
    for verb in [
        sw_names::MACHINE_TRANSFER_PLAN_V1,
        sw_names::MACHINE_TRANSFER_V1,
        sw_names::MACHINE_TRANSFER_RESUME_V1,
    ] {
        let decl = daemon
            .registry()
            .get(&sw_kernel::CapabilityName::new(verb).unwrap())
            .unwrap();
        let resource = decl.resource.as_ref().unwrap();
        assert_eq!(
            resource.pointer(),
            Some("/machine"),
            "carry pointer for {verb}"
        );
        let selector = json!({"machine": "boat/dup", "instance": EMULATOR});
        assert_eq!(
            resource.find(&selector, &sw_kernel::AsWritten).as_deref(),
            Some("boat-android-emu/dup"),
            "policy resource for {verb}"
        );
    }

    let probe = |machine: &str| json!({"machine": machine, "argv": ["probe-routing"]});

    // 1. The emulator's own machine reaches the emulator and no other instance.
    let ran = output(
        daemon,
        "exec-emu-1",
        sw_names::MACHINE_EXEC_V1,
        probe("boat-android-emu/emu-1"),
    )
    .await;
    assert_eq!(ran["stdout"], json!("emu-ran"), "{ran}");
    assert_eq!(ran["machine"], json!("boat-android-emu/emu-1"), "{ran}");
    assert!(
        rig.fake(BOAT).ledger().effects().is_empty(),
        "the host's instance ran nothing: {:?}",
        rig.fake(BOAT).ledger().effects()
    );
    let rows = machines(daemon).await;
    for (name, id) in [("boat/dup", BOAT), ("boat-android-emu/dup", EMULATOR)] {
        assert_eq!(row(&rows, name)["current"]["provider_instance"], id);
    }
    let emu = row(&rows, "boat-android-emu/emu-1");
    assert_eq!(
        emu["current"]["provider_instance"],
        json!("boat-android-emu"),
        "the row names the instance that holds it: {emu}"
    );
    assert_eq!(emu["current"]["machine"], json!("boat-android-emu/emu-1"));

    // 2. `dup` lives on both, so each instance's own ref reaches only its own copy.
    let on_boat = output(
        daemon,
        "exec-boat-dup",
        sw_names::MACHINE_EXEC_V1,
        probe("boat/dup"),
    )
    .await;
    assert_eq!(on_boat["stdout"], json!("boat-ran"), "{on_boat}");
    assert_eq!(on_boat["machine"], json!("boat/dup"), "{on_boat}");
    let on_emulator = output(
        daemon,
        "exec-emu-dup",
        sw_names::MACHINE_EXEC_V1,
        probe("boat-android-emu/dup"),
    )
    .await;
    assert_eq!(on_emulator["stdout"], json!("emu-ran"), "{on_emulator}");
    assert_eq!(on_emulator["machine"], json!("boat-android-emu/dup"));

    // 3. The bare name two instances list is refused, naming both refs.
    let boat_count = rig.fake(BOAT).ledger().effects().len();
    let sibling_count = rig.fake(EMULATOR).ledger().effects().len();
    let error = daemon
        .submit(intent(
            "exec-bare-dup",
            sw_names::MACHINE_EXEC_V1,
            probe("dup"),
        ))
        .await
        .expect_err("the ambiguous request must fail before an ask or a write");
    let refusal = error.refusal().expect("structured refusal");
    assert_eq!(
        refusal.reason,
        sw_family_machines::reason::SW_MACHINE_AMBIGUOUS
    );
    assert_eq!(rig.fake(BOAT).ledger().effects().len(), boat_count);
    assert_eq!(rig.fake(EMULATOR).ledger().effects().len(), sibling_count);
    let message = &refusal.message;
    assert!(
        message.contains("boat/dup") && message.contains("boat-android-emu/dup"),
        "the refusal names both machines: {message}"
    );

    // A bare unique name can route to the sibling. An exact instance cannot.
    let by_name = output(
        daemon,
        "exec-bare-emu-1",
        sw_names::MACHINE_EXEC_V1,
        probe("emu-1"),
    )
    .await;
    assert_eq!(by_name["stdout"], "emu-ran");
    assert_eq!(by_name["machine"], "boat-android-emu/emu-1");
    let wrong = submit_and_settle(
        daemon,
        intent(
            "exec-wrong-instance",
            sw_names::MACHINE_EXEC_V1,
            probe("boat/emu-1"),
        ),
    )
    .await;
    assert!(matches!(
        wrong.record.state,
        OperationState::Settled(Terminal::Failed(_))
    ));
}

/// A bare `machine.exec.v1` admitted while one instance uniquely owns the name keeps that
/// instance when the name moves to its sibling before the effect runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_exec_keeps_the_instance_admitted_before_the_name_moves_to_its_sibling() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(INSTANT.parse().expect("an instant")));
    let rig = rig_with_policy(
        clock,
        configuration(&["box"], json!([])),
        configuration(&[], json!([])),
        ask_exec_policy(),
    );
    let daemon = &rig.daemon;
    observe_both(daemon).await;
    let before = machines(daemon).await;
    assert_eq!(
        row(&before, "boat/box")["current"]["provider_instance"],
        json!(BOAT)
    );
    assert!(
        before
            .iter()
            .all(|r| r["current"]["machine"] != "boat-android-emu/box"),
        "only boat initially lists box: {before:?}"
    );

    let arguments = json!({"machine": "box", "argv": ["workload"]});
    let person: Principal = "alice@workstation".parse().expect("a principal");
    let submitted = daemon
        .submit(intent(
            "exec-bare-moves",
            sw_names::MACHINE_EXEC_V1,
            arguments.clone(),
        ))
        .await
        .expect("submit");
    let operation = match submitted {
        Submitted::Asked { operation, .. } => operation,
        other => panic!("an ask must hold the bare exec before its effect: {other:?}"),
    };

    let pending = daemon
        .operation(operation)
        .await
        .expect("operation")
        .expect("a record");
    assert!(!pending.record.settled(), "the ask holds the operation");
    let op_text = operation.to_string();
    let decisions = daemon
        .view(ViewRequest {
            view: "decisions".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the decisions View");
    let decision = decisions
        .rows
        .iter()
        .find(|r| r["operation"] == json!(op_text))
        .expect("the pending decision");
    assert_eq!(
        decision["subject"],
        json!("machine:boat/box"),
        "admission names boat: {decision}"
    );
    assert_eq!(decision["answer_key"], json!("attempt-1"));

    // A repeated key while the ask is open keeps the admitted Operation.
    let duplicate = daemon
        .submit(intent(
            "exec-bare-moves",
            sw_names::MACHINE_EXEC_V1,
            arguments.clone(),
        ))
        .await
        .expect("duplicate submit");
    assert!(
        matches!(duplicate, Submitted::Existing { operation: existing } if existing == operation),
        "duplicate key keeps {operation}: {duplicate:?}"
    );
    assert!(
        rig.fake(BOAT).ledger().effects().is_empty(),
        "the held ask has run no effect on boat"
    );
    assert!(
        rig.fake(EMULATOR).ledger().effects().is_empty(),
        "the held ask has run no effect on the sibling"
    );

    // Before the ask is answered, the name moves to the sibling and both inventories refresh.
    let moved = rig.fake(BOAT).resource("box").expect("box on boat");
    rig.fake(BOAT).restore(Vec::new());
    rig.fake(EMULATOR).restore(vec![moved]);
    for (key, instance) in [("inv-boat-moved", BOAT), ("inv-emulator-moved", EMULATOR)] {
        output(
            daemon,
            key,
            sw_names::INVENTORY_OBSERVE_V1,
            json!({"instance": instance}),
        )
        .await;
    }
    let after = machines(daemon).await;
    assert_eq!(
        row(&after, "boat-android-emu/box")["current"]["provider_instance"],
        json!(EMULATOR)
    );
    assert!(
        after.iter().all(|r| r["current"]["machine"] != "boat/box"),
        "boat no longer lists box after refresh: {after:?}"
    );

    // Answering the held ask dispatches the effect after the ownership changed.
    let delivered = daemon
        .deliver(
            operation,
            OperationIntent::Answer {
                key: IntentKey::new("attempt-1").expect("answer key"),
                reply: Some(Reply::Once),
                code: None,
            },
            person,
        )
        .await
        .expect("answer ask");
    assert!(
        matches!(delivered, Submitted::Delivered { operation: answered } if answered == operation),
        "the answer delivers to {operation}: {delivered:?}"
    );
    let settled = submit_and_settle(
        daemon,
        intent(
            "exec-bare-moves",
            sw_names::MACHINE_EXEC_V1,
            arguments.clone(),
        ),
    )
    .await;
    assert_eq!(
        settled.record.id, operation,
        "the same key keeps the admitted Operation"
    );
    assert!(
        rig.fake(EMULATOR).ledger().effects().is_empty(),
        "the sibling never acts for an Operation admitted on boat: {:?}",
        rig.fake(EMULATOR).ledger().effects()
    );
    match settled.record.state {
        OperationState::Settled(Terminal::Succeeded) => {
            let filter = EffectFilter {
                operation: Some(operation),
                action: Some("write".into()),
            };
            assert_eq!(
                rig.fake(BOAT).ledger().count(&filter),
                1,
                "boat performed the admitted write: {:?}",
                rig.fake(BOAT).ledger().effects()
            );
            let ledger = rig.fake(BOAT).ledger();
            let effects = ledger.effects();
            assert_eq!(effects.len(), 1, "one real effect: {effects:?}");
            assert_eq!(effects[0].resource, "box");
            let result = settled.record.result.expect("a result");
            assert_eq!(result.output.get("machine"), Some(&json!("boat/box")));
            assert_eq!(result.output.get("status"), Some(&json!(0)));
            let stdout = result
                .output
                .get("stdout")
                .and_then(Value::as_str)
                .unwrap_or_default();
            assert!(
                stdout.contains("\"write\":\"box\""),
                "the boat guest answered: {stdout}"
            );
        }
        OperationState::Settled(Terminal::Failed(reason)) => {
            assert!(
                reason == sw_family_machines::reason::SW_MACHINE_NOT_FOUND
                    || reason == sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                "a moved-away guest fails explicitly as absent, not {reason}"
            );
            assert!(
                rig.fake(BOAT).ledger().effects().is_empty(),
                "an explicit failure ran no effect on boat: {:?}",
                rig.fake(BOAT).ledger().effects()
            );
            let message = settled
                .record
                .result
                .and_then(|result| result.error)
                .map(|error| error.message)
                .unwrap_or_default();
            assert!(
                message.contains("box"),
                "the failure names the guest: {message}"
            );
        }
        other => panic!("the bare exec neither answered on boat nor failed explicitly: {other:?}"),
    }

    // The same key after settlement still names the same Operation and adds no effect.
    let boat_effects = rig.fake(BOAT).ledger().effects().len();
    let again = daemon
        .submit(intent(
            "exec-bare-moves",
            sw_names::MACHINE_EXEC_V1,
            arguments,
        ))
        .await
        .expect("repeat after settlement");
    assert!(
        matches!(again, Submitted::Existing { operation: existing } if existing == operation),
        "repeat keeps {operation}: {again:?}"
    );
    assert_eq!(rig.fake(BOAT).ledger().effects().len(), boat_effects);
    assert!(rig.fake(EMULATOR).ledger().effects().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_client_reads_both_single_and_double_spills_without_changing_raw_results() {
    let payload = sized_json(3000);
    let stderr = "e".repeat(2500);
    assert!(payload.len() > BULK_INLINE && stderr.len() > BULK_INLINE);

    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(INSTANT.parse().expect("an instant")));
    let rig = rig(
        clock,
        configuration(&["dup"], json!([])),
        configuration(
            &["emu-1"],
            json!([{
                "when": ["emit-big"],
                "stdout": payload.clone(),
                "stderr": stderr.clone(),
                "status": 0,
            }, {"when": ["emit-one"], "stdout": payload.clone(), "status": 7}]),
        ),
    );
    let daemon = &rig.daemon;
    observe_both(daemon).await;

    let socket = rig.socket.to_string_lossy().into_owned();
    let store = rig
        ._dir
        .path()
        .join("client.db")
        .to_string_lossy()
        .into_owned();
    let client = Core::new(default_config(socket, store, "test-client".into())).expect("client");
    for (command, status, expected_err) in [("emit-big", 0, stderr.as_str()), ("emit-one", 7, "")] {
        let exec = submit_and_settle(
            daemon,
            intent(
                command,
                sw_names::MACHINE_EXEC_V1,
                json!({"machine": "boat-android-emu/emu-1", "argv": [command]}),
            ),
        )
        .await;
        assert_eq!(
            exec.record.state,
            OperationState::Settled(Terminal::Succeeded)
        );
        let exec = exec.record.id;
        let client = client.clone();
        let (raw, whole, raw_again) = tokio::task::spawn_blocking(move || {
            let read = |raw| -> Value {
                let op = if raw {
                    client.operation_raw(exec.to_string())
                } else {
                    client.operation(exec.to_string())
                }
                .expect("operation");
                serde_json::from_str::<Value>(&op.body).expect("wire result")["result"].take()
            };
            (read(true), read(false), read(true))
        })
        .await
        .expect("client reads");
        assert_eq!(
            raw_again, raw,
            "hydrating a read must leave the journal alone"
        );
        if expected_err.is_empty() {
            let stub = &raw["stdout"];
            assert_eq!(stub["bytes"], payload.len());
            assert_eq!(stub["omitted_bytes"], payload.len() - BULK_INLINE);
            assert_eq!(stub["selector"], "/stdout");
            assert!(
                stub["artifact"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("ev_"))
            );
        } else {
            // Both previews together exceed the whole-result budget, so there are
            // three retained bodies. The client's raw read must preserve that pointer.
            assert_eq!(raw["artifacts"].as_array().expect("artifact refs").len(), 3);
            assert!(
                raw["output_artifact"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("ev_"))
            );
        }
        assert!(matches!(
            hydrate_exec_output(&raw, None),
            Err(ExecOutputError::UnhydratedBulkStub { .. })
        ));
        let answer = hydrate_exec_output(&whole, None).expect("hydrated streams");
        assert_eq!(answer.stdout, payload);
        assert_eq!(answer.stderr, expected_err);
        assert_eq!(answer.exit_code, Some(status));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_start_replace_file_upload_negotiates_bounded_exec_on_its_first_call() {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(INSTANT.parse().expect("an instant")));
    let rig = rig(
        clock,
        configuration(&["dup"], json!([])),
        configuration(&["emu-1"], json!([])),
    );
    let daemon = &rig.daemon;
    observe_both(daemon).await;

    // The first call over an instance whose transfer calls ride its executor: the fallback's
    // `atomic_file_replace` claim makes `replace_file` eligible, so the route is negotiated
    // rather than refused.
    let plan = output(
        daemon,
        "transfer-plan-upload",
        sw_names::MACHINE_TRANSFER_PLAN_V1,
        json!({
            "machine": "boat-android-emu/emu-1",
            "direction": "upload",
            "remote_path": "dist/app.bin",
            // Omitted publish_mode is the ordinary cp upload (ReplaceFile).
        }),
    )
    .await;
    assert_eq!(plan["route_kind"], json!("bounded_exec"), "{plan}");
    assert_eq!(plan["machine"], json!("boat-android-emu/emu-1"), "{plan}");
    assert_eq!(plan["instance"], json!("boat-android-emu"), "{plan}");
    assert_eq!(plan["direction"], json!("upload"));
    assert_eq!(
        plan["rejected_routes"],
        json!([]),
        "the only route is eligible: {plan}"
    );
}
