//! One row for each flag, configuration key or route, moved from the Go gates of
//! `cli/internal/gates` (phase 7, item G). Each names the Go test it replaces.

use serde_json::{Value, json};
use sw_harness::client_core::Core;
use sw_harness::{Config, FAKE_INSTANCE};
use sw_names as names;

use crate::daemon::{self, BOUND, Daemon, SHIPPED};

/// The manual clock the rows start on.
const CLOCK: &str = "2026-11-07T09:00:00Z";

/// Submits `capability` with `arguments` under `key` through the client core and answers
/// the Operation it accepted. A row opens one core for its life: a dropped core keeps its
/// store's lock until its threads end, so a second open can find it held.
fn submit(core: &Core, key: &str, capability: &str, arguments: &Value) -> String {
    let submitted = core
        .submit(capability.into(), arguments.to_string(), Some(key.into()))
        .unwrap_or_else(|e| panic!("{capability}: {e:?}"));
    assert!(submitted.new_operation, "{capability}: {submitted:?}");
    submitted.operation.expect("an accepted Operation").id
}

/// Submits `machine.start.v1` for `machine` under `key` and answers its Operation.
fn wake(core: &Core, key: &str, machine: &str) -> String {
    let machine = json!({ "machine": machine });
    submit(core, key, names::MACHINE_START_V1, &machine)
}

/// Posts `body` to the control socket's `path`, which answers 200.
fn control(daemon: &Daemon, path: &str, body: &Value) {
    let answer = daemon
        .control()
        .post(path, body)
        .expect("the control socket");
    assert_eq!(answer.status, 200, "{path}: {}", answer.text);
}

/// Submits as [`submit`] does and waits for the Operation to succeed.
fn succeeds(daemon: &Daemon, core: &Core, key: &str, cap: &str, arguments: &Value) -> String {
    let id = submit(core, key, cap, arguments);
    let state = daemon::settled(&daemon.home, &id, BOUND).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(state, "succeeded", "{cap} under {key}");
    id
}

/// The Operation `id` as the daemon answers it.
fn operation(daemon: &Daemon, id: &str) -> Value {
    let path = format!("/v1/operations/{id}");
    daemon.client().get(&path).expect("the Operation").json
}

/// Follows `id`'s journal until `done` holds for the Operation, read again at each entry,
/// and answers it.
fn until(daemon: &Daemon, id: &str, mut done: impl FnMut(&Value) -> bool) -> Value {
    let mut op = Value::Null;
    let path = format!("/v1/operations/{id}/events");
    daemon::follow(&daemon.home, &path, id, BOUND, |_| {
        op = operation(daemon, id);
        done(&op)
    })
    .unwrap_or_else(|e| panic!("{e}: {op}"));
    op
}

/// `--config`'s writer record (`forge.yaml.writer.json`): a key another build wrote is
/// skipped, named in the log with the build that wrote it, and the daemon serves. Was
/// TestForgedRustNamesAnUnknownConfigurationKey, its first half.
#[test]
fn a_configuration_key_another_build_wrote_is_skipped_and_named_in_the_log() {
    let daemon = Daemon::start(
        Config::new(format!(
            "{FAKE_INSTANCE}fleet:\n  local_name: gate\n  replicas: 3\n"
        ))
        .writer(r#"{"written_by":"forge 2026.11.9","keys":{"fleet.replicas":"forge 2026.11.9"}}"#),
    );
    daemon.client().daemon().unwrap();
    let log = std::fs::read_to_string(&daemon.home.log).unwrap();
    for want in ["SW_CONFIG_KEY_UNKNOWN", "fleet.replicas", "forge 2026.11.9"] {
        assert!(log.contains(want), "swd.log does not name {want}:\n{log}");
    }
}

/// `--config`: a key no build is recorded as writing stops the shipped `forged`'s start,
/// naming the key. Was TestForgedRustNamesAnUnknownConfigurationKey, its second half.
#[test]
fn a_hand_edited_unknown_configuration_key_stops_the_start_naming_it() {
    let (_dir, home) = daemon::home();
    daemon::write(&home, &Config::new("machines:\n  idle_timout: 30m\n"));
    let out = daemon::run(SHIPPED, &home.root, &home.shipped_flags());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a hand-edited unknown key did not stop the daemon"
    );
    assert!(
        stderr.contains("machines.idle_timout"),
        "the refusal does not name the key: {stderr}"
    );
    assert!(!home.socket.exists(), "a refused start bound its socket");
}

/// The installer's give-way through the socket (`POST /v1/operations/{daemon}/intents`, the
/// client core's `give_way`): the daemon finishes, exits 0 and removes its socket, and the
/// next start resumes the same store at the next epoch with the work it accepted. Was
/// TestForgedRustGivesWayThroughTheSocket, and the end of
/// TestForgedServesTheMachinesAndWakesByIntent.
#[test]
fn the_installers_give_way_through_the_socket_exits_cleanly_and_the_next_start_resumes_the_store() {
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE).manual_clock(CLOCK));
    let client = daemon.client();
    let (id, epoch) = client.daemon().unwrap();
    assert_eq!(epoch, 1);
    let core = daemon.home.core().expect("the client core opens");
    let woke = wake(&core, "wake-int-9313", "fake/int-9313");
    assert_eq!(
        daemon::settled(&daemon.home, &woke, BOUND).unwrap(),
        "succeeded"
    );
    let moved = daemon
        .control()
        .post("/clock/advance", &json!({ "seconds": 60 }))
        .unwrap();
    assert_eq!(
        moved.status, 200,
        "the control socket moved no clock: {}",
        moved.text
    );
    let gave = core.give_way().expect("give-way");
    assert!(gave.new_operation, "give-way: {gave:?}");
    let status = daemon.wait();
    assert!(
        status.success(),
        "the daemon did not exit cleanly after giving way: {status}\n{}",
        daemon.stderr()
    );
    assert!(!daemon.home.socket.exists(), "the socket was left behind");
    let written = daemon.log_len();
    daemon.restart();
    let (again, epoch) = client.daemon().unwrap();
    assert_eq!(again, id, "the restart is another daemon");
    assert_eq!(epoch, 2, "the restart's epoch");
    // The restarted daemon asks for a read of its instance again, in its new epoch.
    let read = daemon.logged(written, "read=inventory-fake");
    assert!(
        read.contains("Accepted") && read.contains("Epoch(2)"),
        "{read}"
    );
    let cursor = client.get("/v1/views/machines").unwrap().json["cursor"].clone();
    assert!(
        cursor.as_str().is_some_and(|c| c.contains(":2:")),
        "{cursor}"
    );
    let found = client.get("/v1/intents/wake-int-9313").unwrap();
    assert_eq!(found.status, 200, "{}", found.text);
    assert_eq!(
        found.json["id"],
        woke.as_str(),
        "the wake by its key: {}",
        found.text
    );
}

/// The control socket's `/entries` route and the start that reads the log: an entry of a
/// kind a newer build wrote refuses that Operation with SW_ENTRY_UNKNOWN after a restart,
/// and the daemon carries on with other work. Was TestForgedRustRefusesAnUnknownEntryAndCarriesOn,
/// its first half.
#[test]
fn an_entry_a_newer_build_wrote_refuses_its_operation_and_the_daemon_carries_on() {
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let client = daemon.client();
    let core = daemon.home.core().expect("the client core opens");
    let woke = wake(&core, "wake-int-9299", "fake/int-9299");
    daemon::settled(&daemon.home, &woke, BOUND).unwrap();
    newer_entry(&daemon, &woke);
    daemon.restart();
    let refused = client.get(&format!("/v1/operations/{woke}")).unwrap();
    assert_eq!(refused.status, 409, "{}", refused.text);
    assert_eq!(
        refused.json["error"]["reason"], "SW_ENTRY_UNKNOWN",
        "{}",
        refused.text
    );
    let other = wake(&core, "wake-int-9313", "fake/int-9313");
    assert_eq!(
        daemon::settled(&daemon.home, &other, BOUND).unwrap(),
        "succeeded",
        "unrelated work"
    );
}

/// `--check-store` on the shipped `forged`: the install check refuses a store this build
/// cannot read, naming the entry and its reason. It judges the debug `forged` Cargo builds
/// here and, when `SOMEWHERE_SWD_BINARY` names it, the optimised one, built with the gates or
/// the dist profile that `SOMEWHERE_HARNESS_PROFILE` names, as `make swd-rust` runs this
/// row. With `SOMEWHERE_GATES_REQUIRED=1` the optimised one must be named. Was
/// TestForgedRustRefusesAnUnknownEntryAndCarriesOn, its subtest.
#[test]
fn check_store_refuses_a_store_holding_an_entry_this_build_cannot_read() {
    let mut binaries = vec![("the debug forged".to_owned(), SHIPPED.to_owned())];
    match std::env::var("SOMEWHERE_SWD_BINARY") {
        Ok(optimised) => {
            let profile =
                std::env::var("SOMEWHERE_HARNESS_PROFILE").unwrap_or_else(|_| "unknown".into());
            binaries.push((format!("the {profile} forged"), optimised));
        }
        Err(_) => assert!(
            std::env::var("SOMEWHERE_GATES_REQUIRED").as_deref() != Ok("1"),
            "SOMEWHERE_SWD_BINARY is unset and SOMEWHERE_GATES_REQUIRED=1: make swd-rust sets it"
        ),
    }
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let core = daemon.home.core().expect("the client core opens");
    let woke = wake(&core, "wake-int-9299", "fake/int-9299");
    daemon::settled(&daemon.home, &woke, BOUND).unwrap();
    newer_entry(&daemon, &woke);
    daemon.kill();
    let home = &daemon.home;
    let mut flags = home.shipped_flags();
    flags.push("--check-store".into());
    for (name, binary) in &binaries {
        let out = daemon::run(binary, &home.root, &flags);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{name}'s install check passed a store it cannot read ({binary})"
        );
        assert!(
            stderr.contains("steered") && stderr.contains("SW_ENTRY_UNKNOWN"),
            "{name}'s install check does not name the entry ({binary}): {stderr}"
        );
    }
}

/// The retired wake, sleep, VPN, gateway and desktop routes answer 404. Was a part of
/// TestForgedServesTheMachinesAndWakesByIntent.
#[test]
fn the_retired_routes_answer_not_found() {
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let routes = "POST /v1/machines/gate/int-9313/wake POST /v1/machines/gate/int-9313/sleep \
        GET /v1/machines GET /v1/vpn GET /v1/vpn/events GET /v1/vpn/placement \
        POST /v1/vpn/placement/start POST /v1/gateway/upgrade GET /v1/gateway";
    let words: Vec<&str> = routes.split_whitespace().collect();
    for route in words.chunks(2) {
        let answer = daemon.client().send(route[0], route[1], None).unwrap();
        assert_eq!(answer.status, 404, "{route:?}: {}", answer.text);
    }
}

/// `--store`: a second start on a held store is refused SW_STORE_LOCKED, whatever socket
/// it names. Was a part of TestForgedServesTheMachinesAndWakesByIntent.
#[test]
fn a_second_start_on_a_held_store_is_refused_store_locked() {
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let mut flags = daemon.home.shipped_flags();
    flags[2] = daemon.home.root.join("other.sock").into_os_string();
    let out = daemon::run(daemon::HARNESS, &daemon.home.root, &flags);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a second daemon on the store served");
    assert!(stderr.contains("SW_STORE_LOCKED"), "{stderr}");
}

/// A daemon started at macOS's soft limit of 256 open files raises it, so with more idle
/// connections held it still runs a wake. Was TestForgedRustTellsAStalledFollowerToResnapshot,
/// whose resnapshots the transport's tests prove.
///
/// The test process holds the idle connections, and on macOS it starts at 256 too, so it
/// first raises its own soft limit as the daemon does. The limit is the whole test binary's,
/// whose other rows run as its threads: a higher soft limit only gives them more room, and
/// the daemons they start raise theirs to the same ceiling anyway.
///
/// macOS refuses a connect when the socket's listen backlog is full (`kern.ipc.somaxconn`,
/// 128), where Linux makes it wait. So the row connects in batches below the backlog, each
/// followed by one answered request: the backlog is accepted in order, so that answer means
/// the daemon accepted the whole batch.
#[test]
fn a_daemon_started_at_a_low_file_limit_raises_it_and_serves_past_it() {
    const IDLE: u64 = 300;
    const BATCH: u64 = 100;
    // The idle connections, and room for the rest of the binary's rows beside them.
    let need = IDLE + 256;
    let (_, own) = swd::limits::raise_open_files()
        .unwrap_or_else(|e| panic!("the test's open file limit could not be raised: {e}"));
    assert!(
        own >= need,
        "the test holds {IDLE} idle connections and needs a soft limit of at least {need} \
         open files; it could raise its own only to {own}"
    );
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE).open_files(256));
    let at =
        |held: usize| format!("at a soft limit of 256 open files beside {held} idle connections");
    let mut idle = Vec::new();
    for _ in 0..IDLE / BATCH {
        for _ in 0..BATCH {
            let stream = std::os::unix::net::UnixStream::connect(&daemon.home.socket);
            idle.push(stream.unwrap_or_else(|e| panic!("{}: a connect: {e}", at(idle.len()))));
        }
        daemon
            .client()
            .daemon()
            .unwrap_or_else(|e| panic!("{}: {e}", at(idle.len())));
    }
    let at = at(idle.len());
    let core = daemon.home.core().unwrap_or_else(|e| panic!("{at}: {e:?}"));
    let woke = wake(&core, "wake", "fake/int-9313");
    let state = daemon::settled(&daemon.home, &woke, BOUND).unwrap();
    assert_eq!(state, "succeeded");
    let log = std::fs::read_to_string(&daemon.home.log).unwrap();
    let raised = log.lines().find(|l| l.contains("daemon.open_files"));
    assert!(raised.is_some_and(|l| l.contains("before=256")), "{log}");
    drop(idle);
}

/// The driver's own wakes: a daemon killed while a recurring read waits and started an hour
/// on, with no client, logs daemon.overdue, reads once, not once per missed interval, and
/// schedules the next read from that one. Was
/// TestAKilledDaemonServesItsOverdueWaitOnceWithNoClientConnected.
#[test]
fn a_killed_daemon_serves_its_overdue_wait_once_with_no_client_connected() {
    let mut daemon = Daemon::start(Config::new("fleet: {local_name: gate}\n").manual_clock(CLOCK));
    let args = json!({});
    let read = names::PIPELINES_OBSERVE_V1;
    let id = submit(&daemon.home.core().unwrap(), "unattended", read, &args);
    let read = |runs| move |op: &Value| op["state"] == "waiting" && op["retained"]["runs"] == runs;
    let op = until(&daemon, &id, read(1));
    assert_eq!(op["schedule"]["interval_seconds"], 60, "{op}");
    // The overdue recurring read still runs once unattended after restart.
    daemon.restart_unattended("2026-11-07T10:00:00Z", "daemon.overdue");
    // A read owed for each missed interval would run before the read waits for a time an
    // interval on, and the manual clock stands still: runs past 2 never wait.
    let op = until(&daemon, &id, read(2));
    let next: jiff::Timestamp = op["schedule"]["next_at"].as_str().unwrap().parse().unwrap();
    assert!(next >= "2026-11-07T10:01:00Z".parse().unwrap(), "{op}");
}

/// One running fake machine, `apple/int-9313`, idle past 30 minutes to the sweep.
const IDLE: &str = "machines: {idle_timeout: 30m}\nfleet: {local_name: gate}\ninstances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n";

/// The stops a sweep dispatched.
fn stops(sweep: &Value) -> Vec<String> {
    let children = sweep["children"].as_array().cloned().unwrap_or_default();
    let stop = |c: &Value| c["capability"] == names::MACHINE_STOP_V1;
    let id = |c: &Value| c["id"].as_str().map(str::to_owned);
    children.iter().filter(|c| stop(c)).filter_map(id).collect()
}

/// `machines.idle_timeout` reaches the idle sweep: a machine measured idle runs until it has
/// been idle past it, then the sweep stops it by a machine.stop.v1 child keyed by the
/// machine and its Generation. Was TestTheIdleSweepStopsAnIdleMachineThroughAnOrdinaryStopChild.
#[test]
fn machines_idle_timeout_reaches_the_sweep_that_stops_an_idle_machine() {
    let daemon = Daemon::start(Config::new(IDLE).manual_clock(CLOCK));
    let (core, apple) = (daemon.home.core().unwrap(), json!({ "instance": "apple" }));
    let read = names::INVENTORY_OBSERVE_V1;
    succeeds(&daemon, &core, "inventory", read, &apple);
    // The running machine is unaccounted work until the person adopts it (O5).
    let machine = json!({ "machine": "apple/int-9313" });
    succeeds(&daemon, &core, "adopt", names::MACHINE_ADOPT_V1, &machine);
    let since = json!({ "instance": "apple", "machine": "int-9313", "since": CLOCK });
    control(&daemon, "/idle", &since);
    // A fresh read carries the measure into the machines View and sweeps at once: idle for
    // no time yet, the machine is left running.
    succeeds(&daemon, &core, "measured", read, &apple);
    let (dmn, _) = daemon.client().daemon().unwrap();
    let sweep =
        |e: &Value| e["kind"] == "accepted" && e["capability"] == names::MACHINE_IDLE_SWEEP_V1;
    let path = format!("/v1/events?after={dmn}:1:0");
    let sweep = daemon::follow(&daemon.home, &path, "the sweep", BOUND, sweep).unwrap();
    let sweep = sweep["operation"].as_str().unwrap();
    // Each run names the timeout it judged by, in seconds.
    let op = until(&daemon, sweep, |op| {
        op["result"]["idle_timeout_seconds"].is_number()
    });
    assert_eq!(op["result"]["idle_timeout_seconds"], 1800, "{op}");
    assert_eq!(stops(&op), Vec::<String>::new(), "{op}");
    control(&daemon, "/clock/advance", &json!({ "seconds": 31 * 60 }));
    let stop = stops(&until(&daemon, sweep, |op| stops(op).len() == 1)).remove(0);
    let state = daemon::settled(&daemon.home, &stop, BOUND).unwrap();
    assert_eq!(state, "succeeded");
    let op = operation(&daemon, &stop);
    assert_eq!(op["capability"], names::MACHINE_STOP_V1, "{op}");
    let key = op["intent"]["key"].as_str().unwrap_or_default();
    assert_eq!(key, "idle-sweep:apple/int-9313:1", "{op}");
    assert_eq!(op["arguments"]["machine"], "apple/int-9313", "{op}");
    assert_eq!(op["arguments"]["instance"], "apple", "{op}");
    assert_eq!(op["arguments"]["resource_generation"], 1, "{op}");
    assert_eq!(
        op["result"]["machine"]["row"]["fleet"]["provider"], "fake",
        "{op}"
    );
    let principal = op["intent"]["principal"].as_str().unwrap_or_default();
    assert!(principal.starts_with("dmn_"), "{op}");
    let ledger = daemon.control().get("/ledger?instance=apple").unwrap();
    assert_eq!(ledger.json["effects"]["stop"], 1, "{}", ledger.text);
}

/// Appends an entry of a kind this build cannot read to `operation` through the control
/// socket, as a newer build's would be.
fn newer_entry(daemon: &Daemon, operation: &str) {
    let written = daemon
        .control()
        .post(
            "/entries",
            &json!({
                "operation": operation, "kind": "steered",
                "payload": { "note": "from a newer build" },
            }),
        )
        .expect("the control socket answers");
    assert_eq!(
        written.status, 200,
        "the newer entry was not written: {}",
        written.text
    );
}

/// Two fake instances: `local`, whose `instances[].placement` states 3,072 MiB placement may
/// spend on it, and `spare`, whose capacity nothing states.
pub(crate) const PLACEMENT: &str = "fleet:\n  local_name: gate\ninstances:\n  - id: local\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, state: running}\n    placement:\n      capacity_mib: 3072\n  - id: spare\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9400, state: stopped}\n";

/// forge.yaml's `instances[].placement` reaches the compute family: the providers View,
/// once the start's read has filled it, shows `local`'s stated 3,072 MiB as known and
/// `spare`'s capacity as unknown, and the plan route selects `local` for 2,048 MiB. Was
/// TestTwoAppliesForOneCapacityAdmitOnlyOnce, its first read; the rest is in `placement`.
#[test]
fn an_instances_placement_capacity_reaches_the_providers_view_and_the_plan() {
    let daemon = Daemon::start(Config::new(PLACEMENT));
    let client = daemon.client();
    let page = client.get("/v1/views/providers").unwrap();
    let cursor = page.json["cursor"].as_str().expect("a cursor").to_owned();
    // Each event of the View is the daemon's own signal to read it again.
    let mut rows = serde_json::Value::Null;
    daemon::follow(
        &daemon.home,
        &format!("/v1/events?view=providers&after={cursor}"),
        "the providers View",
        BOUND,
        |_| {
            rows = client.get("/v1/views/providers").unwrap().json["rows"].clone();
            rows.as_array().is_some_and(|r| r.len() == 2) && rows[0]["current"]["health"] == "ok"
        },
    )
    .unwrap();
    let capacity = |i: usize| rows[i]["current"]["capacity"].clone();
    assert_eq!(rows[0]["current"]["instance"], "local", "{rows}");
    assert_eq!(capacity(0)["known"], true, "{rows}");
    assert_eq!(capacity(0)["memory_mib"], 3072, "{rows}");
    assert_eq!(rows[1]["current"]["instance"], "spare", "{rows}");
    assert_eq!(capacity(1)["known"], false, "{rows}");
    let plan = client
        .post("/v1/placements/plan", &json!({ "memory_mib": 2048 }))
        .unwrap();
    assert_eq!(plan.status, 200, "{}", plan.text);
    assert_eq!(plan.json["selected"]["instance"], "local", "{}", plan.text);
}

/// Sharing a person left on comes back by itself after the VPN helper restarts, with no client
/// connected. The daemon, not a call, has to run the keeper: it once was composed and never run.
#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "tests: the fake VPN helper is a thread on its own socket"
)]
fn the_daemon_restores_sharing_after_the_vpn_helper_restarts() {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let placement = if cfg!(target_os = "macos") {
        "local-macos"
    } else {
        "local-linux"
    };
    let daemon = Daemon::start(Config::new(
        "fleet: {local_name: gate}\nvpn: {placement: native}\n",
    ));
    let vpns = daemon.home.state.join("vpns");
    std::fs::create_dir_all(&vpns).unwrap();
    let state = json!({
        "schema_version": 2, "placement": placement, "active_gateway_ip": "100.64.0.7",
        "advertised_prefix": "198.18.0.0/20", "owned_domains": [], "ledger_seeded": true
    });
    std::fs::write(vpns.join("gateway.json"), state.to_string()).unwrap();

    let socket = daemon.home.state.join("netd/control.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let helper = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let (started, starts) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in helper.incoming().map_while(Result::ok) {
            let mut reader = BufReader::new(stream);
            let (mut line, mut length) = (String::new(), 0);
            let _ = reader.read_line(&mut line);
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some(n) = header.to_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let answer = if line.starts_with("POST /v1/gateway/start ") {
                let _ = started.send(serde_json::from_slice::<Value>(&body).unwrap_or_default());
                json!({"enabled": true, "tailnet_ip": "100.64.0.7"})
            } else if line.starts_with("GET /v1/gateway ") {
                json!({"enabled": false})
            } else {
                json!({
                    "protocol": "sw.net.v1", "daemon_instance_id": "one", "seq": 1,
                    "policy_rev": 1, "dns_revision": 1, "drivers": {}, "profiles": [],
                    "challenges": [], "uplinks": [], "gateway": {}
                })
            };
            let answer = answer.to_string();
            let _ = write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
        }
    });
    let request = starts
        .recv_timeout(BOUND)
        .expect("the daemon asks the helper to share again");
    assert_eq!(request["synthetic_prefix"], "198.18.0.0/20", "{request}");
}
