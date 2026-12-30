//! Deterministic Firecracker judge, reader, lock, identity, track D, and runtime-kill tests.
//! Ported from `firecracker_history_judge_test.go`, `firecracker_reads_judge_test.go`,
//! `firecracker_run_judge_test.go`, and `firecracker_runtime_kill_judge_test.go`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use jiff::Timestamp;
use regex::Regex;
use serde_json::{Value, json};
use sw_contract::{Operation, OperationState};
use sw_gates::live::firecracker_reads::{
    FcRuntime, KeptObservation, LaunchAttempt, MACHINE_HISTORY_CAPABILITY,
    MACHINE_OBSERVATION_FILTER_CAPABILITY, MachineObservation, ReadBound, append_retried_to_engine,
    format_read_notes,
};
use sw_gates::live::firecracker_run::{
    BesideWatch, FIRECRACKER_LIVE_LOCK_NAME, FcStatus, LockMode, O6_MACHINE, O6_PREFIX,
    RuntimeSnapshot, TD_BROKER, TD_FORK_EVERY, TdCapture, TdRecord, TdState, acquire, choose_named,
    fc_judge, fc_kill_machine, fc_kill_names, fc_scenarios, fc_trackd_gate, fc_width,
    judge_runtime_kill, judge_runtime_pause, judge_vm_kill, machine_lock, runtime_identity,
    td_machine_for, td_scenarios, truth_for,
};
use sw_gates::live::run::{KillPass, KillPassKey, KillPlan, KillPlanned, KillResult};
use sw_gates::live::timings::KillRow;
use sw_tools_core::atomic::write_atomic;

const JUDGED_REQUEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_UNIT: &str =
    "forge-vm-face0000000000000000000000000028-71c3ff7daef3a721d76c88e8a5681ae4.service";

fn make_op(state: OperationState, restarts: u64) -> Operation {
    serde_json::from_value(json!({
        "accepted_at": "2026-11-15T21:00:00Z",
        "authority": {
            "daemon": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
            "epoch": 1
        },
        "cancel_requested": false,
        "capability": "machine.start.v1",
        "contract_version": 9,
        "cursor": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:1:1",
        "effect": "reconcilable_write",
        "id": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
        "intent": { "key": "test" },
        "restart_limit": 3,
        "restarts": restarts,
        "state": state
    }))
    .expect("construct Operation")
}

fn observation_row(id: &str, name: &str, state: &str) -> Value {
    json!({
        "machine": { "id": id, "spec": { "name": name } },
        "state": state,
        "desired": state
    })
}

fn failed_observation() -> Value {
    json!({
        "code": "machine-observation-failed",
        "message": "cannot read runtime machine observations",
        "detail": "context deadline exceeded"
    })
}

fn with_unix_stand_in<R>(
    handler: impl Fn(&str, usize) -> (u16, Value) + Send + Sync + 'static,
    test_body: impl FnOnce(FcRuntime, Arc<Mutex<Vec<String>>>) -> R,
) -> R {
    let dir = tempfile::Builder::new()
        .prefix("swg")
        .tempdir_in("/tmp")
        .expect("short tempdir");
    let socket = dir.path().join("api.sock");
    let listener = UnixListener::bind(&socket).expect("bind unix socket");
    listener.set_nonblocking(true).expect("set_nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));

    let mut rt = FcRuntime::new(&socket);
    rt.http_timeout = Duration::from_millis(200);
    rt.bound = ReadBound {
        attempts: 4,
        first: Duration::from_millis(10),
        total: Duration::from_secs(5),
    };

    let stop_srv = Arc::clone(&stop);
    let seen_srv = Arc::clone(&seen);
    let handler = Arc::new(handler);
    std::thread::scope(|scope| {
        let srv = scope.spawn(move || {
            let mut count = 0usize;
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or_default().to_owned();
                        let uri = parts.next().unwrap_or_default().to_owned();
                        loop {
                            let mut hline = String::new();
                            if reader.read_line(&mut hline).unwrap_or(0) == 0
                                || hline == "\r\n"
                                || hline == "\n"
                            {
                                break;
                            }
                        }
                        let idx = count;
                        count += 1;
                        seen_srv
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(format!("{method} {uri}"));
                        let (status, body) = handler(&uri, idx);
                        let bytes = serde_json::to_vec(&body).expect("encode body");
                        let resp = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&bytes);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        sw_tools_core::time::sleep_blocking(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let result = test_body(rt, Arc::clone(&seen));
        stop.store(true, Ordering::Release);
        let _ = srv.join();
        result
    })
}

fn query_param<'a>(uri: &'a str, key: &str) -> &'a str {
    let Some((_, q)) = uri.split_once('?') else {
        return "";
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return v;
        }
    }
    ""
}

#[test]
fn test_a_kill_reads_the_same_own_rows_with_or_without_the_machine_filter() {
    let mine = "aa";
    let other = "bb";
    let rows: Vec<Value> = (0..9)
        .map(|i| {
            let machine = if i % 3 == 1 { mine } else { other };
            json!({
                "id": i.to_string(),
                "machine_id": machine,
                "request_id": format!("r{i}")
            })
        })
        .collect();

    let run_case = |filtered: bool| -> (Vec<String>, usize) {
        let rows = rows.clone();
        let sent = Arc::new(AtomicUsize::new(0));
        let sent_h = Arc::clone(&sent);
        let attempts = with_unix_stand_in(
            move |uri, _| {
                if uri == "/v1/status" {
                    let mut caps = vec!["paged-launch-history"];
                    if filtered {
                        caps.push(MACHINE_HISTORY_CAPABILITY);
                    }
                    return (200, json!({ "capabilities": caps }));
                }
                let machine = query_param(uri, "machine");
                if !machine.is_empty() && !filtered {
                    return (400, json!({ "code": "unknown-parameter" }));
                }
                let from = query_param(uri, "cursor").parse::<usize>().unwrap_or(0);
                let mut page = Vec::new();
                let mut next = String::new();
                for (i, row) in rows.iter().enumerate().skip(from) {
                    if !machine.is_empty()
                        && row["machine_id"].as_str().unwrap_or_default() != machine
                    {
                        continue;
                    }
                    if page.len() == 2 {
                        next = i.to_string();
                        break;
                    }
                    page.push(row.clone());
                }
                sent_h.fetch_add(page.len(), Ordering::SeqCst);
                (
                    200,
                    json!({ "attempts": page, "through": rows.len(), "next": next }),
                )
            },
            |rt, _| rt.mine(mine).expect("mine"),
        );
        let ids = attempts
            .into_iter()
            .map(|a| {
                assert_eq!(a.machine_id, mine);
                format!("{}/{}", a.id, a.request_id)
            })
            .collect();
        (ids, sent.load(Ordering::SeqCst))
    };

    let (whole_ids, whole_sent) = run_case(false);
    let (filt_ids, filt_sent) = run_case(true);
    let want = vec!["1/r1", "4/r4", "7/r7"];
    assert_eq!(whole_ids, want);
    assert_eq!(filt_ids, want);
    assert_eq!(whole_sent, rows.len());
    assert_eq!(filt_sent, 3);
}

#[test]
fn test_a_reset_reuses_only_a_settled_observation_nothing_acted_on_since() {
    let at = |state: &str, desired: &str| MachineObservation {
        state: state.to_owned(),
        desired: desired.to_owned(),
        ..MachineObservation::default()
    };
    let cases = [
        (
            "stopped at rest",
            at("stopped", "stopped"),
            "confirmed owner op_1",
            0,
            true,
        ),
        (
            "running at rest",
            at("running", "running"),
            "confirmed owner op_1",
            0,
            true,
        ),
        (
            "on its way",
            at("starting", "running"),
            "confirmed owner op_1",
            0,
            false,
        ),
        (
            "stopping",
            at("stopping", "stopped"),
            "confirmed owner op_1",
            0,
            false,
        ),
        (
            "observed unknown",
            at("unknown", "running"),
            "confirmed owner op_1",
            0,
            false,
        ),
        (
            "asked otherwise",
            at("stopped", "running"),
            "confirmed owner op_1",
            0,
            false,
        ),
        ("not listed", at("", ""), "confirmed owner op_1", 0, false),
        (
            "resolved unknown",
            at("stopped", "stopped"),
            "unknown owner op_1",
            0,
            false,
        ),
        (
            "an Intent since",
            at("stopped", "stopped"),
            "confirmed owner op_1",
            1,
            false,
        ),
    ];
    for (name, now, ownership, sends, want_kept) in cases {
        let mut kept = KeptObservation::new();
        kept.keep(&now, ownership, 0);
        let got = kept.take(sends);
        assert_eq!(got.is_some(), want_kept, "{name}");
        if let Some(obs) = got {
            assert_eq!(obs.state, now.state, "{name}");
            assert_eq!(obs.desired, now.desired, "{name}");
        }
        assert!(kept.take(sends).is_none(), "{name} reused twice");
    }
}

#[test]
fn test_a_runtime_read_failed_with_a_5xx_is_retried_and_recorded() {
    with_unix_stand_in(
        |uri, n| {
            if uri == "/v1/status" {
                return (200, json!({ "capabilities": ["machine-observations"] }));
            }
            if n < 2 {
                return (500, failed_observation());
            }
            (
                200,
                json!({ "machines": [observation_row("aa", "o6-test-kill-start", "running")] }),
            )
        },
        |rt, seen| {
            let now = rt
                .observed_id("aa", "o6-test-kill-start")
                .expect("observed_id")
                .expect("present");
            assert_eq!(now.state, "running");
            let requests = seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            assert_eq!(
                requests,
                [
                    "GET /v1/status",
                    "GET /v1/observations",
                    "GET /v1/observations"
                ]
            );
            let mut engine = "new launches 1".to_owned();
            append_retried_to_engine(&mut engine, &rt.reads.take());
            assert!(
                engine
                    .contains("runtime reads retried: GET /v1/observations answered on attempt 2")
            );
            assert!(
                engine.contains(
                    "attempt 1 500 machine-observation-failed (context deadline exceeded)"
                )
            );
            let mut again = String::new();
            append_retried_to_engine(&mut again, &rt.reads.take());
            assert!(again.is_empty());
        },
    );
}

#[test]
fn test_a_runtime_read_is_retried_only_on_a_5xx_or_a_timeout_and_within_its_bound() {
    // timeout
    with_unix_stand_in(
        |_, n| {
            if n == 0 {
                sw_tools_core::time::sleep_blocking(Duration::from_millis(350));
            }
            (200, json!({ "machines": [] }))
        },
        |rt, seen| {
            let (body, retried) = rt.read("/v1/observations").expect("timeout retry");
            assert!(String::from_utf8_lossy(&body).contains("machines"));
            assert!(retried.contains("answered on attempt 2"));
            assert_eq!(
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
                2
            );
        },
    );

    let fake_clock = |rt: &mut FcRuntime| -> Arc<Mutex<Vec<Duration>>> {
        let base: Timestamp = "2026-11-15T21:00:00Z".parse().expect("base ts");
        let clock = Arc::new(Mutex::new(base));
        let waits = Arc::new(Mutex::new(Vec::<Duration>::new()));
        let c1 = Arc::clone(&clock);
        rt.now = Some(Arc::new(move || {
            *c1.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }));
        let c2 = Arc::clone(&clock);
        let w2 = Arc::clone(&waits);
        rt.wait = Some(Arc::new(move |d| {
            w2.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(d);
            let mut g = c2.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *g = g
                .checked_add(jiff::SignedDuration::try_from(d).unwrap_or_default())
                .unwrap_or(*g);
            Ok(())
        }));
        waits
    };

    // bound spent
    with_unix_stand_in(
        |_, _| (500, failed_observation()),
        |mut rt, seen| {
            let waits = fake_clock(&mut rt);
            let (_, retried) = rt.read("/v1/observations").expect_err("bound spent");
            assert!(retried.contains("failed 4 times in 70ms"));
            assert!(retried.contains("spent its bound of 4 attempts"));
            assert_eq!(
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
                4
            );
            assert_eq!(
                *waits
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                [
                    Duration::from_millis(10),
                    Duration::from_millis(20),
                    Duration::from_millis(40)
                ]
            );
            let notes = format_read_notes(
                "Other machines' launch history: unchanged.",
                &rt.reads.take(),
            );
            assert!(notes.contains(
                "runtime read retried after the last row: GET /v1/observations failed 4 times"
            ));
        },
    );

    // time spent
    with_unix_stand_in(
        |_, _| (503, failed_observation()),
        |mut rt, seen| {
            rt.bound = ReadBound {
                attempts: 10,
                first: Duration::from_millis(300),
                total: Duration::from_millis(500),
            };
            let waits = fake_clock(&mut rt);
            let (_, retried) = rt.read("/v1/observations").expect_err("time spent");
            assert!(retried.contains("failed 2 times in 300ms"));
            assert_eq!(
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
                2
            );
            assert_eq!(
                *waits
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                [Duration::from_millis(300)]
            );
        },
    );

    // not a 5xx
    with_unix_stand_in(
        |_, _| (400, json!({ "code": "invalid-observation-machine" })),
        |rt, seen| {
            let (_, retried) = rt
                .read("/v1/observations?machine=zz")
                .expect_err("400 not retried");
            assert!(retried.is_empty());
            assert_eq!(
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
                1
            );
            assert!(rt.reads.take().is_empty());
        },
    );
}

#[test]
fn test_a_row_reads_the_same_observation_with_or_without_the_filter() {
    for filtered in [false, true] {
        with_unix_stand_in(
            move |uri, _| {
                if uri == "/v1/status" {
                    let mut caps = vec!["machine-observations"];
                    if filtered {
                        caps.push(MACHINE_OBSERVATION_FILTER_CAPABILITY);
                    }
                    return (200, json!({ "capabilities": caps }));
                }
                let rows = vec![
                    observation_row("bb", "other", "running"),
                    observation_row("aa", "o6-test-kill-stop", "stopped"),
                    observation_row("cc", "o6-test-kill-stop", "destroyed"),
                ];
                let machine = query_param(uri, "machine");
                if machine.is_empty() {
                    return (200, json!({ "machines": rows }));
                }
                if !filtered {
                    return (400, json!({ "code": "invalid-observation-machine" }));
                }
                (200, json!({ "machines": [rows[1].clone()] }))
            },
            |rt, seen| {
                let now = rt
                    .observed_id("aa", "o6-test-kill-stop")
                    .expect("observed")
                    .expect("present");
                assert_eq!(now.machine.id, "aa");
                assert_eq!(now.state, "stopped");
                let want = if filtered {
                    "GET /v1/observations?machine=aa"
                } else {
                    "GET /v1/observations"
                };
                let requests = seen
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(requests.last().map(String::as_str), Some(want));
                drop(requests);
                if !filtered {
                    assert!(
                        rt.observed_id("cc", "o6-test-kill-stop")
                            .expect("destroyed ok")
                            .is_none()
                    );
                }
            },
        );
    }
}

#[test]
fn test_an_unknown_observation_never_passes_a_row_that_needed_a_known_state() {
    for s in fc_scenarios() {
        for state in ["unknown", "starting", "stopping", ""] {
            let mut tr = sw_gates::live::firecracker_run::FcTruth {
                state: state.to_owned(),
                desired: s.to.to_owned(),
                unit: "loaded/active/running".to_owned(),
                ..sw_gates::live::firecracker_run::FcTruth::default()
            };
            if s.name == "start" {
                tr.attempts = vec![LaunchAttempt {
                    id: "a".to_owned(),
                    ..LaunchAttempt::default()
                }];
                tr.ours = 1;
            }
            let verdict = fc_judge(
                &s,
                &make_op(OperationState::Succeeded, 0),
                &tr,
                "confirmed owner op_1",
            );
            assert_ne!(verdict, "pass", "{} with {state:?}", s.name);
        }
    }
}

#[test]
fn test_the_firecracker_gates_lock_shared_and_each_machine_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let host = dir.path().join(FIRECRACKER_LIVE_LOCK_NAME);

    let must_acquire = |path: &std::path::Path, mode: LockMode| {
        acquire(path, mode, || panic!("unexpected wait on {path:?}")).expect("acquire")
    };

    let expect_blocked =
        |path: std::path::PathBuf, mode: LockMode, release_fn: Box<dyn FnOnce()>| {
            let (waited_tx, waited_rx) = mpsc::channel();
            let (held_tx, held_rx) = mpsc::channel();
            std::thread::scope(|scope| {
                let j = scope.spawn(move || {
                    let g = acquire(&path, mode, || {
                        let _ = waited_tx.send(());
                    })
                    .expect("acquire later");
                    let _ = held_tx.send(());
                    drop(g);
                });
                waited_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("should have waited");
                assert!(held_rx.recv_timeout(Duration::from_millis(100)).is_err());
                release_fn();
                held_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("should have acquired");
                let _ = j.join();
            });
        };

    let kill = must_acquire(&host, LockMode::Shared);
    let trackd = must_acquire(&host, LockMode::Shared);
    expect_blocked(
        host.clone(),
        LockMode::Exclusive,
        Box::new(move || {
            drop(kill);
            drop(trackd);
        }),
    );

    let rt_kill = must_acquire(&host, LockMode::Exclusive);
    expect_blocked(
        host.clone(),
        LockMode::Shared,
        Box::new(move || drop(rt_kill)),
    );

    let rev_path = machine_lock(dir.path(), "o6-test-trackd-revert");
    let revert = must_acquire(&rev_path, LockMode::Exclusive);
    let _broker = must_acquire(
        &machine_lock(dir.path(), "o6-test-broker"),
        LockMode::Exclusive,
    );
    expect_blocked(
        rev_path,
        LockMode::Exclusive,
        Box::new(move || drop(revert)),
    );
}

#[test]
fn test_the_watch_notes_other_gates_machines_in_use() {
    let dir = tempfile::tempdir().expect("tempdir");
    let broker = acquire(
        &machine_lock(dir.path(), "o6-test-broker"),
        LockMode::Exclusive,
        || panic!("wait"),
    )
    .expect("broker");
    let _own = acquire(
        &machine_lock(dir.path(), "o6-test-trackd-revert"),
        LockMode::Exclusive,
        || panic!("wait"),
    )
    .expect("own");
    drop(
        acquire(
            &machine_lock(dir.path(), "o6-test-kill-start"),
            LockMode::Exclusive,
            || panic!("wait"),
        )
        .expect("ended"),
    );
    write_atomic(&dir.path().join("unrelated.lock"), b"", 0o600, 0o700).expect("unrelated");

    let w = BesideWatch::new(
        dir.path(),
        &["o6-test-trackd-revert", "o6-test-trackd-fork"],
    );
    w.probe();
    assert_eq!(w.names(), ["a gate on o6-test-broker"]);

    // Verify probe didn't drop broker lock
    let (waited_tx, waited_rx) = mpsc::channel();
    let (held_tx, held_rx) = mpsc::channel();
    let bp = machine_lock(dir.path(), "o6-test-broker");
    std::thread::scope(|scope| {
        let j = scope.spawn(move || {
            let g = acquire(&bp, LockMode::Exclusive, || {
                let _ = waited_tx.send(());
            })
            .expect("second broker");
            let _ = held_tx.send(());
            drop(g);
        });
        waited_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waited");
        assert!(held_rx.recv_timeout(Duration::from_millis(100)).is_err());
        drop(broker);
        held_rx.recv_timeout(Duration::from_secs(5)).expect("held");
        let _ = j.join();
    });

    w.probe();
    assert_eq!(w.names().len(), 1);
}

#[test]
fn test_the_runtimes_identity_names_its_pinned_binary_and_registry() {
    let digest = "b6".repeat(32);
    let status = FcStatus {
        protocol: 1,
        registry_schema: 72,
        registry_id: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    for bin_name in ["somewhere", "sw-machined"] {
        let exec_start = format!(
            "{{ path=/usr/local/lib/somewhere/runtime/{digest}/{bin_name} ; argv[]=/usr/local/lib/somewhere/runtime/{digest}/{bin_name} internal machined ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}\n"
        );
        let got = runtime_identity(&status, &exec_start).expect("identity");
        assert_eq!(
            got,
            format!(
                "binary sha256 {digest}, protocol 1, registry schema 72, registry 0123456789abcdef0123456789abcdef"
            )
        );
    }
    let exec_start = format!(
        "{{ path=/usr/local/lib/somewhere/runtime/{digest}/sw-machined ; argv[]=/usr/local/lib/somewhere/runtime/{digest}/sw-machined internal machined }}\n"
    );
    for (st, es) in [
        (
            status.clone(),
            "{ path=/home/someone/forge ; argv[]=/home/someone/forge internal machined }",
        ),
        (status.clone(), ""),
        (
            FcStatus {
                protocol: 1,
                registry_schema: 72,
                registry_id: String::new(),
            },
            exec_start.as_str(),
        ),
        (
            FcStatus {
                protocol: 0,
                registry_schema: 0,
                registry_id: "x".to_owned(),
            },
            exec_start.as_str(),
        ),
    ] {
        assert!(runtime_identity(&st, es).is_err());
    }
    let mut other = status.clone();
    other.registry_schema = 73;
    assert_ne!(
        runtime_identity(&status, &exec_start).expect("id1"),
        runtime_identity(&other, &exec_start).expect("id2"),
    );
}

#[test]
fn test_the_firecracker_scenarios_are_chosen_by_name() {
    let all = td_scenarios();
    let known = fc_kill_names();
    let got = choose_named("", &all, |s| s.name, &known).expect("empty");
    assert_eq!(got.len(), all.len());

    let two = choose_named("fork, checkpoint", &all, |s| s.name, &known).expect("two");
    assert_eq!(two.len(), 2);
    assert_eq!(two[0].name, "checkpoint");
    assert_eq!(two[1].name, "fork");

    let none = choose_named("start", &all, |s| s.name, &known).expect("other gate");
    assert!(none.is_empty());

    let err = choose_named("checkpoint,halt", &all, |s| s.name, &known).expect_err("halt");
    assert!(err.contains("halt"));
}

#[test]
fn test_each_firecracker_scenario_has_a_machine_no_other_shares() {
    let name_re = Regex::new(r"^[a-z0-9][a-z0-9-]{0,62}$").expect("name regex");
    let mut machines: BTreeMap<String, &'static str> = BTreeMap::new();
    machines.insert(O6_MACHINE.to_owned(), "the runtime-kill gate");
    machines.insert(TD_BROKER.to_owned(), "the broker gate");
    machines.insert(format!("{TD_BROKER}-copied"), "the broker gate's copy");

    let mut scenario_machines = Vec::new();
    for s in fc_scenarios() {
        scenario_machines.push(fc_kill_machine(s.name));
    }
    for s in td_scenarios() {
        scenario_machines.push(td_machine_for(s.name));
    }
    for m in &scenario_machines {
        assert!(!machines.contains_key(m), "{m} duplicated");
        machines.insert(m.clone(), "a scenario");
        let copied = format!("{m}-copy-999");
        assert!(m.starts_with(O6_PREFIX));
        assert!(name_re.is_match(m));
        assert!(name_re.is_match(&copied));
        for other in &scenario_machines {
            if other != m {
                assert!(!format!("{other}-copy-1").starts_with(&format!("{m}-copy-")));
            }
        }
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let mut seen_locks = std::collections::BTreeSet::new();
    for m in machines.keys() {
        let lock = machine_lock(dir.path(), m);
        assert_ne!(lock, dir.path().join(FIRECRACKER_LIVE_LOCK_NAME));
        assert!(seen_locks.insert(lock));
    }
}

#[test]
fn test_a_track_d_row_counts_only_its_own_machines_records() {
    let mine = "m1";
    let theirs = "m2";
    let machine = td_machine_for("fork");
    let mut before = TdState::default();
    before.captures.insert(
        "c-old".to_owned(),
        TdCapture {
            id: "c-old".to_owned(),
            machine_id: mine.to_owned(),
            stage: "captured".to_owned(),
            ..TdCapture::default()
        },
    );
    let mut now = TdState::default();
    for (id, mid, stage) in [
        ("c-old", mine, "retired"),
        ("c-new", mine, "captured"),
        ("c-them", theirs, "planned"),
        ("c-them2", theirs, "retired"),
    ] {
        now.captures.insert(
            id.to_owned(),
            TdCapture {
                id: id.to_owned(),
                machine_id: mid.to_owned(),
                stage: stage.to_owned(),
                ..TdCapture::default()
            },
        );
    }
    now.restores.insert(
        "r-mine".to_owned(),
        TdRecord {
            id: "r-mine".to_owned(),
            machine_id: mine.to_owned(),
            stage: "ready".to_owned(),
            ..TdRecord::default()
        },
    );
    now.restores.insert(
        "r-them".to_owned(),
        TdRecord {
            id: "r-them".to_owned(),
            machine_id: theirs.to_owned(),
            stage: "restoring".to_owned(),
            ..TdRecord::default()
        },
    );
    let clone = |capture: &str, name: &str| {
        let mut r = TdRecord {
            capture_id: capture.to_owned(),
            ..TdRecord::default()
        };
        r.machine.spec.name = name.to_owned();
        r
    };
    now.clones
        .insert("g-of-mine".to_owned(), clone("c-new", "o6-test-anything"));
    now.clones.insert(
        "g-named-mine".to_owned(),
        clone("", &format!("{machine}-copy-3")),
    );
    now.clones.insert(
        "g-them".to_owned(),
        clone(
            "c-them",
            &format!("{}-copy-1", td_machine_for("checkpoint")),
        ),
    );
    let tr = truth_for(mine, &machine, &before, &now);
    assert_eq!(tr.new_captures, ["c-new"]);
    assert_eq!(tr.retired, ["c-old"]);
    assert_eq!(tr.new_restores, ["r-mine"]);
    assert!(tr.stuck.is_empty());
    assert_eq!(tr.new_clones, ["g-named-mine", "g-of-mine"]);

    now.restores.get_mut("r-mine").expect("r-mine").stage = "restoring".to_owned();
    let tr = truth_for(mine, &machine, &before, &now);
    assert_eq!(tr.stuck, ["restore r-mine restoring"]);
}

#[test]
fn test_the_firecracker_width_fits_the_host() {
    let w = fc_width();
    let (n, _) = w.width("", 16, 59 << 30, 516 << 30).expect("fit");
    assert_eq!(n, 4);
    let (n, why) = w.width("", 16, 59 << 30, 100 << 30).expect("disk");
    assert_eq!(n, 1);
    assert!(why.contains("64 GiB kept free"));
    let (n, why) = w.width("", 16, 8 << 30, 516 << 30).expect("mem");
    assert_eq!(n, 1);
    assert!(why.contains("memory"));
    let (n, _) = w.width("1", 16, 59 << 30, 516 << 30).expect("override");
    assert_eq!(n, 1);
}

#[test]
fn test_a_fork_killed_at_every_boundary_is_keyed_apart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tested = KillPassKey {
        harness: "h".to_owned(),
        gate: "g".to_owned(),
        cli: "c".to_owned(),
        runtime: "binary sha256 r".to_owned(),
        ..KillPassKey::default()
    };
    let plan_with = |every: bool, fresh: bool| {
        KillPlan::new(
            fc_trackd_gate(),
            td_scenarios(),
            |s| s.name.to_owned(),
            |n| {
                let mut key = tested.clone();
                if n == "fork" && every {
                    key.mode = TD_FORK_EVERY.to_owned();
                }
                key
            },
            Some(dir.path()),
            fresh,
        )
    };
    let sample = plan_with(false, false);
    for p in &sample.scenarios {
        sample
            .keep_pass(
                p,
                false,
                &[KillRow {
                    scenario: p.name.clone(),
                    verdict: "pass".to_owned(),
                    ..KillRow::default()
                }],
                "",
            )
            .expect("keep_pass");
    }
    let every = plan_with(true, false);
    for p in &every.scenarios {
        assert_eq!(p.resumed.is_some(), p.name != "fork", "{}", p.why);
    }
    assert!(every.scenarios[3].why.contains("tested another mode"));
    for p in &plan_with(false, false).scenarios {
        assert!(p.resumed.is_some(), "{}", p.why);
    }
    for p in &plan_with(false, true).scenarios {
        assert!(p.resumed.is_none());
        assert!(p.why.contains("SOMEWHERE_FIRECRACKER_KILL_FRESH=1"));
    }
}

#[test]
fn test_a_firecracker_record_says_what_ran_now_and_what_was_carried_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let record_path = dir.path().join("record.md");
    let scorecard_path = dir.path().join("scorecard.jsonl");
    let mut plan = KillPlan {
        gate: fc_trackd_gate(),
        run: "20261116T230000Z".to_owned(),
        commit: "abc123".to_owned(),
        parallel: 1,
        why: "1 at once".to_owned(),
        passes: None,
        scenarios: td_scenarios()
            .into_iter()
            .map(|s| KillPlanned {
                name: s.name.to_owned(),
                scenario: s,
                key: KillPassKey::default(),
                resumed: None,
                why: String::new(),
            })
            .collect(),
        beside: Some(Box::new(|| vec!["a gate on o6-test-broker".to_owned()])),
        partial: String::new(),
    };
    let key = KillPassKey {
        scenario: "revert".to_owned(),
        harness: "a".repeat(64),
        gate: "g".to_owned(),
        cli: "c".repeat(64),
        runtime: format!(
            "binary sha256 {}, protocol 1, registry schema 72, registry r",
            "d".repeat(64)
        ),
        ..KillPassKey::default()
    };
    let earlier = KillPass {
        key,
        run: "20261116T200000Z".to_owned(),
        commit: "def456".to_owned(),
        rows: vec![KillRow {
            scenario: "revert".to_owned(),
            death: "boundary 1 of 22".to_owned(),
            verdict: "pass".to_owned(),
            ..KillRow::default()
        }],
        notes: "Other machines' launch history: 3 rows before, 3 after, 0 new or changed, none under a request ID this run made.".to_owned(),
        ..KillPass::default()
    };
    let results = vec![
        KillResult {
            started: true,
            complete: true,
            rows: vec![KillRow {
                scenario: "checkpoint".to_owned(),
                death: "boundary 1 of 8".to_owned(),
                verdict: "pass".to_owned(),
                settled_ms: 900,
                ..KillRow::default()
            }],
            notes: "Other machines' launch history: 3 rows before, 5 after, 2 new or changed, none under a request ID this run made.".to_owned(),
            ..KillResult::default()
        },
        KillResult {
            rows: earlier.rows.clone(),
            notes: earlier.notes.clone(),
            resumed: Some(earlier),
            ..KillResult::default()
        },
        KillResult {
            started: true,
            complete: true,
            rows: vec![KillRow {
                scenario: "retire".to_owned(),
                death: "boundary 1 of 16".to_owned(),
                verdict: "pass".to_owned(),
                settled_ms: 800,
                ..KillRow::default()
            }],
            ..KillResult::default()
        },
        KillResult {
            started: true,
            complete: true,
            rows: vec![KillRow {
                scenario: "fork".to_owned(),
                death: "none: the dry run".to_owned(),
                verdict: "pass".to_owned(),
                settled_ms: 700,
                ..KillRow::default()
            }],
            ..KillResult::default()
        },
    ];
    let text = plan
        .record_to(&results, None, Some(&record_path), Some(&scorecard_path))
        .expect("record");
    for want in [
        "| checkpoint | 1 | 0 | now |",
        "| revert | 1 | 0 | carried over from run 20261116T200000Z (commit def456",
        "4 kills, 0 failed: 3 run now, 1 carried over from earlier runs and not run now.",
        "Other live gates ran beside this one: a gate on o6-test-broker.",
        "revert, carried over from run 20261116T200000Z (commit def456, 0001-01-01T00:00:00Z), keyed by forged-harness aaaaaaaaaaaa; gate test binary g; forge CLI cccccccccccc; Firecracker runtime binary sha256 dddddddddddd, protocol 1, registry schema 72, registry r:",
        "| revert | boundary 1 of 22 |",
        "other live gates ran beside this one, and the limits hold for a gate alone",
        "checkpoint (run now): Other machines' launch history: 3 rows before, 5 after",
        "revert (carried over from run 20261116T200000Z): Other machines' launch history: 3 rows before, 3 after",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    let start = text.find("The kills run now:").expect("run now section");
    let end = text
        .find("The kills carried over")
        .expect("carried over section");
    assert!(!text[start..end].contains("boundary 1 of 22"));
    assert!(!scorecard_path.exists());

    plan.beside = Some(Box::new(Vec::new));
    let _ = plan
        .record_to(&results, None, Some(&record_path), Some(&scorecard_path))
        .expect("record alone");
    assert!(scorecard_path.exists());
}

fn snapshot_of(
    pid: &str,
    state: &str,
    attempt: &str,
    invocation: &str,
    launches: &[(&str, &str)],
) -> RuntimeSnapshot {
    RuntimeSnapshot {
        runtime_pid: pid.to_owned(),
        state: state.to_owned(),
        desired: state.to_owned(),
        attempt: attempt.to_owned(),
        invocation: invocation.to_owned(),
        launches: launches
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        other_units: [(OTHER_UNIT.to_owned(), "inv-other".to_owned())]
            .into_iter()
            .collect(),
    }
}

fn expect_problems(name: &str, problems: &[String], want: &str) {
    let joined = problems.join("; ");
    if want.is_empty() {
        assert!(problems.is_empty(), "{name}: unexpected {joined}");
    } else {
        assert!(joined.contains(want), "{name}: want {want:?} in {joined:?}");
    }
}

#[test]
fn test_the_runtime_kill_verdict_judges_recorded_snapshots() {
    let launched = [("l1", JUDGED_REQUEST)];
    let before = snapshot_of("4242", "running", "l1", "inv-vm", &launched);
    let good = snapshot_of("5151", "running", "l1", "inv-vm", &launched);
    expect_problems(
        "kill",
        &judge_runtime_kill(
            &before,
            &good,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "",
    );

    let mut not_dead = good.clone();
    not_dead.runtime_pid = "4242".to_owned();
    expect_problems(
        "kill, runtime alive",
        &judge_runtime_kill(
            &before,
            &not_dead,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "did not die",
    );

    let mut restarted = good.clone();
    restarted.invocation = "inv-new".to_owned();
    expect_problems(
        "kill, VM restarted",
        &judge_runtime_kill(
            &before,
            &restarted,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "invocation",
    );

    let mut lost = good.clone();
    lost.attempt.clear();
    lost.state = "stopped".to_owned();
    expect_problems(
        "kill, attempt lost",
        &judge_runtime_kill(
            &before,
            &lost,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "holds attempt",
    );

    let mut twice = good.clone();
    twice.launches.insert("l2".to_owned(), "b".repeat(32));
    expect_problems(
        "kill, second launch",
        &judge_runtime_kill(
            &before,
            &twice,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "new since the kill",
    );

    let mut other = good.clone();
    other
        .other_units
        .insert(OTHER_UNIT.to_owned(), "inv-other-new".to_owned());
    expect_problems(
        "kill, another VM restarted",
        &judge_runtime_kill(
            &before,
            &other,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "changed its invocation",
    );

    let mut gone = good;
    gone.other_units.clear();
    expect_problems(
        "kill, another VM gone",
        &judge_runtime_kill(
            &before,
            &gone,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "no longer active",
    );
}

#[test]
fn test_the_runtime_pause_verdict_judges_recorded_snapshots() {
    let before = snapshot_of("4242", "stopped", "", "", &[]);
    let good = snapshot_of("4242", "running", "l1", "inv-vm", &[("l1", JUDGED_REQUEST)]);
    expect_problems(
        "pause",
        &judge_runtime_pause(
            &before,
            &good,
            &make_op(OperationState::Succeeded, 0),
            JUDGED_REQUEST,
        ),
        "",
    );
    expect_problems(
        "pause, a restart counted",
        &judge_runtime_pause(
            &before,
            &good,
            &make_op(OperationState::Succeeded, 1),
            JUDGED_REQUEST,
        ),
        "1 restarts",
    );
    let mut twice = good.clone();
    twice
        .launches
        .insert("l2".to_owned(), format!("{JUDGED_REQUEST}x"));
    expect_problems(
        "pause, two launches",
        &judge_runtime_pause(
            &before,
            &twice,
            &make_op(OperationState::Succeeded, 0),
            JUDGED_REQUEST,
        ),
        "2 new launches",
    );
    expect_problems(
        "pause, unknown",
        &judge_runtime_pause(
            &before,
            &good,
            &make_op(OperationState::OutcomeUnknown, 0),
            JUDGED_REQUEST,
        ),
        "outcome_unknown",
    );
}

#[test]
fn test_the_vm_kill_verdict_judges_recorded_snapshots() {
    let c = "c".repeat(32);
    let before = snapshot_of("4242", "running", "l1", "inv-vm", &[("l1", &c)]);
    let killed = snapshot_of("4242", "exited", "l1", "", &[("l1", &c)]);
    let after = snapshot_of(
        "4242",
        "running",
        "l2",
        "inv-vm2",
        &[("l1", &c), ("l2", JUDGED_REQUEST)],
    );
    expect_problems(
        "vm",
        &judge_vm_kill(
            &before,
            &killed,
            &after,
            &make_op(OperationState::Succeeded, 0),
            JUDGED_REQUEST,
        ),
        "",
    );
    expect_problems(
        "vm, still running",
        &judge_vm_kill(
            &before,
            &before,
            &after,
            &make_op(OperationState::Succeeded, 0),
            JUDGED_REQUEST,
        ),
        "still observes",
    );
    let mut none = after;
    none.launches.clone_from(&before.launches);
    expect_problems(
        "vm, no new launch",
        &judge_vm_kill(
            &before,
            &killed,
            &none,
            &make_op(OperationState::Succeeded, 0),
            JUDGED_REQUEST,
        ),
        "0 new launches",
    );
}
