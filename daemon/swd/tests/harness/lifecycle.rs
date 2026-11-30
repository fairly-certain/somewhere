//! The harness's own lifecycle: a start is ready when the daemon says so and both sockets
//! answer, a stop is the daemon's own give-way, a dropped daemon is killed, two run at once,
//! every wait is bounded, and on Linux a daemon dies with a killed test.

use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use serde_json::json;
use sw_harness::{Config, FAKE_INSTANCE};

use crate::daemon::{self, Daemon};

/// The text of a caught panic.
fn message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}

#[test]
fn a_started_daemon_answers_on_its_socket_once_it_says_it_is_ready() {
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    assert!(daemon.stderr().contains(swd::harness::READY));
    let (id, epoch) = daemon.client().daemon().unwrap();
    assert!(id.starts_with("dmn_"), "the daemon row's key is {id}");
    assert_eq!(epoch, 1);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&daemon.home.socket)
            .unwrap()
            .permissions(),
    ) & 0o777;
    assert_eq!(mode, 0o600, "the socket is the user's alone");
    assert!(
        daemon.home.socket.starts_with("/tmp"),
        "a home's sockets are under /tmp whatever TMPDIR says"
    );
}

#[test]
fn a_stop_is_the_daemons_own_give_way_and_removes_the_socket_it_bound() {
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let status = daemon.stop();
    assert!(status.success(), "{status}:\n{}", daemon.stderr());
    assert!(
        !daemon.home.socket.exists(),
        "the socket was left behind:\n{}",
        daemon.stderr()
    );
    let log = std::fs::read_to_string(&daemon.home.log).unwrap();
    assert!(log.contains("daemon.signal: giving way"), "{log}");
}

/// A SIGTERM that comes once the daemon answers, while its signal watcher has not yet run,
/// is still its give-way (F196): the world holds the watcher's start until the control
/// socket releases it, after the signal.
#[test]
fn a_stop_while_the_signal_watcher_has_not_run_is_still_the_give_way() {
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE).world(r#"{"hold_signals":true}"#));
    let pid = daemon.pid();
    assert!(daemon::signal(pid, "TERM", false), "kill -TERM {pid}");
    // The daemon that died of the signal answers no release; the status below says so.
    let _ = daemon.control().post("/signals/release", &json!({}));
    let status = daemon.wait_within(daemon::BOUND, "exit after SIGTERM");
    assert!(status.success(), "{status}:\n{}", daemon.stderr());
    assert!(
        !daemon.home.socket.exists(),
        "the socket was left behind:\n{}",
        daemon.stderr()
    );
    let log = std::fs::read_to_string(&daemon.home.log).unwrap();
    assert!(log.contains("daemon.signal: giving way"), "{log}");
    // The store the give-way left opens at its next epoch.
    daemon.restart();
    let (_, epoch) = daemon.client().daemon().unwrap();
    assert_eq!(epoch, 2, "{}", daemon.stderr());
}

/// The signals `pid` has handlers for, as `/proc` shows them: SIGTERM is the mask 0x4000.
fn caught_signals(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("SigCgt:").map(|v| v.trim().to_owned()))
        })
        .unwrap_or_else(|| "unread".into())
}

/// F196's evidence, run by hand: many daemons at once, each stopped by SIGTERM the moment it
/// first answers, each stop a give-way. `SOMEWHERE_F196_STARTS` daemons over
/// `SOMEWHERE_F196_THREADS` threads; the row names how many died of the signal instead.
#[test]
#[ignore = "F196's evidence under load: SOMEWHERE_F196_STARTS=500 cargo test -- --ignored"]
fn a_daemon_stopped_the_moment_it_answers_gives_way_every_time() {
    let count = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let starts = count("SOMEWHERE_F196_STARTS", 100);
    let threads = count("SOMEWHERE_F196_THREADS", 16).max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failures = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < starts {
                    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE));
                    let caught = caught_signals(daemon.pid());
                    let status = daemon.stop_at_once();
                    let log = std::fs::read_to_string(&daemon.home.log).unwrap_or_default();
                    if !status.success()
                        || daemon.home.socket.exists()
                        || !log.contains("daemon.signal: giving way")
                    {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("{status}, SigCgt {caught} as it was sent"));
                    }
                }
            });
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(
        failures.is_empty(),
        "{} of {starts} stops were no give-way: {failures:?}",
        failures.len()
    );
}

#[test]
fn a_dropped_daemon_is_killed_and_a_panicking_test_drops_it_too() {
    let socket;
    let pid;
    {
        let daemon = Daemon::start(Config::new(FAKE_INSTANCE));
        socket = daemon.home.socket.clone();
        pid = daemon.pid();
        let panicked = catch_unwind(AssertUnwindSafe(move || {
            let _held = daemon;
            panic!("a failing row");
        }));
        assert!(panicked.is_err());
    }
    assert!(!socket.exists(), "the home outlived its daemon");
    assert!(
        !daemon::signal(pid, "0", false),
        "process {pid} outlived its daemon"
    );
}

#[test]
fn two_daemons_run_at_once_each_over_its_own_home() {
    let first = Daemon::start(Config::new(FAKE_INSTANCE));
    let second = Daemon::start(Config::new(FAKE_INSTANCE));
    assert_ne!(first.home.root, second.home.root);
    let (a, _) = first.client().daemon().unwrap();
    let (b, _) = second.client().daemon().unwrap();
    assert_ne!(a, b, "two homes, two daemons");
}

/// A wait for an exit that never comes fails at its bound, naming what did not happen, and
/// kills the daemon rather than hanging the run.
#[test]
fn a_wait_for_a_daemon_that_never_exits_fails_at_its_bound_and_kills_it() {
    let mut daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    let pid = daemon.pid();
    let failed = catch_unwind(AssertUnwindSafe(|| {
        daemon.wait_within(Duration::from_secs(1), "exit after nothing asked it to")
    }));
    let text = message(failed.expect_err("the wait ended").as_ref());
    assert!(
        text.contains("did not exit after nothing asked it to within 1s"),
        "{text}"
    );
    assert!(
        !daemon::signal(pid, "0", false),
        "process {pid} outlived its wait"
    );
}

/// An Operation that never settles, a wake waiting on the person's approval, fails the
/// wait for it at the bound, naming the Operation and its last entry.
#[test]
fn a_wait_for_an_operation_that_never_settles_fails_at_its_bound_naming_it() {
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE).approvals(""));
    let core = daemon.home.core().unwrap();
    let asked = core
        .submit(
            sw_names::MACHINE_START_V1.into(),
            json!({ "machine": "fake/int-9313" }).to_string(),
            Some("wake-asked".into()),
        )
        .unwrap();
    let id = asked.operation.expect("an accepted Operation").id;
    let failed = daemon::settled(&daemon.home, &id, Duration::from_secs(2))
        .expect_err("a wake waiting on an approval settled");
    assert!(
        failed.contains(&format!("{id} did not settle within 2s; its last entry: ")),
        "{failed}"
    );
    assert!(!failed.ends_with("its last entry: none"), "{failed}");
}

/// The helper the next test runs in a process of its own: it starts a daemon, prints its
/// pid and home, and waits for its standard input to end, which the killed test never ends.
#[test]
#[ignore = "run by a_daemon_dies_with_the_test_that_started_it_even_under_kill_9"]
fn a_test_that_starts_a_daemon_and_waits() {
    if std::env::var_os("SOMEWHERE_HARNESS_ORPHAN").is_none() {
        return;
    }
    let daemon = Daemon::start(Config::new(FAKE_INSTANCE));
    // The parent reads this line, so it goes to standard output, the pipe it holds.
    let _ = writeln!(
        std::io::stdout().lock(),
        "orphan {} {}",
        daemon.pid(),
        daemon.home.root.display()
    );
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

/// A test process killed by SIGKILL runs no Drop; the kernel's parent-death signal still
/// ends its daemon (Linux only).
#[cfg(target_os = "linux")]
#[test]
fn a_daemon_dies_with_the_test_that_started_it_even_under_kill_9() {
    let (pid, root) = daemon::kill_a_test_that_started_a_daemon(
        "lifecycle::a_test_that_starts_a_daemon_and_waits",
    );
    let ended = daemon::ends_within(pid, daemon::BOUND);
    daemon::remove_home(&root);
    assert!(
        ended,
        "the daemon {pid} outlived the test killed by SIGKILL"
    );
}
