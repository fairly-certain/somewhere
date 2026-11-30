//! A provider bundle's process that ends while a call is in flight, through the real daemon
//! (F195). `sw-kind-filed` is installed beside the configuration and its instance
//! configured in forge.yaml, so `forged-harness` starts it as a boxed process. The rule of
//! the session's wait is `forge-bundle`'s (`remote.rs`); the module host's restart is
//! `forge-extensions`'s (`modules.rs`, `supervise`). This row proves that they meet in the
//! shipped composition.

use serde_json::json;
use sw_harness::Config;

use crate::daemon::{self, BOUND, Daemon};

/// A filed instance, `filed`, whose machines are the files in `engine`.
fn filed(engine: &std::path::Path) -> String {
    format!(
        "instances:\n  - id: filed\n    kind: filed\n    configuration:\n      dir: {}\n",
        engine.display()
    )
}

/// `machine.start.v1` of `filed/kill-1`, whose first start kills the bundle's process with
/// SIGKILL after the machine's file is written and before the start answers. The kernel
/// reads the outcome unknown and looks the attempt up; the lookup waits for a newer process;
/// the module host records the exit and starts the bundle again within the epoch, by the
/// restart keyed by the dead process's start, not by the epoch's provider start, which the
/// kernel answers as a repeat; and the new process answers the lookup from the file. The
/// start settles succeeded well inside the lookup's whole wait, `LOOKUP_WAIT`: a host that
/// started nothing would leave the lookup to wait it out and fail.
#[test]
fn a_bundle_process_killed_mid_start_is_started_again_and_answers_the_lookup() {
    let mut engine = std::path::PathBuf::new();
    let daemon = Daemon::start_with(|home| {
        engine = daemon::install_filed(home, &["kill-1"]);
        Config::new(filed(&engine))
    });
    let client = daemon.client();
    // The instance is healthy in the providers View once the bundle's process serves its
    // first read; each event of the View is the daemon's signal to read it again.
    let cursor = client.get("/v1/views/providers").expect("the View").json["cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let mut rows = serde_json::Value::Null;
    let served = daemon::follow(
        &daemon.home,
        &format!("/v1/events?view=providers&after={cursor}"),
        "the providers View",
        BOUND,
        |_| {
            rows = client.get("/v1/views/providers").expect("the View").json["rows"].clone();
            rows.as_array()
                .is_some_and(|r| r.iter().any(|row| row["current"]["health"] == "ok"))
        },
    );
    assert!(
        served.is_ok(),
        "the bundle never served: {served:?}\n{rows}\n{}",
        daemon.stderr()
    );
    let core = daemon.home.core().expect("the client core");
    let submitted = core
        .submit(
            sw_names::MACHINE_START_V1.into(),
            json!({"machine": "filed/kill-1"}).to_string(),
            Some("start-kill-1".into()),
        )
        .unwrap_or_else(|e| panic!("the start: {e:?}"));
    let operation = submitted.operation.expect("an accepted Operation").id;
    // A third of the lookup's wait bounds the whole start: the restart and the lookup take
    // well under a second on an idle host.
    let bound = sw_bundle::remote::LOOKUP_WAIT / 3;
    let mut receipt = serde_json::Value::Null;
    let settled = daemon::follow(
        &daemon.home,
        &format!("/v1/operations/{operation}/events"),
        &operation,
        bound,
        |entry| {
            if entry["kind"] == "receipt" {
                receipt = entry.clone();
            }
            entry["kind"] == "settled"
        },
    );
    assert!(
        settled.is_ok(),
        "{settled:?}\nthe start: {}\n{}",
        client
            .get(&format!("/v1/operations/{operation}"))
            .map(|a| a.text)
            .unwrap_or_default(),
        daemon.stderr()
    );
    assert_eq!(
        daemon::filed_note(&engine, "killed").as_deref(),
        Some(""),
        "the bundle's process was never killed mid-start"
    );
    let state = client
        .get(&format!("/v1/operations/{operation}"))
        .expect("the start")
        .json["state"]
        .clone();
    assert_eq!(state, "succeeded", "{}", daemon.stderr());
    // A receipt with a disposition is a lookup's answer: the attempt's outcome, read from the
    // machine's file by the process started after the kill.
    assert_eq!(receipt["disposition"], "completed", "{receipt}");
    let starts = daemon::filed_note(&engine, "starts").unwrap_or_default();
    assert_eq!(
        starts.lines().count(),
        2,
        "the bundle's process started once before the kill and once after it: {starts:?}"
    );
    assert!(
        daemon::filed_note(&engine, "kill-1").is_some_and(|t| t.starts_with("running ")),
        "the machine's file names the start that ran"
    );
}
