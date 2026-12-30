use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use jiff::{SignedDuration, Timestamp};

use crate::awake::awake;
use crate::judge::{judge, launchd_rows, passed, unread, woke};
use crate::launchd::{LAUNCHD_LABEL, parse_disabled, parse_print, plist_socket};
use crate::log::parse_log;
use crate::report::{away_for, instructions, table};
use crate::run_cli;
use crate::sha256::sha256_digest;
use crate::types::{
    Agent, COMPACT_CAPABILITY, Case, Entry, Identity, Launchd, Load, LogLine, Observation, Read,
    Row, Snapshot, Step, Verdict, WAIT_CAPABILITY, new_wait_key,
};

const MAC_SOCKET: &str = "/Users/person/.local/state/somewhere/sw-api.sock";
const MAC_LOG: &str = "/Users/person/.local/state/somewhere/swd.log";

fn sample(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../daemon/swd/testdata/launchd")
        .join(name);
    fs::read_to_string(path).expect("read launchd fixture")
}

fn fixture_obs(name: &str) -> Observation {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../internal/drill/testdata")
        .join(name);
    let data = fs::read(path).expect("read drill fixture");
    serde_json::from_slice(&data).expect("parse drill fixture")
}

fn installed() -> Launchd {
    let mut l = parse_print(&sample("print.txt"));
    l.installed = true;
    l.socket = plist_socket(&sample("dev.fairlycertain.somewhere.swd.plist"));
    l
}

fn find_row<'a>(rows: &'a [Row], prefix: &str) -> &'a Row {
    rows.iter()
        .find(|r| r.check.starts_with(prefix))
        .unwrap_or_else(|| panic!("no row {prefix:?} in:\n{}", table(rows)))
}

#[test]
fn launchctl_output_reads_as_a_mac_prints_it() {
    let l = parse_print(&sample("print.txt"));
    assert_eq!(l.agent, Agent::Running);
    assert_eq!(l.state, "running");
    assert_eq!(l.runs, 2);
    assert_eq!(l.pid, 6072);
    assert_eq!(l.immediate_reason, "ipc (socket)");

    let disabled = sample("print-disabled.txt");
    assert!(!parse_disabled(&disabled, LAUNCHD_LABEL));
    assert!(parse_disabled(&disabled, "org.example.agent"));
    assert!(!parse_disabled(&disabled, "com.example.helper"));

    let listed = disabled.replacen(
        "\t}\n",
        &format!("\t\t\"{LAUNCHD_LABEL}\" => disabled\n\t}}\n"),
        1,
    );
    assert!(parse_disabled(&listed, LAUNCHD_LABEL));

    let waiting =
        parse_print(&sample("print.txt").replacen("state = running", "state = not running", 1));
    assert_eq!(waiting.agent, Agent::Loaded);
}

#[test]
fn the_agent_is_this_daemons_job_only_when_it_serves_its_socket_and_log() {
    let l = installed();
    assert_eq!(l.socket, MAC_SOCKET);
    assert_eq!(l.log, MAC_LOG);
    assert!(Launchd::serves(Some(&l), MAC_SOCKET, MAC_LOG).is_ok());

    let harness = Launchd {
        agent: l.agent,
        state: l.state.clone(),
        runs: l.runs,
        pid: l.pid,
        immediate_reason: l.immediate_reason.clone(),
        log: l.log.clone(),
        ..Launchd::default()
    };
    let obs = Observation {
        before: dummy_snapshot(Case::Logout),
        after: Snapshot {
            socket: "/tmp/fg123/.local/state/somewhere/sw-api.sock".to_owned(),
            daemon: Identity {
                log: "/tmp/fg123/.local/state/somewhere/swd.log".to_owned(),
                ..Identity::default()
            },
            launchd: Some(harness.clone()),
            readiness: vec![Step {
                step: "service boundary".to_owned(),
                holds: false,
                detail:
                    "The launchd agent is not installed: No such file or directory (os error 2)."
                        .to_owned(),
                checked_at: String::new(),
            }],
            ..dummy_snapshot(Case::Logout)
        },
        journal: Vec::new(),
        log: Vec::new(),
        unconnected: Some(harness),
        journal_gap: String::new(),
    };
    let rows = launchd_rows(&obs);
    assert_eq!(rows.len(), 3);
    for r in &rows {
        assert_eq!(r.verdict, Verdict::NotJudged);
        assert!(r.detail.contains("this daemon is not the service's job"));
    }

    let other = installed();
    assert!(
        Launchd::serves(
            Some(&other),
            "/tmp/fg123/.local/state/somewhere/sw-api.sock",
            MAC_LOG
        )
        .is_err()
    );
    assert!(Launchd::serves(Some(&other), MAC_SOCKET, "/tmp/fg123/swd.log").is_err());
    assert_eq!(
        Launchd::serves(None, MAC_SOCKET, MAC_LOG),
        Err("no launchd on this host".to_owned())
    );
}

#[test]
fn readiness_is_judged_against_launchd() {
    let mut l = installed();
    let mut obs = Observation {
        before: dummy_snapshot(Case::Logout),
        after: Snapshot {
            socket: MAC_SOCKET.to_owned(),
            daemon: Identity {
                log: MAC_LOG.to_owned(),
                ..Identity::default()
            },
            launchd: Some(l.clone()),
            readiness: vec![Step {
                step: "service boundary".to_owned(),
                holds: true,
                detail: "The launchd agent starts forged at login and runs it until logout."
                    .to_owned(),
                checked_at: String::new(),
            }],
            ..dummy_snapshot(Case::Logout)
        },
        journal: Vec::new(),
        log: Vec::new(),
        unconnected: Some(l.clone()),
        journal_gap: String::new(),
    };
    let rows = launchd_rows(&obs);
    assert!(passed(&rows));
    assert_eq!(rows.len(), 3);

    let mut loaded = installed();
    loaded.agent = Agent::Loaded;
    obs.unconnected = Some(loaded);
    assert!(!passed(&launchd_rows(&obs)));

    obs.unconnected = Some(l.clone());
    obs.after.readiness[0].holds = false;
    assert!(!passed(&launchd_rows(&obs)));

    l.disabled = true;
    obs.after.launchd = Some(l);
    obs.after.readiness[0].holds = true;
    assert!(!passed(&launchd_rows(&obs)));
}

#[test]
fn the_daemons_log_lines_read_as_events() {
    let log = parse_log(
        "2026-11-11T10:00:01.2Z  INFO forge_core::driver: daemon.woke: the wall clock ran ahead of the process; due wakes fire once and effect timeouts move by the span seconds=3600\n\
         2026-11-11T10:00:01.3Z  INFO forge_core::driver: daemon.overdue: the wakes that fell due fire once wakes=9 latest_seconds=3582\n\
         unrelated line\n",
    );
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].event, "daemon.woke");
    assert_eq!(
        log[0].fields.get("seconds").map(String::as_str),
        Some("3600")
    );
    assert_eq!(
        log[1].fields.get("latest_seconds").map(String::as_str),
        Some("3582")
    );
    assert_eq!(woke(&log), Some(SignedDuration::from_secs(3600)));
}

#[test]
fn the_cases_and_how_long_to_stay_away() {
    for name in ["sleep", "logout", "restart"] {
        Case::parse(name).expect("valid case");
    }
    assert!(Case::parse("reboot").is_err());

    let now: Timestamp = "2026-11-11T09:00:00Z".parse().expect("ts");
    let next = now
        .checked_add(SignedDuration::from_secs(300))
        .expect("add");
    let mut s = Snapshot {
        case: Case::Sleep,
        daemon_now: now,
        reads: vec![Read {
            mine: true,
            interval_seconds: 300,
            next_at: Some(next),
            ..Read::default()
        }],
        ..dummy_snapshot(Case::Sleep)
    };
    assert_eq!(away_for(&s), SignedDuration::from_secs(600));

    s.reads[0].next_at = Some(
        now.checked_add(SignedDuration::from_secs(900))
            .expect("add"),
    );
    assert_eq!(away_for(&s), SignedDuration::from_secs(17 * 60));

    assert!(instructions(&dummy_snapshot(Case::Logout)).contains("login to logout"));
    assert_eq!(
        new_wait_key(
            Case::Sleep,
            "2026-11-12T01:54:56.992992Z".parse().expect("ts")
        ),
        "service-boundary-drill-sleep-20261112T015456.992Z"
    );
}

fn dummy_snapshot(case: Case) -> Snapshot {
    let ts: Timestamp = "2026-11-12T01:00:00Z".parse().expect("ts");
    Snapshot {
        case,
        taken: ts,
        awake_ns: 0,
        daemon_now: ts,
        daemon: Identity::default(),
        socket: String::new(),
        wait_key: String::new(),
        cursor: String::new(),
        load: Load::default(),
        reads: Vec::new(),
        pending: Vec::new(),
        readiness: Vec::new(),
        launchd: None,
        log_offset: 0,
    }
}

fn napped(late_by_secs: f64, took_secs: f64, runs_after: i64) -> Observation {
    let t0: Timestamp = "2026-11-12T01:00:00Z".parse().expect("ts");
    let at = |s: f64| {
        t0.checked_add(SignedDuration::from_nanos((s * 1_000_000_000.0) as i64))
            .expect("add")
    };
    let read = Read {
        id: "op_r".to_owned(),
        key: "schedule-x".to_owned(),
        state: "waiting".to_owned(),
        interval_seconds: 60,
        next_at: Some(at(30.0)),
        runs: 10,
        ..Read::default()
    };
    let mut after_read = read.clone();
    after_read.runs = runs_after;
    let begins = 200.3 + late_by_secs;
    let second = begins + took_secs;
    let entry = |seq: i64, kind: &str, intent: &str, s: f64| Entry {
        epoch: 3,
        seq,
        kind: kind.to_owned(),
        intent: intent.to_owned(),
        operation: "op_r".to_owned(),
        at: at(s),
        state: String::new(),
    };
    let woke_line = |s: f64, seconds: &str| {
        let mut fields = BTreeMap::new();
        fields.insert("seconds".to_owned(), seconds.to_owned());
        LogLine {
            at: Some(at(s)),
            text: String::new(),
            event: "daemon.woke".to_owned(),
            fields,
        }
    };
    let id = Identity {
        id: "dmn_A".to_owned(),
        epoch: 3,
        ..Identity::default()
    };
    Observation {
        before: Snapshot {
            case: Case::Sleep,
            taken: t0,
            awake_ns: 0,
            daemon_now: t0,
            daemon: id.clone(),
            reads: vec![read],
            ..dummy_snapshot(Case::Sleep)
        },
        after: Snapshot {
            case: Case::Sleep,
            taken: at(second + 30.0),
            awake_ns: ((second + 30.0 - 140.0) * 1_000_000_000.0) as i64,
            daemon_now: at(second + 30.0),
            daemon: id,
            reads: vec![after_read],
            ..dummy_snapshot(Case::Sleep)
        },
        journal: vec![
            entry(1, "effect_begun", "", 80.2),
            entry(2, "result", "", 80.2),
            entry(3, "admitted", "next-read", 140.2),
            entry(4, "effect_begun", "", begins),
            entry(5, "result", "", second),
            entry(6, "admitted", "next-read", second + 60.0),
        ],
        log: vec![woke_line(80.0, "60"), woke_line(200.0, "80")],
        unconnected: None,
        journal_gap: String::new(),
    }
}

#[test]
fn sleep_in_several_naps_is_judged_nap_by_nap() {
    let rows = judge(&napped(0.0, 0.0, 12));
    for check in [
        "daemon.woke logged the sleep",
        "the host slept as long",
        "the reads' journals were read whole",
        "ran once on return: schedule-x",
        "a read fell due while away",
    ] {
        let r = find_row(&rows, check);
        assert_eq!(
            r.verdict,
            Verdict::Pass,
            "{check}: {} {}\n{}",
            r.verdict,
            r.detail,
            table(&rows)
        );
    }
    assert!(
        find_row(&rows, "daemon.woke logged the sleep")
            .detail
            .contains("2m20s asleep in 2 naps")
    );
    assert!(
        find_row(&rows, "ran once on return: schedule-x")
            .detail
            .contains("due in 2 of 2 naps")
    );
}

#[test]
fn read_late_after_one_nap_fails_and_names_the_nap() {
    let rows = judge(&napped(120.0, 0.0, 12));
    let r = find_row(&rows, "ran once on return: schedule-x");
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.detail.contains("nap 2 of 2"));
    assert!(r.detail.contains("one interval late"));
}

#[test]
fn compacted_journal_is_not_judged() {
    let rows = judge(&napped(0.0, 0.0, 31));
    let r = find_row(&rows, "the reads' journals were read whole");
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.detail.contains("schedule-x holds 2 of 21 runs"));
    assert_eq!(
        find_row(&rows, "ran once on return").verdict,
        Verdict::NotJudged
    );
}

#[test]
fn slow_effect_that_began_on_return_is_on_time() {
    let rows = judge(&napped(0.0, 45.0, 12));
    assert_eq!(
        find_row(&rows, "ran once on return: schedule-x").verdict,
        Verdict::Pass
    );
}

#[test]
fn run_on_return_is_not_taken_for_one_during_the_nap() {
    let mut obs = napped(0.0, 0.0, 12);
    let wake_at = obs.log[0].at.expect("wake at");
    for e in &mut obs.journal {
        if e.seq <= 2 {
            e.at = wake_at
                .checked_sub(SignedDuration::from_millis(2))
                .expect("sub");
        }
    }
    let rows = judge(&obs);
    assert_eq!(
        find_row(&rows, "ran once on return: schedule-x").verdict,
        Verdict::Pass
    );
}

#[test]
fn after_a_stop_only_a_later_compaction_breaks_the_journal() {
    let t0: Timestamp = "2026-11-12T09:00:00Z".parse().expect("ts");
    let to = t0
        .checked_add(SignedDuration::from_secs(12 * 60))
        .expect("add");
    let away = crate::types::Away {
        from: t0,
        to,
        span: SignedDuration::from_secs(12 * 60),
        found: true,
        why: String::new(),
    };
    let beat = Read {
        id: "op_h".to_owned(),
        key: "heartbeat".to_owned(),
        interval_seconds: 15,
        runs: 100,
        ..Read::default()
    };
    let compaction = Read {
        id: "op_c".to_owned(),
        key: "compaction".to_owned(),
        capability: COMPACT_CAPABILITY.to_owned(),
        interval_seconds: 600,
        runs: 9,
        ..Read::default()
    };
    let mut beat_after = beat.clone();
    beat_after.runs = 112;
    let mut obs = Observation {
        before: Snapshot {
            case: Case::Logout,
            reads: vec![beat, compaction.clone()],
            ..dummy_snapshot(Case::Logout)
        },
        after: Snapshot {
            case: Case::Logout,
            reads: vec![beat_after, compaction],
            ..dummy_snapshot(Case::Logout)
        },
        journal: vec![
            Entry {
                epoch: 0,
                seq: 1,
                kind: "result".to_owned(),
                intent: String::new(),
                operation: "op_c".to_owned(),
                at: to.checked_add(SignedDuration::from_secs(1)).expect("add"),
                state: String::new(),
            },
            Entry {
                epoch: 0,
                seq: 2,
                kind: "result".to_owned(),
                intent: String::new(),
                operation: "op_h".to_owned(),
                at: to.checked_add(SignedDuration::from_secs(1)).expect("add"),
                state: String::new(),
            },
        ],
        log: Vec::new(),
        unconnected: None,
        journal_gap: String::new(),
    };
    assert!(unread(&obs, &away).is_empty());

    obs.journal.push(Entry {
        epoch: 0,
        seq: 3,
        kind: "result".to_owned(),
        intent: String::new(),
        operation: "op_c".to_owned(),
        at: to.checked_add(SignedDuration::from_secs(240)).expect("add"),
        state: String::new(),
    });
    let missing = unread(&obs, &away);
    assert_eq!(missing.len(), 1);
    assert!(missing[0].contains("4m0s after the return"));
}

#[test]
fn run_a_trigger_made_is_not_a_second_run_of_the_wake() {
    let mut obs = napped(0.0, 0.0, 13);
    let at = obs.journal[obs.journal.len() - 2]
        .at
        .checked_add(SignedDuration::from_secs(4))
        .expect("add");
    let more = |seq: i64, kind: &str, intent: &str, ts: Timestamp| Entry {
        epoch: 3,
        seq,
        kind: kind.to_owned(),
        intent: intent.to_owned(),
        operation: "op_r".to_owned(),
        at: ts,
        state: String::new(),
    };
    obs.journal.push(more(7, "admitted", "trigger", at));
    obs.journal.push(more(8, "effect_begun", "", at));
    obs.journal.push(more(9, "result", "", at));
    obs.journal.push(more(
        10,
        "admitted",
        "next-read",
        at.checked_add(SignedDuration::from_secs(60)).expect("add"),
    ));

    let rows = judge(&obs);
    assert_eq!(
        find_row(&rows, "ran once on return: schedule-x").verdict,
        Verdict::Pass
    );

    let idx = obs.journal.len() - 4;
    obs.journal[idx].intent = "event".to_owned();
    let rows = judge(&obs);
    let r = find_row(&rows, "ran once on return: schedule-x");
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.detail.contains("ran 2 times"));
}

#[test]
fn macs_three_live_cases_judge_as_passes() {
    for name in [
        "mac-sleep-2026-11-12.json",
        "mac-logout-2026-11-12.json",
        "mac-restart-2026-11-12.json",
    ] {
        let obs = fixture_obs(name);
        let rows = judge(&obs);
        assert!(passed(&rows), "{name}:\n{}", table(&rows));
        let due = rows
            .iter()
            .filter(|r| r.check.starts_with("ran once on return: ") && r.verdict == Verdict::Pass)
            .count();
        assert!(
            due >= 6,
            "{name}: only {due} reads judged:\n{}",
            table(&rows)
        );
    }
}

#[test]
fn cli_judge_subcommand_matches_exit_code_and_output() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../internal/drill/testdata/mac-sleep-2026-11-12.json");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        &["judge".to_owned(), fixture.display().to_string()],
        &mut out,
        &mut err,
    )
    .expect("run_cli");
    assert_eq!(code, 0);
    let stdout = String::from_utf8(out).expect("utf8");
    assert!(stdout.contains("Verdict: pass."));
    assert!(err.is_empty());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(&["onlyone".to_owned()], &mut out, &mut err).expect("usage");
    assert_eq!(code, 2);
}

#[test]
fn helpers_awake_and_digest_and_capability_names() {
    let _ = awake();
    assert_eq!(WAIT_CAPABILITY, "readiness.check.daemon.v1");
    assert_eq!(COMPACT_CAPABILITY, "kernel.log.compact.v1");
    assert_eq!(
        sha256_digest(b"{}"),
        "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    );
}

#[test]
fn entry_deserializes_sse_frame_without_epoch_or_seq() {
    let raw = r#"{"kind":"result","operation":"op_123","at":"2026-11-11T09:00:00Z"}"#;
    let entry: Entry = serde_json::from_str(raw).expect("decode SSE entry");
    assert_eq!(entry.epoch, 0);
    assert_eq!(entry.seq, 0);
    assert_eq!(entry.kind, "result");
    assert_eq!(entry.operation, "op_123");
}
