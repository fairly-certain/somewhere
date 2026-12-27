//! Unit tests for `updates::receipts`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_core::Composer;
use sw_kernel::{Budget, ViewRequest};

use super::*;
use crate::updates::{Fetch, LocalSource, Settings, register_with_convergence};

struct NoNetwork;

impl Fetch for NoNetwork {
    fn get<'a>(&'a self, url: &'a str) -> sw_kernel::EffectFuture<'a, Result<String, String>> {
        Box::pin(async move { Err(format!("no network in tests: {url}")) })
    }
}

fn state_dir(home: &Path) -> PathBuf {
    home.join(".local/state/somewhere")
}

fn sample_line(id: &str, timestamp: &str, rolled_back: bool) -> String {
    let mut v = json!({
        "schema_version": 1,
        "id": id,
        "timestamp": timestamp,
        "host_os": "linux",
        "host_arch": "amd64",
        "from_version": "v0.1.0",
        "to_version": "v0.2.0",
        "from_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "to_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "channel": "canary",
        "duration_ms": 1420,
        "health_gate_ms": 380,
        "rolled_back": rolled_back,
        "reason": if rolled_back { "health_gate_failed" } else { "ok" },
    });
    if rolled_back {
        v["detail"] = json!("health endpoint returned 503");
        v["rollback_ok"] = json!(true);
    }
    v.to_string()
}

#[test]
fn absent_file_emits_zero_rows() {
    let home = tempfile::tempdir().unwrap();
    assert!(read_upgrade_receipts(home.path()).is_empty());
}

#[test]
fn valid_completed_and_rolled_back_receipts_fold_with_exact_schema() {
    let home = tempfile::tempdir().unwrap();
    let dir = state_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let content = format!(
        "{}\n\n{}\n",
        sample_line("rcpt-ok-1", "2026-12-27T17:00:00Z", false),
        sample_line("rcpt/bad 2", "2026-12-27T17:05:00Z", true),
    );
    fs::write(dir.join("upgrade-receipts.jsonl"), content).unwrap();

    let rows = read_upgrade_receipts(home.path());
    assert_eq!(rows.len(), 2);

    let ok = &rows[0];
    assert_eq!(ok["key"], "upgrade_receipt:rcpt-ok-1");
    assert_eq!(ok["kind"], "upgrade_receipt");
    assert_eq!(ok["schema_version"], 1);
    assert_eq!(ok["from_version"], "v0.1.0");
    assert_eq!(ok["to_version"], "v0.2.0");
    assert_eq!(ok["channel"], "canary");
    assert_eq!(ok["duration_ms"], 1420);
    assert_eq!(ok["health_gate_ms"], 380);
    assert_eq!(ok["rolled_back"], false);
    assert_eq!(ok["reason"], "ok");
    assert_eq!(ok["host_os"], "linux");
    assert_eq!(ok["host_arch"], "amd64");
    assert_eq!(ok["timestamp"], "2026-12-27T17:00:00Z");
    assert!(ok.get("detail").is_none());
    assert!(ok.get("rollback_ok").is_none());

    let rb = &rows[1];
    assert_eq!(rb["key"], "upgrade_receipt:rcpt_bad_2");
    assert_eq!(rb["rolled_back"], true);
    assert_eq!(rb["reason"], "health_gate_failed");
    assert_eq!(rb["detail"], "health endpoint returned 503");
    assert_eq!(rb["rollback_ok"], true);
}

#[test]
fn omitted_channel_from_go_omitempty_parses_cleanly() {
    let raw = json!({
        "schema_version": 1,
        "id": "go-omitted-channel",
        "timestamp": "2026-12-27T17:00:00Z",
        "host_os": "darwin",
        "host_arch": "arm64",
        "from_version": "v0.1.0",
        "to_version": "v0.2.0",
        "from_digest": "sha256:1111",
        "to_digest": "sha256:2222",
        "duration_ms": 950,
        "health_gate_ms": 120,
        "rolled_back": false,
        "reason": "ok",
    })
    .to_string();
    let rows = parse_upgrade_receipts(&raw);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["key"], "upgrade_receipt:go-omitted-channel");
    assert_eq!(rows[0]["kind"], "upgrade_receipt");
    assert!(rows[0].get("channel").is_none());
}

#[test]
fn malformed_timestamps_emit_error_and_valid_timestamps_sort_deterministically() {
    let content = [
        sample_line("late", "2026-12-27T17:05:00Z", false),
        sample_line("bad-empty", "", false),
        sample_line("tie-first", "2026-12-27T17:02:00Z", false),
        sample_line("bad-text", "not-a-timestamp", false),
        sample_line("early-offset", "2026-12-27T19:01:00+02:00", false),
        sample_line("tie-second", "2026-12-27T17:02:00Z", false),
    ]
    .join("\n");

    let rows = parse_upgrade_receipts(&content);
    assert_eq!(rows.len(), 5);
    let keys: Vec<_> = rows.iter().map(|r| r["key"].as_str().unwrap()).collect();
    assert_eq!(
        keys,
        vec![
            "upgrade_receipt:early-offset",
            "upgrade_receipt:tie-first",
            "upgrade_receipt:tie-second",
            "upgrade_receipt:late",
            "upgrade_receipt:error",
        ]
    );
    assert_eq!(rows[4]["kind"], "upgrade_receipt_error");
    assert!(
        rows[4]["error"]
            .as_str()
            .is_some_and(|e| e.contains("2 malformed lines") && e.contains("timestamp"))
    );
}

#[test]
fn permissive_temporal_timestamps_not_valid_rfc3339_are_rejected() {
    let invalid = [
        "2024-03-10T02:05-04",
        "2024-03-10T02:05Z",
        "2024-03-10T02:05:60Z",
        "2024-03-10T02:05:00-04",
        "2024-03-10T02:05:00-0400",
        "2024-03-10T02:05:00+00:00:00",
        "2024-03-10T02:05:00Z[UTC]",
        "2024-03-10T02:05:00,123Z",
        "2024-03-10T02:05:00.Z",
        "2024-03-10 02:05:00Z",
        "2026-02-29T12:00:00Z",
        "2026-12-27T17:00:00+24:00",
        " 2026-12-27T17:00:00Z ",
    ];
    for ts in invalid {
        let rows = parse_upgrade_receipts(&sample_line("bad", ts, false));
        assert_eq!(rows.len(), 1, "expected only error row for {ts:?}");
        assert_eq!(rows[0]["key"], "upgrade_receipt:error", "for {ts:?}");
        assert_eq!(rows[0]["kind"], "upgrade_receipt_error", "for {ts:?}");
    }

    let valid = [
        ("z-upper", "2026-12-27T17:00:00Z"),
        ("z-lower", "2026-12-27t17:01:00z"),
        ("nanos", "2026-12-27T17:02:00.123456789Z"),
        ("offset", "2026-12-27T12:03:00.5-05:00"),
    ];
    let text = valid
        .iter()
        .map(|(id, ts)| sample_line(id, ts, false))
        .collect::<Vec<_>>()
        .join("\n");
    let rows = parse_upgrade_receipts(&text);
    assert_eq!(rows.len(), valid.len());
    assert!(rows.iter().all(|r| r["kind"] == "upgrade_receipt"));
}

#[test]
fn empty_receipt_id_falls_back_deterministically() {
    let line = sample_line("   ", "2026-12-27T17:00:00Z", false);
    let first = parse_upgrade_receipts(&line);
    let second = parse_upgrade_receipts(&line);
    assert_eq!(first, second);
    let key = first[0]["key"].as_str().unwrap();
    assert!(key.starts_with("upgrade_receipt:"));
    assert!(key.len() > "upgrade_receipt:".len());
}

#[test]
fn caps_folded_receipts_to_most_recent_twenty_valid_entries() {
    let home = tempfile::tempdir().unwrap();
    let dir = state_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let mut lines = Vec::new();
    for i in 0..25 {
        let ts = format!("2026-12-27T17:{i:02}:00Z");
        lines.push(sample_line(&format!("r-{i:02}"), &ts, false));
    }
    fs::write(dir.join("upgrade-receipts.jsonl"), lines.join("\n")).unwrap();

    let rows = read_upgrade_receipts(home.path());
    assert_eq!(rows.len(), 20);
    assert_eq!(rows[0]["key"], "upgrade_receipt:r-05");
    assert_eq!(rows[19]["key"], "upgrade_receipt:r-24");
}

#[cfg(unix)]
#[test]
fn symlink_and_escape_paths_emit_error_row() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.jsonl");
    fs::write(&secret, sample_line("ext", "2026-12-27T17:00:00Z", false)).unwrap();

    let dir = state_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("upgrade-receipts.jsonl");
    std::os::unix::fs::symlink(&secret, &target).unwrap();

    let rows = read_upgrade_receipts(home.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["key"], "upgrade_receipt:error");
    assert_eq!(rows[0]["kind"], "upgrade_receipt_error");
    assert!(
        rows[0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("symlink"))
    );

    let escaped = home.path().join("../outside/upgrade-receipts.jsonl");
    let rows = read_upgrade_receipts_at(home.path(), &escaped);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["key"], "upgrade_receipt:error");
    assert_eq!(rows[0]["kind"], "upgrade_receipt_error");
}

#[test]
fn corrupt_json_line_and_wrong_schema_version_emit_bounded_error_row() {
    let home = tempfile::tempdir().unwrap();
    let dir = state_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let mut wrong_schema =
        serde_json::from_str::<Value>(&sample_line("bad-ver", "2026-12-27T17:01:00Z", false))
            .unwrap();
    wrong_schema["schema_version"] = json!(2);
    let content = format!(
        "{}\n{{not json\n{}\n",
        sample_line("good-1", "2026-12-27T17:00:00Z", false),
        wrong_schema,
    );
    fs::write(dir.join("upgrade-receipts.jsonl"), content).unwrap();

    let rows = read_upgrade_receipts(home.path());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["key"], "upgrade_receipt:good-1");
    assert_eq!(rows[1]["key"], "upgrade_receipt:error");
    assert_eq!(rows[1]["kind"], "upgrade_receipt_error");
    assert!(
        rows[1]["error"]
            .as_str()
            .is_some_and(|e| e.contains("2 malformed lines"))
    );
}

#[test]
fn oversized_file_emits_error_row() {
    let home = tempfile::tempdir().unwrap();
    let dir = state_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    let big = vec![b'a'; MAX_RECEIPTS_FILE_BYTES + 1];
    fs::write(dir.join("upgrade-receipts.jsonl"), big).unwrap();

    let rows = read_upgrade_receipts(home.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["key"], "upgrade_receipt:error");
    assert_eq!(rows[0]["kind"], "upgrade_receipt_error");
    assert!(
        rows[0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("exceeds"))
    );
}

#[tokio::test]
async fn updates_check_folds_upgrade_receipts_into_updates_view() {
    let home = tempfile::tempdir().unwrap();
    let share = home.path().join(".local/share/somewhere");
    let state = state_dir(home.path());
    fs::create_dir_all(&share).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::write(
        share.join("release-manifest.json"),
        r#"{"schema_version":2,"version":"v0.2.0","channel":"canary"}"#,
    )
    .unwrap();
    fs::write(
        state.join("upgrade-receipts.jsonl"),
        sample_line("rcpt-view-1", "2026-12-27T17:00:00Z", false),
    )
    .unwrap();

    let now: Timestamp = "2026-12-27T17:10:00Z".parse().unwrap();
    let clock = Arc::new(ManualClock::new(now));
    let mut composer = Composer::new();
    register_with_convergence(
        &mut composer,
        Settings {
            channel: super::super::version::Channel::Canary,
            current_version: "v0.2.0".into(),
            daemon_api: sw_contract::CONTRACT_VERSION,
            interval: None,
            follow: false,
        },
        Arc::new(LocalSource::under(home.path(), None, Arc::new(NoNetwork))),
        home.path(),
        clock.clone(),
        Arc::new(crate::updates::QuarantineStore::new()),
        Arc::new(crate::convergence::DefaultConvergenceExecutor::default()),
        Arc::new(crate::convergence::ConvergenceState::new()),
    )
    .expect("register");
    let composition = composer.compose(1).expect("compose");
    let yaml = "version: 1\nlayer: user\nstatements:\n  - id: allow-test\n    when:\n      principal: [\"*@*\", \"dmn_*\"]\n      action: \"*\"\n    effect: allow\n    reason: \"allow test\"\n";
    let policy = sw_kernel::policy::Policy {
        layers: vec![
            sw_kernel::policy::Layer::shipped("test").unwrap(),
            sw_kernel::policy::Layer::parse("user", yaml).unwrap(),
        ],
        ceilings: std::collections::BTreeMap::new(),
        saved: sw_kernel::policy::Saved::new(
            "approvals",
            vec![sw_kernel::policy::SavedPattern {
                scope: sw_kernel::policy::LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .unwrap(),
        evaluator: sw_kernel::FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .unwrap(),
    };
    let started = sw_core::driver::open(
        &composition,
        sw_core::Open {
            path: &home.path().join("swd.db"),
            policy,
            kernel: sw_kernel::KernelConfig::default(),
            ids: Box::new(sw_kernel::RngIds::seeded(7)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: sw_core::DriverConfig::default(),
        },
    )
    .expect("open daemon");
    let daemon = started.daemon.clone();
    let principal = sw_kernel::Principal::Person("tester@example.test".into());
    let intent = sw_kernel::Intent {
        principal: principal.clone(),
        delegation: None,
        parent: None,
        key: sw_kernel::IntentKey::new("check-receipts").unwrap(),
        capability: sw_kernel::CapabilityName::new(crate::updates::CHECK).unwrap(),
        arguments: json!({}),
        expires: None,
        preconditions: Vec::new(),
        context: sw_kernel::ContextId::default(),
    };
    daemon.submit(intent).await.expect("submit check");
    let mut changes = daemon.feed().changes();
    let mut settled = false;
    for _ in 0..100 {
        changes.borrow_and_update();
        let page = daemon
            .view(ViewRequest {
                view: crate::updates::VIEW.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: Some(principal.clone()),
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
            .expect("view");
        if page
            .rows
            .iter()
            .any(|r| r.get("key").and_then(Value::as_str) == Some("upgrade_receipt:rcpt-view-1"))
        {
            let row = page
                .rows
                .iter()
                .find(|r| {
                    r.get("key").and_then(Value::as_str) == Some("upgrade_receipt:rcpt-view-1")
                })
                .unwrap();
            assert_eq!(row["current"]["kind"], "upgrade_receipt");
            assert_eq!(row["current"]["to_version"], "v0.2.0");
            assert_eq!(row["current"]["rolled_back"], false);
            settled = true;
            break;
        }
        if changes.changed().await.is_err() {
            break;
        }
    }
    assert!(
        settled,
        "upgrade_receipt:rcpt-view-1 not folded into updates View"
    );
}
