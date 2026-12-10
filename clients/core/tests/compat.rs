//! Golden N-1 / N / N+1 wire compatibility and version-skew tests for `forge-client-core`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: fixture tests read golden files from contract/compat and use local Unix sockets"
)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_client_core::core::{ViewPage, decode, operation_record};
use sw_client_core::http::Response;
use sw_client_core::session::{Session, parse_daemon, refusal};
use sw_client_core::{
    CoreError, DaemonInfo, SkewDirection, UpdateChannel, UpdateState, UpdatesSnapshot,
    assess_version_skew, assess_version_skew_for,
};
use sw_contract::{CONTRACT_VERSION, ErrorResponse, Health, View};

fn compat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/compat")
}

#[derive(Debug, Deserialize)]
struct CompatIndex {
    schema_version: u32,
    current_contract_version: u32,
    fixtures: Vec<CompatEntry>,
}

#[derive(Debug, Deserialize)]
struct CompatEntry {
    file: String,
    tier: String,
    schema: String,
}

fn read_index() -> CompatIndex {
    let path = compat_dir().join("index.json");
    let text = std::fs::read_to_string(&path).expect("read compat index.json");
    serde_json::from_str(&text).expect("parse compat index.json")
}

fn read_fixture(file: &str) -> String {
    let path = compat_dir().join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Converts a View JSON fixture whose rows follow the kernel `{ "current": ... }` envelope
/// into a `ViewPage` whose `rows` hold the `current` objects expected by `UpdatesSnapshot`.
fn updates_view_page(text: &str) -> ViewPage {
    let view: View = decode("View", text.as_bytes()).expect("decode updates View");
    let unwrapped_rows: Vec<Value> = view
        .rows
        .iter()
        .filter_map(|row| row.get("current").cloned())
        .collect();
    let body = json!({
        "view": view.view,
        "rows": unwrapped_rows,
    })
    .to_string();
    ViewPage {
        name: view.view,
        body,
        cursor: Some(view.cursor.into()),
        fold: Some(view.fold.into()),
        continuation: view.omissions.continuation.map(String::from),
        cached: false,
        age_ms: 0,
    }
}

#[test]
fn golden_compat_fixtures_decode_leniently_across_n_minus_1_n_and_n_plus_1() {
    let index = read_index();
    assert_eq!(index.schema_version, 1);
    assert_eq!(index.current_contract_version, CONTRACT_VERSION);

    let mut view_count = 0usize;
    let mut updates_count = 0usize;
    let mut op_count = 0usize;
    let mut err_count = 0usize;
    let mut health_count = 0usize;

    for entry in &index.fixtures {
        assert!(
            matches!(entry.tier.as_str(), "n_minus_1" | "n" | "n_plus_1"),
            "unexpected tier {}",
            entry.tier
        );
        let text = read_fixture(&entry.file);
        match entry.schema.as_str() {
            "View" => {
                let view: View = decode("View", text.as_bytes())
                    .unwrap_or_else(|e| panic!("{} decode as View: {e}", entry.file));
                assert_eq!(*view.contract_version, i64::from(CONTRACT_VERSION));
                view_count += 1;

                if entry.file.contains("-view-updates") {
                    let page = updates_view_page(&text);
                    let snap = UpdatesSnapshot::from_view_page(&page)
                        .unwrap_or_else(|e| panic!("{} UpdatesSnapshot: {e}", entry.file));
                    let host = snap.host.expect("updates fixture has host row");
                    assert_eq!(host.key, "host");
                    assert_eq!(snap.clients.len(), 1);
                    if entry.file != "v8-view-updates.json" {
                        // v9 (N) and v10 (N+1) carry the multi-platform desktop catalog entry.
                        let desktop = &host.clients["somewhere-desktop"];
                        assert_eq!(desktop.rollout_percent, Some(50));
                        assert!(desktop.targets.len() >= 6, "{:?}", desktop.targets.keys());
                        let linux = desktop.download("linux-x64").expect("linux-x64 target");
                        assert!(linux.signature_url.is_some());
                        let arm = desktop.download("linux-arm64").expect("linux-arm64 target");
                        assert!(
                            arm.signature_url.is_some_and(|u| u.ends_with(".sig")),
                            "linux-arm64-sig names the signature"
                        );
                        assert!(desktop.download("macos-arm64-dmg").is_some());
                        assert!(desktop.download("windows-x64").is_some());
                        assert_eq!(host.clients["mac-app"].targets.len(), 0);
                    } else {
                        assert!(!host.clients.contains_key("somewhere-desktop"));
                    }
                    if entry.file == "v10-view-updates-extra.json" {
                        assert_eq!(host.channel, UpdateChannel::Unknown("nightly".into()));
                        assert_eq!(host.state, UpdateState::Unknown("paused_v9".into()));
                        assert_eq!(snap.ignored_rows, 1, "future_widget row skipped leniently");
                    } else {
                        assert_eq!(snap.ignored_rows, 0);
                    }
                    updates_count += 1;
                }
            }
            "Operation" => {
                let rec = operation_record(text)
                    .unwrap_or_else(|e| panic!("{} decode as Operation: {e}", entry.file));
                assert!(rec.terminal);
                assert!(rec.id.starts_with("op_"));
                op_count += 1;
            }
            "ErrorResponse" => {
                let parsed: ErrorResponse = decode("ErrorResponse", text.as_bytes())
                    .unwrap_or_else(|e| panic!("{} decode as ErrorResponse: {e}", entry.file));
                let err = refusal(&Response {
                    status: 409,
                    headers: Vec::new(),
                    body: text.into_bytes(),
                });
                match err {
                    CoreError::Refused {
                        status,
                        code,
                        reason,
                        hint,
                        ..
                    } => {
                        assert_eq!(status, 409);
                        assert_eq!(code, parsed.error.code.to_string());
                        assert_eq!(reason, parsed.error.reason);
                        assert_eq!(hint, parsed.error.hint);
                    }
                    other => panic!("expected CoreError::Refused, got {other:?}"),
                }
                err_count += 1;
            }
            "Health" => {
                let health: Health = decode("Health", text.as_bytes())
                    .unwrap_or_else(|e| panic!("{} decode as Health: {e}", entry.file));
                assert!(health.ok);
                health_count += 1;
            }
            "BundleManifest" => {
                // BundleManifest is decoded by daemon/extensions, not client-core.
            }
            other => panic!("unexpected schema {other} in {}", entry.file),
        }
    }

    assert!(view_count >= 11);
    assert_eq!(updates_count, 3);
    assert_eq!(op_count, 2);
    assert_eq!(err_count, 2);
    assert_eq!(health_count, 2);
}

#[test]
fn daemon_ahead_fixture_negotiates_non_blockingly_and_reports_skew() {
    let body = read_fixture("v10-view-daemon-ahead.json");
    let info = parse_daemon(body.as_bytes(), 1_764_104_400_000)
        .expect("v10-view-daemon-ahead parses non-blockingly");
    assert_eq!(info.api_min, Some(9));
    assert_eq!(info.api_max, Some(10));
    assert_eq!(info.build.as_deref(), Some("forge 2026.12.0"));

    let skew = assess_version_skew(&info);
    assert_eq!(skew.direction, SkewDirection::DaemonAhead);
    assert_eq!(skew.client_min, CONTRACT_VERSION);
    assert_eq!(skew.client_max, CONTRACT_VERSION);
    assert_eq!(skew.daemon_min, Some(9));
    assert_eq!(skew.daemon_max, Some(10));
    assert_eq!(skew.sync_command, Some("sw admin update"));
    assert!(skew.detail.contains("sw admin update"));

    // Also verify Session::negotiate succeeds over a socket serving v10-view-daemon-ahead.json.
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let response_body = body;
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut req_buf = [0u8; 1024];
        let _ = stream.read(&mut req_buf);
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream.write_all(reply.as_bytes()).expect("write response");
    });

    let session = Session::new(sock, Duration::from_secs(2));
    let negotiated = session
        .negotiate(1_764_104_400_000)
        .expect("Session::negotiate succeeds for daemon ahead");
    assert_eq!(negotiated.api_max, Some(10));
    handle.join().expect("server thread");
}

#[test]
fn version_skew_and_lenient_decoding_edge_and_failure_modes() {
    // Edge 1: DaemonBehind when client supports a newer range overlapping daemon's range.
    let behind_info = DaemonInfo {
        id: "dmn_00000000000000000000000001".into(),
        epoch: Some(1),
        contract: CONTRACT_VERSION,
        build: Some("forge 2026.10.0".into()),
        api_min: Some(8),
        api_max: Some(9),
        negotiated_ms: 0,
    };
    let behind = assess_version_skew_for(9, 10, &behind_info);
    assert_eq!(behind.direction, SkewDirection::DaemonBehind);
    assert_eq!(behind.sync_command, Some("sw admin update"));

    // Edge 2: Disjoint Incompatible range is rejected by parse_daemon and reported Incompatible.
    let mut disjoint_view: Value =
        serde_json::from_str(&read_fixture("v9-view-daemon.json")).expect("parse v9 daemon");
    disjoint_view["rows"][0]["current"]["api"] = json!({"min": 10, "max": 11});
    let err = parse_daemon(disjoint_view.to_string().as_bytes(), 0)
        .expect_err("disjoint daemon api range must fail negotiation");
    assert!(matches!(
        err,
        CoreError::ContractUnsupported { ref offered, supported } if offered == "10..11" && supported == CONTRACT_VERSION
    ));
    let incompatible_info = DaemonInfo {
        api_min: Some(10),
        api_max: Some(11),
        ..behind_info
    };
    let incompatible = assess_version_skew(&incompatible_info);
    assert_eq!(incompatible.direction, SkewDirection::Incompatible);
    assert_eq!(incompatible.sync_command, Some("sw admin update"));

    // Edge 3: Malformed / unknown rows in UpdatesSnapshot::from_view_page are skipped safely.
    let page = ViewPage {
        name: "updates".into(),
        cursor: Some("dmn_1:1:1".into()),
        fold: Some("sha256:0000".into()),
        continuation: None,
        cached: false,
        age_ms: 0,
        body: json!({
            "view": "updates",
            "rows": [
                {"kind": "release", "key": "host", "channel": "stable", "state": "up_to_date"},
                {"kind": "release", "key": "bad", "clients": "not-a-map-or-null", "pinned_operations": 42},
                {"kind": "future_row_v9", "data": {"x": 1}},
                12345
            ]
        })
        .to_string(),
    };
    let snap = UpdatesSnapshot::from_view_page(&page).expect("malformed rows skipped safely");
    assert_eq!(snap.host.as_ref().map(|h| h.key.as_str()), Some("host"));
    assert_eq!(snap.ignored_rows, 3);
}
