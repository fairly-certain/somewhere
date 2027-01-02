//! Unit tests for `DaemonClient` covering skew warnings, views, raw HTTP, intent submission,
//! F205 output hydration, and SSE follow interaction/cancel handling.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_core::fake::FakeDaemon;
use sw_client_core::fixture::{FixtureSamples, FixtureSetup};
use sw_client_core::{DaemonInfo, HostClock, OperationRecord, Refusal, SystemClock};

use super::*;
use crate::context::{CliIo, DaemonPaths};
use crate::error::EXIT_INTERACTION_REQUIRED;

fn test_paths(dir: &std::path::Path, sock_name: &str) -> DaemonPaths {
    let state_dir = dir.join("state");
    DaemonPaths {
        socket: dir.join(sock_name),
        store: state_dir.join("client.sqlite"),
        intents: state_dir.join("intents"),
        state_dir,
        context_name: "default".to_owned(),
        explicit_context: None,
    }
}

fn repo_root() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
        .to_string_lossy()
        .into_owned()
}

fn fake_setup() -> FixtureSetup {
    FixtureSetup {
        clock_ms: SystemClock.now_ms(),
        daemon_id: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R1".to_owned(),
        epoch: 1,
        build: "swd test-1".to_owned(),
        samples: FixtureSamples {
            daemon: "contract/samples/kernel-view-daemon.json".to_owned(),
            registry: "contract/samples/kernel-view-registry.json".to_owned(),
            machines: "contract/samples/kernel-view-machines.json".to_owned(),
            operation: "contract/samples/kernel-operation-start-accepted.json".to_owned(),
            journal: "contract/samples/kernel-journal-start-machine.json".to_owned(),
        },
        client: "sw-cli".to_owned(),
        receipt_ttl_ms: 7 * 24 * 3600 * 1000,
    }
}

fn sample_op(id: &str, state: &str, result: Value) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract/samples/kernel-operation-start-settled.json");
    let raw = std::fs::read_to_string(path).expect("read sample");
    let mut op: Value = serde_json::from_str(&raw).expect("parse sample");
    op["id"] = json!(id);
    op["state"] = json!(state);
    op["result"] = result;
    op
}

fn write_http_json(stream: &mut std::os::unix::net::UnixStream, status: u16, body: &Value) {
    let text = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    stream.write_all(resp.as_bytes()).expect("write response");
    stream.flush().expect("flush");
}

fn read_http_target(
    stream: &mut std::os::unix::net::UnixStream,
) -> (String, String, Vec<(String, String)>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut req_line = String::new();
    reader.read_line(&mut req_line).expect("read req line");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read hdr");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    if content_len > 0 {
        let mut discard = vec![0u8; content_len];
        let _ = reader.read_exact(&mut discard);
    }
    (method, target, headers)
}

#[test]
fn version_skew_warning_emits_at_most_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client = DaemonClient::open(&test_paths(dir.path(), "sw.sock")).expect("open");
    let ahead = DaemonInfo {
        id: "dmn_test".to_owned(),
        epoch: Some(1),
        contract: sw_contract::CONTRACT_VERSION,
        build: Some("swd test".to_owned()),
        api_min: Some(sw_contract::CONTRACT_VERSION),
        api_max: Some(sw_contract::CONTRACT_VERSION + 1),
        negotiated_ms: 0,
    };
    let mut err1 = Vec::new();
    let mut err2 = Vec::new();
    client.warn_version_skew_once(&ahead, &mut err1);
    client.warn_version_skew_once(&ahead, &mut err2);
    assert!(!err1.is_empty());
    assert!(err2.is_empty());
}

#[test]
fn error_mapping_preserves_codes_hints_and_operation_ids() {
    let refusal = Refusal {
        status: 503,
        code: "authority-unavailable".to_owned(),
        reason: Some("SW_OUTCOME_UNKNOWN".to_owned()),
        message: "lost track".to_owned(),
        hint: None,
        body: json!({
            "error": {
                "code": "authority-unavailable",
                "reason": "SW_OUTCOME_UNKNOWN",
                "message": "lost track",
                "when_busy": {"operation": "op_01JBQ8K3N2Z5X7Y9W1V385T7R9"}
            }
        })
        .to_string(),
    };
    let cli = refusal_to_cli(&refusal, None);
    assert_eq!(cli.code, "SW_OUTCOME_UNKNOWN");
    assert_eq!(
        cli.operation.as_deref(),
        Some("op_01JBQ8K3N2Z5X7Y9W1V385T7R9")
    );
    assert!(cli.retryable);
    assert_eq!(
        cli.next_command.as_deref(),
        Some("sw operation follow op_01JBQ8K3N2Z5X7Y9W1V385T7R9")
    );
    assert!(cli.hint.is_some());

    let bad_key = is_valid_intent_key("-nope");
    assert!(!bad_key);
    assert!(is_valid_intent_key(&new_intent_key()));
}

#[test]
fn refusal_and_operation_failure_deduplicate_code_prefixes() {
    let refusal_prefixed = Refusal {
        status: 500,
        code: "provider-failed".to_owned(),
        reason: Some("SW_PROVIDER_FAILED".to_owned()),
        message: "SW_PROVIDER_FAILED: boat returned 502".to_owned(),
        hint: None,
        body: String::new(),
    };
    let cli = refusal_to_cli(&refusal_prefixed, None);
    assert_eq!(cli.message, "boat returned 502");
    assert_eq!(cli.to_string(), "SW_PROVIDER_FAILED: boat returned 502");

    let refusal_paren = Refusal {
        status: 500,
        code: "provider-failed".to_owned(),
        reason: Some("SW_PROVIDER_FAILED".to_owned()),
        message: "SW_PROVIDER_FAILED (transient): boat returned 502".to_owned(),
        hint: None,
        body: String::new(),
    };
    let cli_paren = refusal_to_cli(&refusal_paren, None);
    assert_eq!(
        cli_paren.to_string(),
        "SW_PROVIDER_FAILED (transient): boat returned 502"
    );

    let refusal_plain = Refusal {
        status: 500,
        code: "provider-failed".to_owned(),
        reason: Some("SW_PROVIDER_FAILED".to_owned()),
        message: "boat returned 502".to_owned(),
        hint: None,
        body: String::new(),
    };
    let cli_plain = refusal_to_cli(&refusal_plain, None);
    assert_eq!(cli_plain.message, "boat returned 502");
    assert_eq!(
        cli_plain.to_string(),
        "SW_PROVIDER_FAILED: boat returned 502"
    );

    let op = OperationRecord {
        id: "op_01JBQ8K3N2Z5X7Y9W1V385T7R1".to_owned(),
        state: "failed".to_owned(),
        cursor: None,
        capability: Some("machine.start.v1".to_owned()),
        authority: None,
        epoch: None,
        cancel_requested: false,
        terminal: true,
        body: json!({
            "result": {
                "error": {
                    "code": "provider-failed",
                    "reason": "SW_PROVIDER_FAILED",
                    "message": "SW_PROVIDER_FAILED: start failed"
                }
            }
        })
        .to_string(),
    };
    let op_err = operation_failure_error(&op);
    assert_eq!(op_err.message, "start failed");
    assert_eq!(
        op_err.to_string(),
        "SW_PROVIDER_FAILED: start failed (operation op_01JBQ8K3N2Z5X7Y9W1V385T7R1)"
    );
}

#[test]
fn hydrated_operation_uses_conservative_core_hydrator_and_preserves_partial_pointers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut paths = test_paths(dir.path(), "sw.sock");
    paths.context_name = "work".to_owned();
    let listener = UnixListener::bind(&paths.socket).expect("bind");

    let op_id = "op_01JBQ8K3N2Z5X7Y9W1V385T7R5";
    let server = std::thread::spawn(move || {
        // Call 1: complete evidence -> hydrated and output_artifact removed.
        let (mut s1, _) = listener.accept().expect("accept 1");
        let (_, t1, h1) = read_http_target(&mut s1);
        assert!(t1.contains("hydrate_max_bytes=4194304"));
        assert!(
            h1.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-sw-context") && v == "work")
        );
        write_http_json(
            &mut s1,
            200,
            &sample_op(
                op_id,
                "succeeded",
                json!({"summary": "done", "output_artifact": "ev_test_1"}),
            ),
        );

        let (mut s2, _) = listener.accept().expect("accept 2");
        let _ = read_http_target(&mut s2);
        write_http_json(
            &mut s2,
            200,
            &json!({
                "contract_version": sw_contract::CONTRACT_VERSION,
                "view": "evidence",
                "cursor": "dmn_1:1:5",
                "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                "arguments": {},
                "budget": {"bytes": 16384},
                "contradictions": [],
                "coverage": [{"source": "evidence", "complete": true}],
                "rows": [{"selector": "/stdout", "value": "hydrated-ok"}],
                "omissions": {"rows": 0}
            }),
        );

        // Call 2: partial/incomplete evidence -> must preserve output_artifact with NO second fallback call.
        let (mut s3, _) = listener.accept().expect("accept 3");
        let _ = read_http_target(&mut s3);
        write_http_json(
            &mut s3,
            200,
            &sample_op(
                op_id,
                "succeeded",
                json!({"summary": "partial", "output_artifact": "ev_partial_1"}),
            ),
        );

        let (mut s4, _) = listener.accept().expect("accept 4");
        let _ = read_http_target(&mut s4);
        write_http_json(
            &mut s4,
            200,
            &json!({
                "contract_version": sw_contract::CONTRACT_VERSION,
                "view": "evidence",
                "cursor": "dmn_1:1:6",
                "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                "arguments": {},
                "budget": {"bytes": 16384},
                "contradictions": [],
                "coverage": [{"source": "evidence", "complete": false}],
                "rows": [{"selector": "/stdout", "value": "truncated"}],
                "omissions": {"bytes": 4096, "truncated": true}
            }),
        );

        // Narrowed selector read inside sw-client-core's hydrator fails -> stops conservatively.
        let (mut s4b, _) = listener.accept().expect("accept 4b");
        let (_, t4b, _) = read_http_target(&mut s4b);
        assert!(t4b.contains("selector=%2Fstdout"), "unexpected {t4b}");
        write_http_json(
            &mut s4b,
            404,
            &json!({"code": "failed", "reason": "SW_EVIDENCE_UNKNOWN", "message": "miss"}),
        );

        // Call 3: GET /v1/authority (raw_get / observe_json) — verifies no extra evidence fetch occurred.
        let (mut s5, _) = listener.accept().expect("accept 5");
        let (m5, t5, h5) = read_http_target(&mut s5);
        assert_eq!(m5, "GET");
        assert_eq!(t5, "/v1/authority");
        assert!(
            h5.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-sw-context") && v == "work")
        );
        write_http_json(&mut s5, 200, &json!({"daemon": "dmn_1"}));
    });

    let client = DaemonClient::open(&paths).expect("open");
    let hydrated = client.hydrated_operation(op_id).expect("hydrated");
    let doc: Value = serde_json::from_str(&hydrated.body).expect("json");
    assert_eq!(doc["result"]["stdout"], "hydrated-ok");
    assert!(doc["result"].get("output_artifact").is_none());

    let partial = client.hydrated_operation(op_id).expect("partial");
    let partial_doc: Value = serde_json::from_str(&partial.body).expect("partial json");
    assert_eq!(partial_doc["result"]["output_artifact"], "ev_partial_1");
    assert!(partial_doc["result"].get("stdout").is_none());

    let auth = client.observe_json("/v1/authority").expect("observe");
    assert_eq!(auth["daemon"], "dmn_1");
    server.join().expect("server");
}

#[test]
fn follow_operation_returns_interaction_required_in_non_interactive_mode() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = test_paths(dir.path(), "sw.sock");
    let clock: Arc<dyn HostClock> = Arc::new(SystemClock);
    let fake = FakeDaemon::start(
        paths.socket.to_string_lossy().into_owned(),
        repo_root(),
        fake_setup(),
        clock,
    )
    .expect("start fake");

    let client = DaemonClient::open(&paths).expect("open");
    let sub = client
        .submit_intent(
            sw_names::MACHINE_STOP_V1,
            r#"{"machine":"apple/int-1"}"#,
            Some("test-wait-key-1"),
            None,
        )
        .expect("submit");
    assert_eq!(sub.outcome, Outcome::Accepted);
    let op_id = sub.operation.expect("op").id;

    fake.raise(
        op_id.clone(),
        json!({
            "answer_key": "attempt-1",
            "capability": sw_names::MACHINE_STOP_V1,
            "on_expiry": "deny",
            "interaction": {
                "attempt": "attempt-1",
                "kind": "code_entry",
                "place": "app",
                "purpose": "Confirm stopping machine",
                "request": "req-1",
                "secret_path": "none",
                "subject": "apple/int-1"
            }
        })
        .to_string(),
    )
    .expect("raise");

    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io = CliIo::new(&mut stdin, &mut stdout, &mut stderr);
    let cancel = AtomicBool::new(false);
    let opts = FollowOptions {
        non_interactive: true,
        quiet: true,
        timeout: Some(Duration::from_secs(2)),
        poll_interval_ms: 20,
    };

    let err = client
        .follow_operation(&op_id, opts, &mut io, &cancel)
        .expect_err("expected interaction required");
    assert_eq!(err.status, EXIT_INTERACTION_REQUIRED, "got err: {err:?}");
    assert_eq!(err.code, "SW_INTERACTION_REQUIRED");
    assert_eq!(err.operation.as_deref(), Some(op_id.as_str()));

    fake.finish(
        op_id.clone(),
        "succeeded".to_owned(),
        json!({"summary": "stopped"}).to_string(),
    )
    .expect("finish");

    let settled = client
        .follow_operation(&op_id, FollowOptions::default(), &mut io, &cancel)
        .expect("settled");
    assert_eq!(settled.state, "succeeded");
    assert!(settled.terminal);

    // Ensure view_all_pages works cleanly against the fake daemon.
    let machines = client
        .view_all_pages("machines", &HashMap::new())
        .expect("machines view");
    assert_eq!(machines.name, "machines");

    fake.stop();
}

#[test]
fn extract_interaction_prompt_reads_attempt_and_kind() {
    let op = OperationRecord {
        id: "op_1".to_owned(),
        state: "waiting".to_owned(),
        cursor: None,
        capability: Some(sw_names::MACHINE_STOP_V1.to_owned()),
        authority: None,
        epoch: None,
        cancel_requested: false,
        terminal: false,
        body: json!({
            "waiting": {
                "subjects": [{"subject": "attempt:op_1/att-9", "satisfied": false}]
            },
            "interaction": {
                "kind": "code_entry",
                "purpose": "Enter MFA code",
                "secret_path": "code"
            }
        })
        .to_string(),
    };
    let prompt = extract_interaction_prompt(&op).expect("prompt");
    assert_eq!(prompt.attempt, "att-9");
    assert_eq!(prompt.kind, "code_entry");
    assert_eq!(prompt.purpose, "Enter MFA code");
    assert!(prompt.secret);
}

#[test]
fn open_probe_and_view_all_pages_do_not_create_sqlite_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = test_paths(dir.path(), "sw.sock");
    let clock: Arc<dyn HostClock> = Arc::new(SystemClock);
    let fake = FakeDaemon::start(
        paths.socket.to_string_lossy().into_owned(),
        repo_root(),
        fake_setup(),
        clock,
    )
    .expect("start fake");

    let client = DaemonClient::open(&paths).expect("open");
    assert!(
        !paths.store.exists(),
        "DaemonClient::open must not create client.sqlite"
    );

    let info = client.probe().expect("probe");
    assert!(!info.id.is_empty());
    assert!(!paths.store.exists(), "probe must not create client.sqlite");

    let machines = client
        .view_all_pages("machines", &HashMap::new())
        .expect("machines view");
    assert_eq!(machines.name, "machines");
    assert!(!machines.cached);
    assert!(
        !paths.store.exists(),
        "view_all_pages must not create client.sqlite"
    );

    fake.stop();

    // Invalid context is rejected eagerly without touching disk.
    let mut bad_paths = test_paths(dir.path(), "bad.sock");
    bad_paths.context_name = "INVALID CONTEXT!".to_owned();
    let err = DaemonClient::open(&bad_paths).expect_err("invalid context");
    assert_eq!(err.code, "SW_ARGUMENTS_INVALID");
    assert!(!bad_paths.store.exists());

    // Empty View name and reserved argument keys are rejected without touching disk.
    let err = client
        .view_with("", HashMap::new(), None, None, None)
        .expect_err("empty view name");
    assert_eq!(err.code, "SW_ARGUMENTS_INVALID");
    for reserved in ["", "cursor", "rows", "bytes"] {
        let err = client
            .view_with(
                "machines",
                HashMap::from([(reserved.to_owned(), "1".to_owned())]),
                None,
                None,
                None,
            )
            .expect_err("reserved arg");
        assert_eq!(err.code, "SW_ARGUMENTS_INVALID");
    }
    assert!(!paths.store.exists());
}

#[test]
fn view_returns_unavailable_without_serving_stale_sqlite_cache() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = test_paths(dir.path(), "sw.sock");
    let clock: Arc<dyn HostClock> = Arc::new(SystemClock);
    let fake = FakeDaemon::start(
        paths.socket.to_string_lossy().into_owned(),
        repo_root(),
        fake_setup(),
        clock,
    )
    .expect("start fake");

    // Seed an existing client.sqlite cache row, then stop the daemon.
    let seed_client = DaemonClient::open(&paths).expect("open seed");
    let live = seed_client
        .core()
        .expect("core")
        .view("machines".to_owned(), None, None, None)
        .expect("live view");
    assert!(!live.cached);
    assert!(paths.store.exists());
    drop(seed_client);
    fake.stop();

    // CLI view reads fail fast as unreachable rather than serving unrefreshed offline cache data
    // or issuing a second live dial with a longer timeout.
    let offline_client = DaemonClient::open(&paths)
        .expect("open offline")
        .with_timeout(Duration::from_millis(200));
    let err = offline_client
        .view("machines", None, None, None)
        .expect_err("unreachable daemon must fail");
    assert!(
        matches!(
            err.code.as_ref(),
            "SW_DAEMON_UNAVAILABLE" | "SW_DAEMON_NOT_INSTALLED"
        ),
        "unexpected error: {err:?}"
    );
}
