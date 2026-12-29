//! Doctor and status integration tests against a mock Unix-socket daemon.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use sw_client_cli_core::output::Format;

use crate::core_commands;
use crate::tests::{run_cmd, test_paths};

#[test]
fn doctor_and_status_emit_structured_output_and_handle_conflicts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = test_paths(dir.path(), "missing.sock");

    // doctor reports SW_DAEMON_NOT_INSTALLED and emits JSON report.
    let (res, out, _) = run_cmd(
        core_commands(),
        &["sw", "doctor"],
        paths.clone(),
        Format::Json,
        None,
    );
    let err = res.expect_err("missing socket");
    assert_eq!(err.code, "SW_DAEMON_NOT_INSTALLED");
    let doc: Value = serde_json::from_str(&out).expect("json report");
    assert_eq!(doc["daemon_reachable"], false);

    // status --all-contexts conflicts with explicit --context.
    let mut conflict_paths = paths.clone();
    conflict_paths.explicit_context = Some("work".to_owned());
    let (res, _, _) = run_cmd(
        core_commands(),
        &["sw", "status", "--all-contexts"],
        conflict_paths,
        Format::Json,
        None,
    );
    assert_eq!(res.expect_err("conflict").code, "SW_CONTEXT_CONFLICT");

    // status against mock Unix socket server.
    let sock_paths = test_paths(dir.path(), "sw.sock");
    let listener = UnixListener::bind(&sock_paths.socket).expect("bind");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("");
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let t = line.trim_end_matches(['\r', '\n']);
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut discard = vec![0u8; content_len];
                let _ = reader.read_exact(&mut discard);
            }
            let body = if target.starts_with("/v1/daemon") {
                json!({
                    "id": "dmn_1",
                    "epoch": 1,
                    "contract": sw_client_cli_core::error::CONTRACT_VERSION.trim_start_matches('v').parse::<u32>().unwrap_or(9),
                    "build": "swd test-9",
                    "api_min": 1,
                    "api_max": 99
                })
            } else if target.contains("/views/machines") {
                json!({
                    "contract_version": 9,
                    "view": "machines",
                    "cursor": "dmn_1:1:1",
                    "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                    "arguments": {},
                    "budget": {"bytes": 16384},
                    "contradictions": [],
                    "coverage": [],
                    "rows": [{"machine": "docker/demo", "provider_instance": "docker", "observed": "running"}],
                    "omissions": {"rows": 0}
                })
            } else if target.contains("/views/providers") {
                json!({
                    "contract_version": 9,
                    "view": "providers",
                    "cursor": "dmn_1:1:1",
                    "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                    "arguments": {},
                    "budget": {"bytes": 16384},
                    "contradictions": [],
                    "coverage": [],
                    "rows": [{"instance": "docker", "kind": "docker", "health": "ok", "economics": {"billing_model": "local_free"}}],
                    "omissions": {"rows": 0}
                })
            } else {
                json!({
                    "contract_version": 9,
                    "view": "other",
                    "cursor": "dmn_1:1:1",
                    "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                    "arguments": {},
                    "budget": {"bytes": 16384},
                    "contradictions": [],
                    "coverage": [],
                    "rows": [],
                    "omissions": {"rows": 0}
                })
            };
            let text = body.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let (res, out, _) = run_cmd(
        core_commands(),
        &["sw", "status"],
        sock_paths.clone(),
        Format::Json,
        None,
    );
    stop.store(true, Ordering::Release);
    let _ = std::os::unix::net::UnixStream::connect(&sock_paths.socket);
    let _ = server.join();
    assert!(res.is_ok(), "status failed: {res:?}");
    let report: Value = serde_json::from_str(&out).expect("status json");
    assert_eq!(report["workspaces"][0]["machine"], "docker/demo");
    assert_eq!(report["burn_rate_usd_per_hour"], 0.0);
}
