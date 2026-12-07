#![allow(
    clippy::disallowed_methods,
    reason = "tests: local Unix socket server thread is joined before the test returns"
)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_client_core::http::{ALL_CONTEXTS_HEADER, CONTEXT_HEADER};
use sw_client_core::{Core, CoreError, default_config};
use sw_digest::{Schema, digest};

#[derive(Debug, Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

fn read_http_request(stream: &std::os::unix::net::UnixStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream.try_clone().expect("clone unix stream"));
    let mut first = String::new();
    reader.read_line(&mut first).expect("read request line");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header line");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_bytes).expect("read body bytes");
    }
    CapturedRequest {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    }
}

fn send_json(stream: &mut std::os::unix::net::UnixStream, status: u16, body: &Value) {
    let raw = body.to_string();
    let reason = if status == 202 { "Accepted" } else { "OK" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{raw}",
        raw.len()
    );
    stream.write_all(resp.as_bytes()).expect("write response");
    stream.flush().expect("flush response");
}

#[test]
fn propagates_context_and_all_contexts_headers_without_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("sw.sock");
    let store = dir.path().join("store.sqlite");
    let listener = UnixListener::bind(&sock).unwrap();

    let schema_obj = json!({
        "type": "object",
        "properties": { "machine": { "type": "string" } },
        "required": ["machine"]
    });
    let schema_digest = digest::<Schema>(&schema_obj.to_string())
        .unwrap()
        .to_string();
    let sample_op_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contract/samples/kernel-operation-start-settled.json"
    );
    let sample_op: Value =
        serde_json::from_str(&std::fs::read_to_string(sample_op_path).unwrap()).unwrap();
    let sample_daemon_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contract/samples/kernel-view-daemon.json"
    );
    let sample_daemon: Value =
        serde_json::from_str(&std::fs::read_to_string(sample_daemon_path).unwrap()).unwrap();
    let sample_registry_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contract/samples/kernel-view-registry.json"
    );
    let mut sample_registry: Value =
        serde_json::from_str(&std::fs::read_to_string(sample_registry_path).unwrap()).unwrap();
    for row in sample_registry["rows"].as_array_mut().unwrap() {
        if row["capability"] == "machine.start.v1" {
            row["schema_in"] = json!(schema_digest);
        }
    }

    let captured: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);
    let schema_digest_srv = schema_digest.clone();

    let expected_requests = 10;
    let server = std::thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_http_request(&stream);
            captured_srv.lock().unwrap().push(req.clone());

            if req.target == "/v1/daemon" {
                send_json(&mut stream, 200, &sample_daemon);
            } else if req.target.starts_with("/v1/views/registry") {
                send_json(&mut stream, 200, &sample_registry);
            } else if req.target.starts_with("/v1/schemas/") {
                send_json(
                    &mut stream,
                    200,
                    &json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "dialect": "https://json-schema.org/draft/2020-12/schema",
                        "digest": schema_digest_srv,
                        "limits": { "max_bytes": 65536, "max_depth": 32, "max_validate_ms": 100, "remote_refs": false },
                        "schema": schema_obj,
                    }),
                );
            } else if req.target.starts_with("/v1/views/") {
                let view_name = req
                    .target
                    .trim_start_matches("/v1/views/")
                    .split('?')
                    .next()
                    .unwrap_or("machines");
                send_json(
                    &mut stream,
                    200,
                    &json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "view": view_name,
                        "cursor": "dmn_00000000000000000000000001:1:10",
                        "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000002",
                        "arguments": {},
                        "budget": { "bytes": 16384 },
                        "contradictions": [],
                        "coverage": [],
                        "rows": [],
                        "omissions": { "rows": 0 }
                    }),
                );
            } else if req.target == "/v1/intents" {
                send_json(&mut stream, 202, &sample_op);
            } else if req.target == "/v1/preview/url" {
                send_json(
                    &mut stream,
                    200,
                    &json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "preview": {
                            "machine": "firecracker/dev-1",
                            "provider": "firecracker",
                            "provider_instance": "firecracker",
                            "port": 3000,
                            "url": "http://dev-1.sw.localhost:3000/",
                            "access": "direct"
                        }
                    }),
                );
            } else {
                panic!("unexpected request target: {}", req.target);
            }
        }
    });

    let cfg = default_config(
        sock.to_string_lossy().into_owned(),
        store.to_string_lossy().into_owned(),
        "ctx-test".into(),
    );
    let core = Core::new(cfg).unwrap();

    // Invalid context names are rejected locally before touching the socket.
    assert!(matches!(
        core.set_context(Some("BAD\r\nInject: 1".into())),
        Err(CoreError::Invalid { .. })
    ));

    // Configure active context + all_contexts overview mode.
    core.set_context(Some("vsware".into())).unwrap();
    assert_eq!(core.context().as_deref(), Some("vsware"));
    core.set_all_contexts(true);
    assert!(core.all_contexts());

    // 1. Overview View (`machines`) sends X-Sw-All-Contexts: 1 and NO X-Sw-Context.
    core.view("machines".into(), None, None, None).unwrap();

    // 2. Non-overview View (`operations`) sends X-Sw-Context: vsware and NO X-Sw-All-Contexts.
    core.view("operations".into(), None, None, None).unwrap();

    // 3. Explicit query context suppresses both headers to avoid a conflict.
    let mut explicit_args = HashMap::new();
    explicit_args.insert("context".into(), "personal".into());
    core.view_with("machines".into(), explicit_args, None, None, None)
        .unwrap();

    // 4. Preview URL propagates X-Sw-Context: vsware.
    core.preview_url("firecracker/dev-1".into(), 3000, None)
        .unwrap();

    // 5-8. Root Intent (`submit`) negotiates daemon + registry + schema, then POST /v1/intents
    // carries both X-Sw-Context: vsware and body `"context": "vsware"`.
    core.submit(
        "machine.start.v1".into(),
        r#"{"machine":"firecracker/dev-1"}"#.into(),
        Some("ctx-k1".into()),
    )
    .unwrap();

    // 9. `submit_in_context` overrides active context with `"personal"`.
    core.submit_in_context(
        "machine.start.v1".into(),
        r#"{"machine":"firecracker/dev-1"}"#.into(),
        Some("ctx-k2".into()),
        Some("personal".into()),
    )
    .unwrap();

    // 10. `submit_in_context` with `Some("default")` explicitly targets default (omits vsware).
    core.submit_in_context(
        "machine.start.v1".into(),
        r#"{"machine":"firecracker/dev-1"}"#.into(),
        Some("ctx-k3".into()),
        Some("default".into()),
    )
    .unwrap();

    server.join().unwrap();

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), expected_requests);

    let ctx_hdr = CONTEXT_HEADER.to_ascii_lowercase();
    let all_hdr = ALL_CONTEXTS_HEADER.to_ascii_lowercase();

    // Req 0: GET /v1/views/machines -> X-Sw-All-Contexts: 1, no X-Sw-Context
    assert_eq!(reqs[0].target, "/v1/views/machines");
    assert_eq!(reqs[0].headers.get(&all_hdr).map(String::as_str), Some("1"));
    assert!(!reqs[0].headers.contains_key(&ctx_hdr));

    // Req 1: GET /v1/views/operations -> X-Sw-Context: vsware, no X-Sw-All-Contexts
    assert_eq!(reqs[1].target, "/v1/views/operations");
    assert_eq!(
        reqs[1].headers.get(&ctx_hdr).map(String::as_str),
        Some("vsware")
    );
    assert!(!reqs[1].headers.contains_key(&all_hdr));

    // Req 2: GET /v1/views/machines?context=personal -> neither header
    assert_eq!(reqs[2].target, "/v1/views/machines?context=personal");
    assert!(!reqs[2].headers.contains_key(&ctx_hdr));
    assert!(!reqs[2].headers.contains_key(&all_hdr));

    // Req 3: POST /v1/preview/url -> X-Sw-Context: vsware
    assert_eq!(reqs[3].target, "/v1/preview/url");
    assert_eq!(
        reqs[3].headers.get(&ctx_hdr).map(String::as_str),
        Some("vsware")
    );

    // Find the three POST /v1/intents requests
    let posts: Vec<&CapturedRequest> = reqs
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/v1/intents")
        .collect();
    assert_eq!(posts.len(), 3);

    // Post 0: default submit -> vsware in header and body
    assert_eq!(
        posts[0].headers.get(&ctx_hdr).map(String::as_str),
        Some("vsware")
    );
    let body0: Value = serde_json::from_str(&posts[0].body).unwrap();
    assert_eq!(body0["context"], "vsware");

    // Post 1: explicit personal -> personal in header and body
    assert_eq!(
        posts[1].headers.get(&ctx_hdr).map(String::as_str),
        Some("personal")
    );
    let body1: Value = serde_json::from_str(&posts[1].body).unwrap();
    assert_eq!(body1["context"], "personal");

    // Post 2: explicit "default" -> no X-Sw-Context header and no body "context"
    assert!(!posts[2].headers.contains_key(&ctx_hdr));
    let body2: Value = serde_json::from_str(&posts[2].body).unwrap();
    assert!(body2.get("context").is_none());
}
