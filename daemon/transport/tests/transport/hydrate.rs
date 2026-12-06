//! Bounded server-side output hydration (`?hydrate_max_bytes`) across HTTP endpoints
//! (`GET /v1/operations/{id}`, `GET /v1/intents/{key}`, `POST /v1/intents`,
//! `POST /v1/fast/{capability}`) and MCP `tools/call`.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
};
use sw_transport::{FastAnswer, FastCall, FastReads, Owner, Transport, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

/// Echoes a large payload and/or bulk `stdout`/`stderr` text depending on `arguments["mode"]`.
#[derive(Debug)]
struct SpillHandler;

impl Execute for SpillHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let mode = call.arguments["mode"]
            .as_str()
            .unwrap_or("whole")
            .to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            match mode.as_str() {
                "whole" => {
                    output.insert("payload".into(), json!("X".repeat(6_000)));
                    output.insert("tag".into(), json!("top-level-spill"));
                }
                "bulk_inline" => {
                    output.insert("exit_code".into(), json!(0));
                    output.insert(
                        "stdout".into(),
                        json!(format!("HEAD-{}-TAIL", "S".repeat(3_500))),
                    );
                }
                "double_spill" => {
                    output.insert("exit_code".into(), json!(0));
                    output.insert("payload".into(), json!("P".repeat(5_500)));
                    output.insert(
                        "stdout".into(),
                        json!(format!("OUT-{}-END", "A".repeat(3_500))),
                    );
                    output.insert(
                        "stderr".into(),
                        json!(format!("ERR-{}-END", "B".repeat(3_500))),
                    );
                }
                _ => {
                    output.insert("ok".into(), json!(true));
                }
            }
            Ok(Receipt {
                provider: "fake".into(),
                native: json!({}),
                output,
                summary: format!("completed {mode}"),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct EchoFast;

impl FastReads for EchoFast {
    fn serves(&self, capability: &str) -> bool {
        capability == "workspace.read.v1"
    }

    fn call(&self, call: FastCall) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("capability".into(), json!(call.capability.as_str()));
            output.insert("ok".into(), json!(true));
            Ok(FastAnswer {
                output,
                summary: "fast read ok".into(),
            })
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
}

async fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let mut composer = Composer::new();
    composer.adapter("fake");

    let mut spill_decl = CapabilityDecl::new(
        CapabilityName::new("test.spill.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"mode":{"type":"string"}},"required":["mode"]}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(SpillHandler)),
        "fake",
    );
    spill_decl.bulk = vec!["stdout".into(), "stderr".into()];
    composer.capability(spill_decl);

    let fast_decl = CapabilityDecl::new(
        CapabilityName::new("workspace.read.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"machine":{"type":"string"}},"required":["machine"]}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(SpillHandler)),
        "fake",
    );
    composer.capability(fast_decl);

    let comp = composer.compose(1).expect("compose");
    let clock = Arc::new(ManualClock::new(
        "2026-12-06T12:00:00Z".parse().expect("ts"),
    ));
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let socket = dir.path().join("sw-hydrate.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_fast_reads(Arc::new(EchoFast)),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    tokio::spawn(sw_transport::serve(
        listener,
        router,
        std::future::pending(),
    ));
    Rig {
        _dir: dir,
        socket,
        daemon: started.daemon,
    }
}

async fn send_with_headers(
    socket: &Path,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let bytes = body
        .map(|b| serde_json::to_vec(b).expect("json"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    if !bytes.is_empty() {
        stream.write_all(&bytes).await.expect("write body");
    }
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.expect("read");
    let text = String::from_utf8(response).expect("utf8");
    let (head, raw_body) = text.split_once("\r\n\r\n").expect("http split");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    let parsed: Value = serde_json::from_str(raw_body).unwrap_or_else(|_| json!(raw_body));
    (status, parsed)
}

async fn send(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    send_with_headers(socket, method, path, "", body).await
}

fn intent_body(daemon: &Daemon, key: &str, mode: &str) -> Value {
    let cap = CapabilityName::new("test.spill.v1").expect("cap");
    let schema = daemon.schema_digest(&cap).expect("schema digest");
    let arguments = json!({"mode": mode});
    let payload_digest =
        sw_digest::digest::<sw_digest::Payload>(&arguments.to_string()).expect("digest");
    json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": key,
        "authority": daemon.info().id.to_string(),
        "capability": "test.spill.v1",
        "schema": schema,
        "payload_digest": payload_digest.to_string(),
        "arguments": arguments,
    })
}

async fn wait_settled(daemon: &Daemon, socket: &Path, op_id: &str) -> Value {
    let mut changes = daemon.feed().changes();
    for _ in 0..500 {
        changes.borrow_and_update();
        let (status, op) = send(socket, "GET", &format!("/v1/operations/{op_id}"), None).await;
        assert_eq!(status, 200, "{op}");
        if op["state"] == "succeeded" || op["state"] == "failed" {
            return op;
        }
        assert!(
            changes.changed().await.is_ok(),
            "feed closed while waiting for {op_id}"
        );
    }
    panic!("operation {op_id} did not settle within 500 feed updates");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_endpoints_hydrate_within_budget_and_preserve_artifact_when_omitted_or_oversized() {
    let rig = rig().await;

    // 1. Top-level spilled output_artifact (> 4 KiB).
    let whole_name = "hydrate-whole-1";
    let whole_intent = intent_body(&rig.daemon, whole_name, "whole");
    let (status, accepted) = send(&rig.socket, "POST", "/v1/intents", Some(&whole_intent)).await;
    assert_eq!(status, 202, "{accepted}");
    let whole_id = accepted["id"].as_str().expect("op id").to_owned();
    let settled = wait_settled(&rig.daemon, &rig.socket, &whole_id).await;

    // (a) Omitted hydrate_max_bytes preserves raw output_artifact unchanged (100% backwards compat).
    let art_ref = settled["result"]["output_artifact"]
        .as_str()
        .expect("spilled output_artifact must be set when hydrate_max_bytes is omitted")
        .to_owned();
    assert!(
        settled["result"].get("payload").is_none(),
        "raw spilled result should not inline payload without hydration: {settled}"
    );

    // (b) GET /v1/operations/{id}?hydrate_max_bytes=65536 returns inline output and clears output_artifact.
    let (status, hydrated) = send(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{whole_id}?hydrate_max_bytes=65536"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{hydrated}");
    assert_eq!(hydrated["result"]["tag"], json!("top-level-spill"));
    assert_eq!(hydrated["result"]["payload"], json!("X".repeat(6_000)));
    assert!(
        hydrated["result"].get("output_artifact").is_none()
            || hydrated["result"]["output_artifact"].is_null(),
        "output_artifact must be cleared once hydrated: {hydrated}"
    );

    // (c) GET /v1/operations/{id}?hydrate_max_bytes=128 (< artifact size) leaves output_artifact intact.
    let (status, oversized) = send(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{whole_id}?hydrate_max_bytes=128"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{oversized}");
    assert_eq!(oversized["result"]["output_artifact"], json!(art_ref));
    assert!(
        oversized["result"].get("payload").is_none(),
        "oversized hydration must leave inline output untouched: {oversized}"
    );

    // Same 3 guarantees on GET /v1/intents/{key}.
    let (status, by_key_raw) = send(
        &rig.socket,
        "GET",
        &format!("/v1/intents/{whole_name}"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(by_key_raw["result"]["output_artifact"], json!(art_ref));

    let (status, by_key_hydrated) = send(
        &rig.socket,
        "GET",
        &format!("/v1/intents/{whole_name}?hydrate_max_bytes=65536"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        by_key_hydrated["result"]["payload"],
        json!("X".repeat(6_000))
    );
    assert!(by_key_hydrated["result"].get("output_artifact").is_none());

    let (status, by_key_oversized) = send(
        &rig.socket,
        "GET",
        &format!("/v1/intents/{whole_name}?hydrate_max_bytes=64"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        by_key_oversized["result"]["output_artifact"],
        json!(art_ref)
    );

    // Same 3 guarantees on POST /v1/intents (re-submitting settled key returns 200).
    let (status, post_raw) = send(&rig.socket, "POST", "/v1/intents", Some(&whole_intent)).await;
    assert_eq!(status, 200);
    assert_eq!(post_raw["result"]["output_artifact"], json!(art_ref));

    let (status, post_hydrated) = send(
        &rig.socket,
        "POST",
        "/v1/intents?hydrate_max_bytes=65536",
        Some(&whole_intent),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(post_hydrated["result"]["payload"], json!("X".repeat(6_000)));
    assert!(post_hydrated["result"].get("output_artifact").is_none());

    let (status, post_oversized) = send(
        &rig.socket,
        "POST",
        "/v1/intents?hydrate_max_bytes=64",
        Some(&whole_intent),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(post_oversized["result"]["output_artifact"], json!(art_ref));

    // Invalid hydrate_max_bytes values return 400.
    for bad in ["-1", "16777217"] {
        let (status, err) = send(
            &rig.socket,
            "GET",
            &format!("/v1/operations/{whole_id}?hydrate_max_bytes={bad}"),
            None,
        )
        .await;
        assert_eq!(status, 400, "bad={bad}: {err}");
        assert_eq!(err["error"]["reason"], json!("SW_REQUEST_QUERY"));
    }

    // 2. Double spill: top-level output_artifact + bulk-spilled stdout & stderr.
    let double_intent = intent_body(&rig.daemon, "hydrate-double-1", "double_spill");
    let (status, accepted) = send(&rig.socket, "POST", "/v1/intents", Some(&double_intent)).await;
    assert_eq!(status, 202, "{accepted}");
    let double_id = accepted["id"].as_str().expect("op id").to_owned();
    let raw_double = wait_settled(&rig.daemon, &rig.socket, &double_id).await;
    assert!(raw_double["result"]["output_artifact"].is_string());

    let (status, hydrated_double) = send(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{double_id}?hydrate_max_bytes=65536"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{hydrated_double}");
    assert_eq!(hydrated_double["result"]["exit_code"], json!(0));
    assert_eq!(
        hydrated_double["result"]["payload"],
        json!("P".repeat(5_500))
    );
    assert_eq!(
        hydrated_double["result"]["stdout"],
        json!(format!("OUT-{}-END", "A".repeat(3_500)))
    );
    assert_eq!(
        hydrated_double["result"]["stderr"],
        json!(format!("ERR-{}-END", "B".repeat(3_500)))
    );
    assert!(hydrated_double["result"].get("output_artifact").is_none());

    // Budget enough for top-level (~6 KiB) + one bulk stream (~3.5 KiB) but NOT both (~13 KiB):
    // leaves output_artifact intact without failing!
    let (status, partial_budget) = send(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{double_id}?hydrate_max_bytes=9000"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{partial_budget}");
    assert_eq!(
        partial_budget["result"]["output_artifact"],
        raw_double["result"]["output_artifact"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_route_and_mcp_share_bounded_hydration_and_hydrate_bulk_spilled_members() {
    let rig = rig().await;

    // 1. POST /v1/fast/{capability}?hydrate_max_bytes=... works and validates bounds.
    let (status, fast_ok) = send(
        &rig.socket,
        "POST",
        "/v1/fast/workspace.read.v1?hydrate_max_bytes=65536",
        Some(&json!({"machine": "fake/vm1"})),
    )
    .await;
    assert_eq!(status, 200, "{fast_ok}");
    assert_eq!(fast_ok["capability"], json!("workspace.read.v1"));
    assert_eq!(fast_ok["output"]["ok"], json!(true));

    let (status, fast_bad) = send(
        &rig.socket,
        "POST",
        "/v1/fast/workspace.read.v1?hydrate_max_bytes=16777217",
        Some(&json!({"machine": "fake/vm1"})),
    )
    .await;
    assert_eq!(status, 400, "{fast_bad}");
    assert_eq!(fast_bad["error"]["reason"], json!("SW_REQUEST_QUERY"));

    // 2. MCP tools/call automatically hydrates inline bulk-spilled stdout via shared helper.
    let mcp_headers =
        "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: test.spill.v1\r\n";
    let (status, call) = send_with_headers(
        &rig.socket,
        "POST",
        "/v1/mcp",
        mcp_headers,
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "test.spill.v1",
                "arguments": {"mode": "bulk_inline"},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        })),
    )
    .await;
    assert_eq!(status, 200, "{call}");
    let expected_stdout = format!("HEAD-{}-TAIL", "S".repeat(3_500));
    assert_eq!(
        call["result"]["structuredContent"]["stdout"],
        json!(expected_stdout),
        "MCP must hydrate bulk-spilled stdout automatically via shared helper: {call}"
    );

    // 3. MCP tools/call also hydrates double-spilled (whole output_artifact + bulk stdout/stderr).
    let (status, call_double) = send_with_headers(
        &rig.socket,
        "POST",
        "/v1/mcp",
        mcp_headers,
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "test.spill.v1",
                "arguments": {"mode": "double_spill"},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {}
                }
            }
        })),
    )
    .await;
    assert_eq!(status, 200, "{call_double}");
    assert_eq!(
        call_double["result"]["structuredContent"]["payload"],
        json!("P".repeat(5_500))
    );
    assert_eq!(
        call_double["result"]["structuredContent"]["stdout"],
        json!(format!("OUT-{}-END", "A".repeat(3_500)))
    );
    assert_eq!(
        call_double["result"]["structuredContent"]["stderr"],
        json!(format!("ERR-{}-END", "B".repeat(3_500)))
    );
}
