//! Integration tests for MCP graceful degradation, information scent, hitstop,
//! perceived latency, `workspace.revert.v1`, oversized artifact head+tail preview,
//! `view.read` of `sw://evidence/<ref>`, `notifications/progress` streaming, and
//! `TaskAt::InputRequired`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::{Deps, InstanceConfig, InstanceId, InstanceRegistry, ManualClock, ProviderKind};
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ChildSpec, Composite, Effect, EffectCall, EffectError,
    EffectFuture, Execute, IntentKey, KernelConfig, Planned, Receipt, RngIds, SchemaDoc,
    WaitPolicy,
};
use sw_transport::{Owner, StreamConfig, Transport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

const OPEN_SCHEMA: &str = r#"{"type":"object"}"#;
const FULL_SHA: &str = "sha256:5e41a285d09c493bd7d0065243dce370d727874c413821dd13203f3ebada64e3";

struct StaticHandler {
    summary: String,
    output: Value,
}

impl Execute for StaticHandler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let summary = self.summary.clone();
        let output = self.output.as_object().cloned().unwrap_or_else(Map::new);
        Box::pin(async move {
            Ok(Receipt {
                provider: "local".into(),
                native: Value::Null,
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    _daemon: Daemon,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("ts"),
    ));

    let policy = Policy {
        layers: vec![Layer::shipped("test").expect("shipped")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "workspace.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "machine.ping.v1".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
                SavedPattern {
                    scope: LayerName::User,
                    principal: "*@*".into(),
                    action: "build.*".into(),
                    resources: vec!["*".into()],
                    context: Default::default(),
                },
            ],
        )
        .expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"mcp-fixes"}"#).expect("digest"),
    };

    let mut instances = InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("fake factory"))
        .expect("register");
    let local = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("id"),
                kind: ProviderKind::new("fake").expect("kind"),
                configuration: json!({"resources": []}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure")
        .clone();

    let mut composer = Composer::new();
    composer.instance(local);

    // 1. workspace.read.v1
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::WORKSPACE_READ_V1).expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::RepeatableRead(Arc::new(StaticHandler {
            summary: "Read 1 of 1 files.".into(),
            output: json!({
                "items": [{
                    "path": "src/a.ts",
                    "exists": true,
                    "sha256": FULL_SHA,
                    "start_line": 1,
                    "end_line": 1,
                    "total_lines": 1,
                    "truncated": false,
                    "content": "export const x = 1;\n",
                }]
            }),
        })),
        "local",
    ));

    // 2. workspace.revert.v1
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::WORKSPACE_REVERT_V1).expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Restored 1 file.".into(),
            output: json!({
                "workspace": "ws:m#app",
                "generation": 4,
                "step": "revert:op_1",
                "touched": ["src/a.ts"],
                "exit_code": 0,
                "reverted": "op_1",
            }),
        })),
        "local",
    ));

    // 3. workspace.run.v1 with >40 KiB spilled output
    let big_stdout = format!(
        "HEAD_MARKER_START\n{}\nTAIL_MARKER_END\n",
        "log line payload 0123456789abcdef\n".repeat(1600)
    );
    assert!(big_stdout.len() > 45 << 10);
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::WORKSPACE_RUN_V1).expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Ran 1 step.".into(),
            output: json!({
                "ok": true,
                "exit_code": 0,
                "duration_ms": 12,
                "steps": [{
                    "argv": ["cargo", "test"],
                    "exit_code": 0,
                    "timed_out": false,
                    "duration_ms": 12,
                    "stdout": big_stdout,
                    "stderr": "",
                    "stdout_truncated": false,
                    "stderr_truncated": false,
                }]
            }),
        })),
        "local",
    ));

    // 4. machine.ping.v1 (non-workspace verb to verify note footer in All vs Coding)
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("machine.ping.v1").expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Pong.".into(),
            output: json!({"pong": true}),
        })),
        "local",
    ));

    // 5. machine.delete.v1 (not in saved approvals -> triggers short Ask for InputRequired)
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("machine.delete.v1").expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Deleted.".into(),
            output: json!({"deleted": true}),
        })),
        "local",
    ));

    // 6. Composite build.pipeline.v1 with 2 stages to emit kernel Progress entries
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("build.stage.v1").expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Stage done.".into(),
            output: json!({"ok": true}),
        })),
        "local",
    ));
    let mut pipeline = CapabilityDecl::new(
        CapabilityName::new("build.pipeline.v1").expect("name"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        SchemaDoc::parse(OPEN_SCHEMA).expect("schema"),
        Effect::IdempotentWrite(Arc::new(StaticHandler {
            summary: "Pipeline finished.".into(),
            output: json!({"ok": true}),
        })),
        "local",
    );
    pipeline.composite = Some(Composite {
        plan: Arc::new(|_args, done| {
            let mut children = Vec::new();
            if !done.iter().any(|d| d.key.as_str() == "compile") {
                children.push(ChildSpec {
                    key: Some(IntentKey::new("compile").expect("key")),
                    capability: CapabilityName::new("build.stage.v1").expect("cap"),
                    arguments: json!({}),
                    after: Vec::new(),
                    authority: None,
                    background: false,
                });
            } else if !done.iter().any(|d| d.key.as_str() == "test") {
                children.push(ChildSpec {
                    key: Some(IntentKey::new("test").expect("key")),
                    capability: CapabilityName::new("build.stage.v1").expect("cap"),
                    arguments: json!({}),
                    after: Vec::new(),
                    authority: None,
                    background: false,
                });
            }
            Planned {
                children,
                stages: Some(2),
                wait_for: Vec::new(),
            }
        }),
        policy: WaitPolicy::FailFast,
        cleanup: None,
    });
    composer.capability(pipeline);

    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy,
            kernel: KernelConfig {
                build: "swd test".into(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("sw-api.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let owner = Owner {
        uid,
        principal: "example@mac".parse().expect("principal"),
    };
    let app = sw_transport::app(
        Transport::with_streams(started.daemon.clone(), StreamConfig::default()),
        owner,
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, app, async move {
        let _ = stopped.await;
    }));
    Rig {
        _dir: dir,
        socket,
        _daemon: started.daemon,
        _stop: stop,
    }
}

async fn post_mcp_raw(
    rig: &Rig,
    profile: Option<&str>,
    accept: Option<&str>,
    method: &str,
    mut params: Value,
    client_caps: Value,
    progress_token: Option<Value>,
) -> (u16, String, String) {
    let mut meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": client_caps,
    });
    if let Some(tok) = progress_token {
        meta["progressToken"] = tok;
    }
    params["_meta"] = meta;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let name = match method {
        "tools/call" => params["name"].as_str().map(str::to_owned),
        "resources/read" => params["uri"].as_str().map(str::to_owned),
        _ => None,
    };
    let mut stream = UnixStream::connect(&rig.socket).await.expect("connect");
    let mut req = format!(
        "POST /v1/mcp HTTP/1.1\r\nHost: swd\r\nConnection: close\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {method}\r\n"
    );
    if let Some(name) = name {
        req.push_str(&format!("Mcp-Name: {name}\r\n"));
    }
    if let Some(profile) = profile {
        req.push_str(&format!("X-Sw-MCP-Profile: {profile}\r\n"));
    }
    if let Some(accept) = accept {
        req.push_str(&format!("Accept: {accept}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, payload) = text.split_once("\r\n\r\n").expect("head and body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    (status, head.to_owned(), payload.to_owned())
}

async fn post_mcp(
    rig: &Rig,
    profile: Option<&str>,
    method: &str,
    params: Value,
    client_caps: Value,
) -> (u16, Value) {
    let (status, _, body) =
        post_mcp_raw(rig, profile, None, method, params, client_caps, None).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_all_renders_workspace_text_keeps_structured_content_and_suppresses_note_footer() {
    let rig = rig().await;

    // workspace.read.v1 under Profile::All renders plain text with full 64-hex sha256,
    // keeps structuredContent intact, and omits kernel.operation.note.v1 footer.
    let (status, read) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": sw_names::WORKSPACE_READ_V1, "arguments": {}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{read}");
    let result = &read["result"];
    assert_eq!(result["isError"], false, "{read}");
    let text = result["content"][0]["text"].as_str().expect("text");
    assert!(
        text.contains(&format!("=== src/a.ts ({FULL_SHA}, lines 1-1/1) ===")),
        "Profile::All must render workspace_text with full sha256: {text}"
    );
    assert!(text.contains("export const x = 1;"), "{text}");
    assert!(
        !text.contains("kernel.operation.note.v1"),
        "workspace.* must suppress note footer: {text}"
    );
    assert_eq!(
        result["structuredContent"]["items"][0]["sha256"],
        json!(FULL_SHA)
    );

    // workspace.revert.v1 under Profile::All renders revert summary and suppresses note footer.
    let (status, revert) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": sw_names::WORKSPACE_REVERT_V1, "arguments": {}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{revert}");
    let text = revert["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        text.contains("[reverted op_1, step revert:op_1, generation 4, ws:m#app]"),
        "{text}"
    );
    assert!(text.contains("  src/a.ts"), "{text}");
    assert!(!text.contains("kernel.operation.note.v1"), "{text}");
    assert_eq!(
        revert["result"]["structuredContent"]["reverted"],
        json!("op_1")
    );

    // Non-workspace verb includes note footer under Profile::All, suppresses it under Profile::Coding.
    let (_, ping_all) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": "machine.ping.v1", "arguments": {}}),
        json!({}),
    )
    .await;
    let all_text = ping_all["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(all_text.contains("kernel.operation.note.v1"), "{all_text}");

    let (_, ping_coding) = post_mcp(
        &rig,
        Some("coding"),
        "tools/call",
        json!({"name": "machine.ping.v1", "arguments": {}}),
        json!({}),
    )
    .await;
    let coding_text = ping_coding["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        !coding_text.contains("kernel.operation.note.v1"),
        "Profile::Coding must suppress note footer: {coding_text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_artifact_emits_head_tail_preview_and_view_read_reads_evidence_uri() {
    let rig = rig().await;

    let (status, run) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": sw_names::WORKSPACE_RUN_V1, "arguments": {}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{run}");
    let result = &run["result"];
    assert_eq!(result["isError"], false, "{run}");
    let text = result["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("HEAD_MARKER_START"), "missing head: {text}");
    assert!(text.contains("TAIL_MARKER_END"), "missing tail: {text}");
    assert!(
        text.contains("bytes omitted"),
        "missing omission marker: {text}"
    );
    assert!(
        text.len() < 20 << 10,
        "preview should be bounded, got {} bytes",
        text.len()
    );

    let ev_start = text
        .find("sw://evidence/")
        .expect("sw://evidence/<ref> URI in text");
    let ev_uri: String = text[ev_start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '_'))
        .collect();
    assert!(ev_uri.starts_with("sw://evidence/ev_"), "{ev_uri}");

    // Tools-only client reads the evidence URI directly through view.read.
    let (status, ev_read) = post_mcp(
        &rig,
        Some("coding"),
        "tools/call",
        json!({"name": "view.read", "arguments": {"view": ev_uri}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{ev_read}");
    let ev_res = &ev_read["result"];
    assert_eq!(ev_res["isError"], false, "{ev_read}");
    assert_eq!(ev_res["structuredContent"]["view"], json!("evidence"));
    assert!(
        ev_res["structuredContent"]["rows"]
            .as_array()
            .is_some_and(|r| !r.is_empty()),
        "{ev_res}"
    );

    // Reading `/steps` on an oversized (>45 KiB) artifact must be capped within budget with an
    // explicit truncation notice instead of dumping the full step inline.
    let (status, steps_read) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": "view.read", "arguments": {"view": ev_uri, "arguments": {"selector": "/steps"}}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{steps_read}");
    let steps_res = &steps_read["result"];
    assert_eq!(steps_res["isError"], false, "{steps_read}");
    let steps_text = steps_res["content"][0]["text"].as_str().expect("text");
    assert!(
        steps_text.len() < 16 << 10,
        "evidence /steps inline text must be bounded, got {} bytes",
        steps_text.len()
    );
    assert!(
        steps_res["structuredContent"]["omissions"]["bytes"]
            .as_u64()
            .is_some_and(|b| b > 0),
        "omissions.bytes must record truncated inline bytes: {steps_res}"
    );
    assert!(
        steps_res["structuredContent"]["omissions"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("exceeded") && d.contains("/steps/0/stdout")),
        "omissions.detail must explain truncation and narrower selector: {steps_res}"
    );
    assert_eq!(
        steps_res["structuredContent"]["coverage"][0]["complete"],
        json!(false),
        "{steps_res}"
    );

    // Reading `/steps/0/stdout` directly still returns normal paged string chunks with continuation.
    let (status, stdout_read) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": "view.read", "arguments": {"view": ev_uri, "arguments": {"selector": "/steps/0/stdout"}}}),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "{stdout_read}");
    let stdout_res = &stdout_read["result"];
    assert_eq!(stdout_res["isError"], false, "{stdout_read}");
    assert!(
        stdout_res["structuredContent"]["omissions"]["continuation"].is_string(),
        "direct string selector should paginate via continuation: {stdout_res}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_token_streams_notifications_progress_over_sse() {
    let rig = rig().await;

    let (status, head, body) = post_mcp_raw(
        &rig,
        Some("all"),
        Some("application/json, text/event-stream"),
        "tools/call",
        json!({"name": "build.pipeline.v1", "arguments": {}}),
        json!({}),
        Some(json!("prog-42")),
    )
    .await;
    assert_eq!(status, 200, "{head}\n{body}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{head}"
    );

    // Parse SSE data frames (chunked or plain).
    let mut messages: Vec<Value> = Vec::new();
    for line in body.lines() {
        if let Some(json_text) = line.strip_prefix("data: ")
            && let Ok(val) = serde_json::from_str::<Value>(json_text)
        {
            messages.push(val);
        }
    }
    let progress_notes: Vec<&Value> = messages
        .iter()
        .filter(|m| m.get("method").and_then(Value::as_str) == Some("notifications/progress"))
        .collect();
    assert!(
        !progress_notes.is_empty(),
        "expected at least one notifications/progress frame, got: {messages:?}"
    );
    for note in &progress_notes {
        assert_eq!(note["params"]["progressToken"], json!("prog-42"));
        assert_eq!(note["params"]["total"], json!(2));
        assert!(note["params"]["message"].is_string(), "{note}");
    }
    let final_resp = messages
        .iter()
        .find(|m| m.get("id") == Some(&json!(1)))
        .expect("final JSON-RPC response in SSE stream");
    assert_eq!(
        final_resp["result"]["isError"],
        json!(false),
        "{final_resp}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_input_required_populates_ask_prompt_and_choices() {
    let rig = rig().await;

    // Submit machine.delete.v1 (policy Ask) with tasks extension but without elicitation first,
    // so the server returns a task handle immediately while the ask is pending.
    let (status, created) = post_mcp(
        &rig,
        Some("all"),
        "tools/call",
        json!({"name": "machine.delete.v1", "arguments": {}}),
        json!({"extensions": {"io.modelcontextprotocol/tasks": {}}}),
    )
    .await;
    assert_eq!(status, 200, "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("taskId")
        .to_owned();

    // Now poll tasks/get as a client that declares elicitation: status is input_required and
    // inputRequests carries the actual elicitation form (message + reply enum), not `{}`.
    let (status, polled) = post_mcp(
        &rig,
        Some("all"),
        "tasks/get",
        json!({"taskId": task_id}),
        json!({"elicitation": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}}),
    )
    .await;
    assert_eq!(status, 200, "{polled}");
    let result = &polled["result"];
    assert_eq!(result["status"], json!("input_required"), "{polled}");
    let requests = result["inputRequests"]
        .as_object()
        .expect("inputRequests object");
    assert!(
        !requests.is_empty(),
        "inputRequests must contain the ask prompt/choices: {polled}"
    );
    let (_req_id, form) = requests.iter().next().expect("one input request");
    assert_eq!(form["method"], json!("elicitation/create"));
    assert!(
        form["params"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("machine.delete.v1")),
        "{form}"
    );
    let choices = form["params"]["requestedSchema"]["properties"]["reply"]["enum"]
        .as_array()
        .expect("choices enum");
    assert!(!choices.is_empty(), "{form}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_surface_hygiene_instructions_branding_and_8mib_limit() {
    let rig = rig().await;

    // 1. `server/discover` under `--profile all` omits org-specific `qa-namespaces`.
    let (status, discover) =
        post_mcp(&rig, Some("all"), "server/discover", json!({}), json!({})).await;
    assert_eq!(status, 200, "{discover}");
    let instructions = discover["result"]["instructions"]
        .as_str()
        .expect("instructions");
    assert!(!instructions.contains("qa-namespaces"), "{instructions}");
    assert!(!instructions.contains("Forge"), "{instructions}");

    // 2. Live HTTP error responses use Somewhere / swd branding (not Forge / forged).
    let mut stream = UnixStream::connect(&rig.socket).await.expect("connect");
    stream
        .write_all(b"GET /v1/daemon HTTP/1.1\r\nHost: swd\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("Somewhere API"), "{text}");
    assert!(!text.contains("Forge"), "{text}");

    let mut stream = UnixStream::connect(&rig.socket).await.expect("connect");
    stream
        .write_all(
            b"GET /v1/nonexistent HTTP/1.1\r\nHost: swd\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("Reach swd"), "{text}");
    assert!(!text.contains("forged"), "{text}");

    // 3. Oversized (>8 MiB) MCP HTTP request returns structured JSON-RPC error mentioning 8 MiB.
    let pad = "a".repeat((8 << 20) + 128);
    let oversized_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{{"pad":"{pad}"}}}}"#
    );
    let mut stream = UnixStream::connect(&rig.socket).await.expect("connect");
    let req = format!(
        "POST /v1/mcp HTTP/1.1\r\nHost: swd\r\nConnection: close\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        oversized_body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write head");
    let _ = stream.write_all(oversized_body.as_bytes()).await;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, payload) = text.split_once("\r\n\r\n").expect("head and body");
    assert!(head.contains("413"), "expected 413 status, got: {head}");
    let parsed: Value = serde_json::from_str(payload).expect("JSON-RPC error body");
    assert_eq!(parsed["jsonrpc"], json!("2.0"), "{parsed}");
    assert_eq!(parsed["error"]["code"], json!(-32600), "{parsed}");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("8 MiB")),
        "error must mention 8 MiB limit: {parsed}"
    );
}
