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
use sw_transport::{FastAnswer, FastCall, FastReads, Owner, StreamConfig, Transport};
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
    // Under Profile::Coding the page is the text alone: its header, then the page as JSON.
    assert!(ev_res.get("structuredContent").is_none(), "{ev_res}");
    let ev_text = ev_res["content"][0]["text"].as_str().expect("text");
    let ev_page: Value = serde_json::from_str(ev_text.split_once('\n').expect("a page").1)
        .expect("the evidence page as JSON");
    assert_eq!(ev_page["view"], json!("evidence"));
    assert!(
        ev_page["rows"].as_array().is_some_and(|r| !r.is_empty()),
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

const WORKSPACE_OUT_SCHEMA: &str =
    r#"{"type":"object","properties":{"machine":{"type":"string"},"root":{"type":"string"}}}"#;

#[derive(Debug)]
struct StaticFastReads {
    entries: BTreeMap<String, (String, Value)>,
}

impl FastReads for StaticFastReads {
    fn serves(&self, capability: &str) -> bool {
        self.entries.contains_key(capability)
    }

    fn call(&self, call: FastCall) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        let cap = call.capability.as_str().to_owned();
        let entry = self.entries.get(&cap).cloned();
        Box::pin(async move {
            let (summary, value) = entry.expect("served capability");
            let output = value.as_object().cloned().unwrap_or_else(Map::new);
            Ok(FastAnswer { output, summary })
        })
    }
}

async fn workspace_rig(specs: Vec<(&'static str, bool, String, Value)>, enable_fast: bool) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("ts"),
    ));
    let policy = Policy {
        layers: vec![
            Layer::parse(
                "test",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-workspace, when: {action: ['workspace.*']}, effect: allow}\n",
            )
            .expect("policy"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"mcp-coding-plaintext"}"#).expect("digest"),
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
    let mut fast_entries = BTreeMap::new();
    for (name, is_read, summary, output) in specs {
        let handler = Arc::new(StaticHandler {
            summary: summary.clone(),
            output: output.clone(),
        });
        let effect = if is_read {
            fast_entries.insert(name.to_owned(), (summary, output));
            Effect::RepeatableRead(handler)
        } else {
            Effect::IdempotentWrite(handler)
        };
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(name).expect("name"),
            SchemaDoc::parse(OPEN_SCHEMA).expect("in"),
            SchemaDoc::parse(WORKSPACE_OUT_SCHEMA).expect("out"),
            effect,
            "local",
        ));
    }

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
            ids: Box::new(RngIds::seeded(23)),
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
    let mut transport = Transport::with_streams(started.daemon.clone(), StreamConfig::default());
    if enable_fast {
        transport = transport.with_fast_reads(Arc::new(StaticFastReads {
            entries: fast_entries,
        }));
    }
    let app = sw_transport::app(transport, owner);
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

async fn list_all_tools(rig: &Rig, profile: Option<&str>) -> Vec<Value> {
    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..32 {
        let params = match &cursor {
            Some(c) => json!({"cursor": c}),
            None => json!({}),
        };
        let (status, resp) = post_mcp(rig, profile, "tools/list", params, json!({})).await;
        assert_eq!(status, 200, "{resp}");
        let page = resp["result"]["tools"].as_array().expect("tools array");
        tools.extend(page.iter().cloned());
        match resp["result"].get("nextCursor").and_then(Value::as_str) {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    tools
}

fn all_nine_workspace_specs() -> Vec<(&'static str, bool, String, Value)> {
    vec![
        (
            sw_names::WORKSPACE_READ_V1,
            true,
            "Read 1 of 1 files.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "total_bytes": 42,
                "items": [{
                    "path": "src/a.ts",
                    "exists": true,
                    "sha256": FULL_SHA,
                    "start_line": 1,
                    "end_line": 2,
                    "total_lines": 2,
                    "truncated": false,
                    "content": "export const greeting = \"hello\";\nexport const n = 1;\n",
                }]
            }),
        ),
        (
            sw_names::WORKSPACE_OUTLINE_V1,
            true,
            "Outlined 1 file.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "file_count": 1,
                "truncated": false,
                "files": [{
                    "path": "src/a.ts",
                    "lines": 20,
                    "sha256": FULL_SHA,
                    "imports": ["node:path"],
                    "symbols": [{
                        "kind": "function",
                        "name": "greet",
                        "line": 3,
                        "end_line": 8,
                        "exported": true,
                        "signature": "export function greet(name: string): string"
                    }]
                }]
            }),
        ),
        (
            sw_names::WORKSPACE_SEARCH_V1,
            true,
            "Found 1 match.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "match_count": 1,
                "truncated": false,
                "files_searched": 4,
                "engine": "rg",
                "matches": [{
                    "path": "src/a.ts",
                    "line": 3,
                    "column": 17,
                    "text": "export function greet(name: string): string {"
                }]
            }),
        ),
        (
            sw_names::WORKSPACE_LIST_V1,
            true,
            "Listed 2 entries.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "path": "src",
                "truncated": false,
                "skipped": ["node_modules"],
                "entries": [
                    {"path": "src/lib", "exists": true, "kind": "directory"},
                    {"path": "src/a.ts", "exists": true, "kind": "file", "size": 256}
                ]
            }),
        ),
        (
            sw_names::WORKSPACE_CAPSULE_V1,
            true,
            "Oriented in app on local/int-1.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "ecosystems": ["node"],
                "package_name": "desk-app",
                "scripts": {"test": "vitest run", "typecheck": "tsc --noEmit"},
                "recommended_commands": [
                    {"kind": "test", "command": ["pnpm", "test"], "note": "package.json"}
                ],
                "hints": ["Run pnpm typecheck before committing."],
                "top_entries": ["package.json", "src/"]
            }),
        ),
        (
            sw_names::WORKSPACE_PATCH_V1,
            false,
            "Patched 1 file.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "workspace": "ws:local/int-1#app",
                "generation": 2,
                "step": "s1",
                "operation": "op_1",
                "applied": true,
                "touched": ["src/a.ts"],
                "after_digests": [{"path": "src/a.ts", "exists": true, "sha256": FULL_SHA}]
            }),
        ),
        (
            sw_names::WORKSPACE_RUN_V1,
            false,
            "Ran 1 step.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "ok": true,
                "exit_code": 0,
                "duration_ms": 15,
                "steps": [{
                    "argv": ["pnpm", "test"],
                    "exit_code": 0,
                    "timed_out": false,
                    "duration_ms": 15,
                    "stdout": "2 passed\n",
                    "stderr": "",
                    "stdout_truncated": false,
                    "stderr_truncated": false
                }]
            }),
        ),
        (
            sw_names::WORKSPACE_EVAL_V1,
            false,
            "Evaluated script.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "ok": true,
                "stdout": "checked\n",
                "stderr": "",
                "result": {"ok": true},
                "touched": ["src/a.ts"],
                "after_digests": [{"path": "src/a.ts", "exists": true, "sha256": FULL_SHA}],
                "rolled_back": false,
                "duration_ms": 9
            }),
        ),
        (
            sw_names::WORKSPACE_REVERT_V1,
            false,
            "Restored 1 file.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "workspace": "ws:local/int-1#app",
                "generation": 3,
                "step": "revert:op_1",
                "touched": ["src/a.ts"],
                "exit_code": 0,
                "reverted": "op_1"
            }),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coding_profile_omits_structured_content_and_output_schema_for_all_workspace_verbs() {
    let fast_rig = workspace_rig(all_nine_workspace_specs(), true).await;
    let op_rig = workspace_rig(all_nine_workspace_specs(), false).await;

    let read_verbs = [
        sw_names::WORKSPACE_READ_V1,
        sw_names::WORKSPACE_OUTLINE_V1,
        sw_names::WORKSPACE_SEARCH_V1,
        sw_names::WORKSPACE_LIST_V1,
        sw_names::WORKSPACE_CAPSULE_V1,
    ];
    let all_verbs = [
        sw_names::WORKSPACE_READ_V1,
        sw_names::WORKSPACE_OUTLINE_V1,
        sw_names::WORKSPACE_SEARCH_V1,
        sw_names::WORKSPACE_LIST_V1,
        sw_names::WORKSPACE_CAPSULE_V1,
        sw_names::WORKSPACE_PATCH_V1,
        sw_names::WORKSPACE_RUN_V1,
        sw_names::WORKSPACE_EVAL_V1,
        sw_names::WORKSPACE_REVERT_V1,
    ];
    let expected_snippets = [
        (sw_names::WORKSPACE_READ_V1, FULL_SHA),
        (sw_names::WORKSPACE_OUTLINE_V1, FULL_SHA),
        (sw_names::WORKSPACE_SEARCH_V1, "src/a.ts:3:"),
        (sw_names::WORKSPACE_LIST_V1, "src/a.ts (256 B)"),
        (sw_names::WORKSPACE_CAPSULE_V1, "package_name: desk-app"),
        (sw_names::WORKSPACE_PATCH_V1, FULL_SHA),
        (sw_names::WORKSPACE_RUN_V1, "2 passed"),
        (sw_names::WORKSPACE_EVAL_V1, FULL_SHA),
        (sw_names::WORKSPACE_REVERT_V1, "[reverted op_1"),
    ];

    // 1. tools/list under Profile::Coding omits outputSchema for all 9 workspace verbs and for
    //    view.read (whose coding results carry no structuredContent either); Profile::All
    //    (default) keeps outputSchema on reads.
    let coding_tools = list_all_tools(&fast_rig, Some("coding")).await;
    for cap in all_verbs {
        let tool = coding_tools
            .iter()
            .find(|t| t["name"] == cap)
            .unwrap_or_else(|| panic!("{cap} missing from coding tools/list"));
        assert!(
            tool.get("outputSchema").is_none(),
            "{cap} must omit outputSchema under Profile::Coding: {tool}"
        );
    }
    let view_tool = coding_tools
        .iter()
        .find(|t| t["name"] == "view.read")
        .expect("view.read in coding tools/list");
    assert!(
        view_tool.get("outputSchema").is_none(),
        "view.read must omit outputSchema under Profile::Coding: {view_tool}"
    );

    let full_tools = list_all_tools(&fast_rig, None).await;
    for cap in read_verbs {
        let tool = full_tools
            .iter()
            .find(|t| t["name"] == cap)
            .unwrap_or_else(|| panic!("{cap} missing from default tools/list"));
        assert!(
            tool.get("outputSchema").is_some(),
            "{cap} must keep outputSchema under default (Profile::All): {tool}"
        );
    }

    // 2. Fast path (fast.rs): all 5 read verbs omit structuredContent under Profile::Coding and
    //    keep structuredContent under default (Profile::All).
    for cap in read_verbs {
        let snippet = expected_snippets
            .iter()
            .find(|(c, _)| *c == cap)
            .expect("snippet")
            .1;
        let (status, _, raw_coding) = post_mcp_raw(
            &fast_rig,
            Some("coding"),
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
            None,
        )
        .await;
        assert_eq!(status, 200, "{cap} fast coding: {raw_coding}");
        assert!(
            raw_coding.len() <= 38 << 10,
            "{cap} fast coding response {} bytes > 38 KiB",
            raw_coding.len()
        );
        let coding: Value = serde_json::from_str(&raw_coding).expect("json");
        assert_eq!(coding["result"]["isError"], json!(false), "{coding}");
        assert_eq!(
            coding["result"]["_meta"]["dev.fairlycertain.somewhere/fast"],
            json!(true),
            "{cap} must run on fast path: {coding}"
        );
        assert!(
            coding["result"].get("structuredContent").is_none(),
            "{cap} fast path under Profile::Coding must omit structuredContent: {coding}"
        );
        let text = coding["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert!(
            text.contains(snippet),
            "{cap} fast path text missing {snippet:?}: {text}"
        );

        let (status, full) = post_mcp(
            &fast_rig,
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
        )
        .await;
        assert_eq!(status, 200, "{cap} fast full: {full}");
        assert!(
            full["result"].get("structuredContent").is_some(),
            "{cap} fast path under Profile::All must keep structuredContent: {full}"
        );
    }

    // 3. Operation path (results.rs): ALL 9 rendered workspace verbs omit structuredContent under
    //    Profile::Coding and keep structuredContent under default (Profile::All).
    for (cap, snippet) in expected_snippets {
        let (status, _, raw_coding) = post_mcp_raw(
            &op_rig,
            Some("coding"),
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
            None,
        )
        .await;
        assert_eq!(status, 200, "{cap} op coding: {raw_coding}");
        assert!(
            raw_coding.len() <= 38 << 10,
            "{cap} op coding response {} bytes > 38 KiB",
            raw_coding.len()
        );
        let coding: Value = serde_json::from_str(&raw_coding).expect("json");
        assert_eq!(coding["result"]["isError"], json!(false), "{coding}");
        assert!(
            coding["result"]["_meta"]
                .get("dev.fairlycertain.somewhere/fast")
                .is_none(),
            "{cap} expected on operation path: {coding}"
        );
        assert!(
            coding["result"].get("structuredContent").is_none(),
            "{cap} operation path under Profile::Coding must omit structuredContent: {coding}"
        );
        let text = coding["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert!(
            text.contains(snippet),
            "{cap} op path text missing {snippet:?}: {text}"
        );
        // Under Profile::Coding, rendered workspace.* calls omit the redundant operation
        // resource_link (~285 B); the op_ ID stays in content[0].text and _meta.
        let coding_content = coding["result"]["content"].as_array().expect("content");
        assert!(
            coding_content
                .iter()
                .all(|block| block["type"] != "resource_link"),
            "{cap} operation path under Profile::Coding must omit operation_link: {coding}"
        );
        assert!(
            coding["result"]["_meta"]["dev.fairlycertain.somewhere/operation"].is_string(),
            "{cap} operation path under Profile::Coding must retain operation ID in _meta: {coding}"
        );

        let (status, full) = post_mcp(
            &op_rig,
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
        )
        .await;
        assert_eq!(status, 200, "{cap} op full: {full}");
        assert!(
            full["result"].get("structuredContent").is_some(),
            "{cap} operation path under Profile::All must keep structuredContent: {full}"
        );
        let full_content = full["result"]["content"].as_array().expect("content");
        assert!(
            full_content
                .iter()
                .any(|block| block["type"] == "resource_link"),
            "{cap} operation path under Profile::All must keep operation_link: {full}"
        );
    }

    // 4. Large (>50 KiB) fast read under Profile::Coding stays <= 38 KiB with full sha256 intact.
    let huge_content = "export const row = \"quoted\\tvalue\";\n".repeat(1800);
    let huge_rig = workspace_rig(
        vec![(
            sw_names::WORKSPACE_READ_V1,
            true,
            "Read 1 of 1 files.".into(),
            json!({
                "machine": "local/int-1",
                "root": "app",
                "total_bytes": huge_content.len(),
                "items": [{
                    "path": "src/huge.ts",
                    "exists": true,
                    "sha256": FULL_SHA,
                    "start_line": 1,
                    "end_line": 1800,
                    "total_lines": 1800,
                    "truncated": false,
                    "content": huge_content,
                }]
            }),
        )],
        true,
    )
    .await;
    let (status, _, raw_huge) = post_mcp_raw(
        &huge_rig,
        Some("coding"),
        None,
        "tools/call",
        json!({"name": sw_names::WORKSPACE_READ_V1, "arguments": {}}),
        json!({}),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        raw_huge.len() <= 38 << 10,
        "huge fast read under coding must stay <= 38 KiB, got {} bytes",
        raw_huge.len()
    );
    let huge_json: Value = serde_json::from_str(&raw_huge).expect("json");
    assert!(huge_json["result"].get("structuredContent").is_none());
    let huge_text = huge_json["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(huge_text.contains(FULL_SHA), "{huge_text}");
    assert!(huge_text.ends_with("[truncated to 38 KiB]"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coding_profile_reduces_jsonrpc_response_bytes_on_realistic_read_and_capsule() {
    let ts_source = (1..=80)
        .map(|i| {
            format!(
                "{i:>6}\texport function computeDeskMetric_{i:02}(label: string = \"item-{i:02}\"): Record<string, string> {{\n\
                 {:>6}\t  return {{ id: \"metric_{i:02}\", label, status: \"ok\" }};\n\
                 {:>6}\t}}\n",
                i + 80,
                i + 160
            )
        })
        .collect::<String>();
    let read_payload = json!({
        "machine": "boat/eval-desk-01",
        "root": "ts-desk-app",
        "total_bytes": ts_source.len(),
        "items": [{
            "path": "src/metrics/deskMetrics.ts",
            "exists": true,
            "sha256": FULL_SHA,
            "start_line": 1,
            "end_line": 240,
            "total_lines": 240,
            "truncated": false,
            "content": ts_source,
        }]
    });
    let capsule_payload = json!({
        "machine": "boat/eval-desk-01",
        "root": "ts-desk-app",
        "ecosystems": ["node", "typescript"],
        "package_name": "@desk/ts-desk-app",
        "scripts": {
            "build": "tsc -p tsconfig.build.json",
            "dev": "vite --port 5173",
            "format": "prettier --write .",
            "lint": "eslint \"src/**/*.{ts,tsx}\"",
            "test": "vitest run",
            "test:watch": "vitest",
            "typecheck": "tsc --noEmit"
        },
        "recommended_commands": [
            {"kind": "install", "command": ["pnpm", "install", "--frozen-lockfile"], "note": "pnpm-lock.yaml"},
            {"kind": "typecheck", "command": ["pnpm", "run", "typecheck"], "note": "package.json"},
            {"kind": "lint", "command": ["pnpm", "run", "lint"], "note": "package.json"},
            {"kind": "test", "command": ["pnpm", "run", "test"], "note": "package.json"},
            {"kind": "build", "command": ["pnpm", "run", "build"], "note": "package.json"}
        ],
        "hints": [
            "Prefer pnpm run typecheck and pnpm run test in parallel via workspace.run.v1.",
            "Prettier uses 100-column printWidth; run eslint on touched files in patch verify."
        ],
        "top_entries": [
            ".somewhere/", "README.md", "eslint.config.js", "package.json",
            "pnpm-lock.yaml", "src/", "tests/", "tsconfig.json", "vitest.config.ts"
        ],
        "sub_manifests": ["packages/core/package.json", "packages/ui/package.json"]
    });

    let rig = workspace_rig(
        vec![
            (
                sw_names::WORKSPACE_READ_V1,
                true,
                "Read 1 of 1 files.".into(),
                read_payload,
            ),
            (
                sw_names::WORKSPACE_CAPSULE_V1,
                true,
                "Oriented in ts-desk-app on boat/eval-desk-01: node, typescript; 7 scripts, 5 suggested commands and hints.".into(),
                capsule_payload,
            ),
        ],
        true,
    )
    .await;

    let mut total_before = 0usize;
    let mut total_after = 0usize;
    for cap in [sw_names::WORKSPACE_READ_V1, sw_names::WORKSPACE_CAPSULE_V1] {
        let (s_before, _, raw_before) = post_mcp_raw(
            &rig,
            Some("all"),
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
            None,
        )
        .await;
        let (s_after, _, raw_after) = post_mcp_raw(
            &rig,
            Some("coding"),
            None,
            "tools/call",
            json!({"name": cap, "arguments": {}}),
            json!({}),
            None,
        )
        .await;
        assert_eq!(s_before, 200);
        assert_eq!(s_after, 200);
        let before_val: Value = serde_json::from_str(&raw_before).expect("before json");
        let after_val: Value = serde_json::from_str(&raw_after).expect("after json");
        assert!(before_val["result"].get("structuredContent").is_some());
        assert!(after_val["result"].get("structuredContent").is_none());
        let saved = raw_before.len().saturating_sub(raw_after.len());
        let pct = (saved as f64) * 100.0 / (raw_before.len() as f64);
        let structured_bytes = before_val["result"]["structuredContent"].to_string().len();
        let text_bytes = after_val["result"]["content"][0]["text"]
            .as_str()
            .expect("plain text")
            .len();
        let visible_saved = structured_bytes.saturating_sub(text_bytes);
        let visible_pct = (visible_saved as f64) * 100.0 / (structured_bytes as f64);
        eprintln!(
            "{cap}: rpc before={} B (Profile::All) -> after={} B (Profile::Coding), saved={} B ({pct:.1}%); model-visible structured={} B -> text={} B (saved={} B, {visible_pct:.1}%)",
            raw_before.len(),
            raw_after.len(),
            saved,
            structured_bytes,
            text_bytes,
            visible_saved,
        );
        assert!(
            pct >= 40.0,
            "{cap}: expected >= 40% JSON-RPC byte reduction, got {pct:.1}% ({} -> {})",
            raw_before.len(),
            raw_after.len()
        );
        if cap == sw_names::WORKSPACE_READ_V1 {
            assert!(
                text_bytes < structured_bytes,
                "{cap}: plain text ({text_bytes} B) must be smaller than structuredContent JSON ({structured_bytes} B)"
            );
        }
        total_before += raw_before.len();
        total_after += raw_after.len();
    }
    let total_saved = total_before.saturating_sub(total_after);
    let total_pct = (total_saved as f64) * 100.0 / (total_before as f64);
    eprintln!(
        "combined read+capsule: before={total_before} B -> after={total_after} B, saved={total_saved} B ({total_pct:.1}%)"
    );
    assert!(total_pct >= 45.0);
}

/// `view.read` under `Profile::Coding` answers text alone and lists no output schema; under
/// `Profile::All` and `Profile::Ops` the tool and its answers are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coding_profile_view_read_omits_structured_content_and_output_schema() {
    let rig = workspace_rig(all_nine_workspace_specs(), true).await;

    let view_tool = |tools: &[Value]| {
        tools
            .iter()
            .find(|t| t["name"] == "view.read")
            .cloned()
            .expect("view.read listed")
    };
    let all = view_tool(&list_all_tools(&rig, None).await);
    let ops = view_tool(&list_all_tools(&rig, Some("ops")).await);
    let coding_tools = list_all_tools(&rig, Some("coding")).await;
    let coding = view_tool(&coding_tools);
    assert!(all.get("outputSchema").is_some(), "{all}");
    assert_eq!(
        ops, all,
        "Profile::Ops lists view.read as Profile::All does"
    );
    let mut expected = all.clone();
    expected
        .as_object_mut()
        .expect("a tool")
        .remove("outputSchema");
    assert_eq!(coding, expected, "Profile::Coding drops outputSchema alone");
    let (all_bytes, coding_bytes) = (all.to_string().len(), coding.to_string().len());
    let list_bytes: usize = coding_tools.iter().map(|t| t.to_string().len()).sum();
    eprintln!(
        "view.read tool: all={all_bytes} B coding={coding_bytes} B; coding tools={list_bytes} B"
    );
    assert!(coding_bytes < all_bytes);

    // The rig serves the kernel's Views: operations renders as text under Profile::Coding,
    // registry does not and keeps its header and JSON.
    for view in ["operations", "registry"] {
        for (profile, structured) in [(None, true), (Some("ops"), true), (Some("coding"), false)] {
            let (status, resp) = post_mcp(
                &rig,
                profile,
                "tools/call",
                json!({"name": "view.read", "arguments": {"view": view}}),
                json!({}),
            )
            .await;
            assert_eq!(status, 200, "{resp}");
            let result = &resp["result"];
            assert_eq!(
                result["isError"],
                json!(false),
                "{view} {profile:?}: {resp}"
            );
            assert_eq!(
                result.get("structuredContent").is_some(),
                structured,
                "{view} {profile:?}: {resp}"
            );
            let text = result["content"][0]["text"].as_str().expect("text");
            assert!(text.starts_with(&format!("The {view} View, ")), "{text}");
            if structured {
                let page = &result["structuredContent"];
                assert_eq!(
                    text,
                    format!("{}\n{page}", text.lines().next().unwrap_or_default())
                );
            } else if view == "operations" {
                assert!(!text.contains("\"contract_version\""), "{view}: {text}");
            } else {
                let page: Value = serde_json::from_str(text.split_once('\n').expect("a page").1)
                    .expect("the page as JSON");
                assert_eq!(page["view"], json!(view), "{text}");
            }
        }
        let (status, resp) = post_mcp(
            &rig,
            Some("coding"),
            "tools/call",
            json!({"name": "view.read", "arguments": {"view": view, "describe": true}}),
            json!({}),
        )
        .await;
        assert_eq!(status, 200, "{resp}");
        assert!(resp["result"].get("structuredContent").is_none(), "{resp}");
        let (_, resp) = post_mcp(
            &rig,
            None,
            "tools/call",
            json!({"name": "view.read", "arguments": {"view": view, "describe": true}}),
            json!({}),
        )
        .await;
        assert_eq!(
            resp["result"]["structuredContent"]["view"],
            json!(view),
            "{resp}"
        );
    }
}
