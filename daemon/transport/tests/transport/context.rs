//! Integration tests for end-to-end `ContextId` across HTTP, SSE, ACP, and MCP,
//! plus Observability Phase 1 Item 5 (`F27` lag-bytes resnapshot + live `daemon` View `load` row).

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
};
use sw_transport::{CONTEXT_HEADER, Owner, StreamConfig, Transport, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"ctx-test"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct EchoExec;

impl Execute for EchoExec {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let msg = call.arguments["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let ctx = call.context.as_str().to_owned();
        let mut output = Map::new();
        output.insert("echo".into(), json!(msg));
        output.insert("context".into(), json!(ctx));
        Box::pin(async move {
            Ok(Receipt {
                provider: "echo".into(),
                native: json!({"echo": msg, "context": ctx}),
                output,
                summary: format!("Echoed {msg} in {ctx}."),
                resource_generation: None,
            })
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    daemon: sw_core::Daemon,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start_rig(config: StreamConfig) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("echo");
    let mut decl = CapabilityDecl::new(
        CapabilityName::new("echo.ping.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["message"],"properties":{"message":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(EchoExec)),
        "echo",
    );
    decl.describe.summary = "Echo one message back.".into();
    composer.capability(decl);

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(99)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("forge-ctx.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::with_streams(started.daemon.clone(), config),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));
    Rig {
        _dir: dir,
        socket,
        daemon: started.daemon,
        _stop: stop,
    }
}

async fn http(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let payload = body.map(Value::to_string).unwrap_or_default();
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nX-Sw-API: 1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, body_text) = text.split_once("\r\n\r\n").expect("head/body");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    let decoded = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = String::new();
        let mut rest = body_text;
        while let Some((len_hex, tail)) = rest.split_once("\r\n") {
            let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
            if len == 0 {
                break;
            }
            out.push_str(&tail[..len]);
            rest = &tail[len + 2..];
        }
        out
    } else {
        body_text.to_owned()
    };
    let json = serde_json::from_str(&decoded).unwrap_or_else(|_| json!({"raw": decoded}));
    (status, json)
}

fn intent_body(daemon: &sw_core::Daemon, key: &str, message: &str, context: Option<&str>) -> Value {
    let cap = CapabilityName::new("echo.ping.v1").expect("valid cap");
    let schema = daemon.schema_digest(&cap).expect("schema digest");
    let args = json!({"message": message});
    let digest = sw_digest::digest::<sw_digest::Payload>(&args.to_string()).expect("digest");
    let mut body = json!({
        "contract_version": sw_contract::CONTRACT_VERSION,
        "key": key,
        "capability": "echo.ping.v1",
        "schema": schema,
        "authority": daemon.info().id.to_string(),
        "principal": "example@mac",
        "arguments": args,
        "payload_digest": digest.to_string(),
    });
    if let Some(ctx) = context {
        body["context"] = json!(ctx);
    }
    body
}

async fn open_sse(socket: &Path, path: &str, headers: &[(&str, &str)]) -> UnixStream {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: forge\r\nX-Sw-API: 1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.expect("head");
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).expect("head utf8");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    stream
}

async fn read_sse_until(stream: &mut UnixStream, needle: &str) -> String {
    let mut all = String::new();
    let mut buf = [0u8; 4096];
    while !all.contains(needle) {
        let n = stream.read(&mut buf).await.expect("read sse");
        assert!(n > 0, "sse closed before {needle:?}: {all}");
        all.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_sse_acp_and_mcp_enforce_end_to_end_context_isolation() {
    let rig = start_rig(StreamConfig::default()).await;

    // 1. Conflicting or invalid Context selectors return 400 Bad Request.
    let bad_hdr = intent_body(&rig.daemon, "k-bad", "hi", None);
    let (status, err) = http(
        &rig.socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "INVALID_CTX")],
        Some(&bad_hdr),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_REQUEST_CONTEXT"));

    let conflict_body = intent_body(&rig.daemon, "k-conflict", "hi", Some("personal"));
    let (status, err) = http(
        &rig.socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "work")],
        Some(&conflict_body),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_REQUEST_CONTEXT"));

    let (status, err) = http(
        &rig.socket,
        "GET",
        "/v1/views/generations?context=personal",
        &[(CONTEXT_HEADER, "work")],
        None,
    )
    .await;
    assert_eq!(status, 400, "{err}");

    // 2. Open an SSE stream subscribed strictly to "work" context.
    let mut work_sse = open_sse(&rig.socket, "/v1/events?context=work", &[]).await;

    // 3. Submit identical Intent key in "work" and "personal" -> distinct isolated Operations.
    let work_body = intent_body(&rig.daemon, "shared-key", "from-work", None);
    let (status, work_op) = http(
        &rig.socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "work")],
        Some(&work_body),
    )
    .await;
    assert_eq!(status, 202, "{work_op}");
    let work_id = work_op["id"].as_str().expect("work id").to_owned();

    let personal_body = intent_body(&rig.daemon, "shared-key", "from-personal", Some("personal"));
    let (status, personal_op) = http(
        &rig.socket,
        "POST",
        "/v1/intents",
        &[],
        Some(&personal_body),
    )
    .await;
    assert_eq!(status, 202, "{personal_op}");
    let personal_id = personal_op["id"].as_str().expect("personal id").to_owned();
    assert_ne!(work_id, personal_id);

    // 4. GET /v1/intents/{key} and GET /v1/operations/{id} isolate by Context.
    let (s, got_work) = http(
        &rig.socket,
        "GET",
        "/v1/intents/shared-key",
        &[(CONTEXT_HEADER, "work")],
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(got_work["id"], json!(work_id));

    let (s, got_personal) = http(
        &rig.socket,
        "GET",
        "/v1/intents/shared-key?context=personal",
        &[],
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(got_personal["id"], json!(personal_id));

    // Default context does not see "work" or "personal" key.
    let (s, _) = http(&rig.socket, "GET", "/v1/intents/shared-key", &[], None).await;
    assert_eq!(s, 404);

    // Cross-context GET /v1/operations/{id} returns 404.
    let (s, _) = http(
        &rig.socket,
        "GET",
        &format!("/v1/operations/{work_id}"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(s, 404);

    // Wait for work_id settled frame on work_sse; confirm personal_id never appears!
    let sse_text = read_sse_until(&mut work_sse, &work_id).await;
    assert!(
        !sse_text.contains(&personal_id),
        "work SSE stream leaked personal op {personal_id}:\n{sse_text}"
    );
    drop(work_sse);

    // 5. ACP sessions in different Contexts never cross-contaminate.
    let (s, s_work) = http(
        &rig.socket,
        "POST",
        "/v1/acp",
        &[(CONTEXT_HEADER, "work")],
        Some(&json!({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {}})),
    )
    .await;
    assert_eq!(s, 200, "{s_work}");
    assert_eq!(s_work["result"]["context"], json!("work"));
    let sid_work = s_work["result"]["sessionId"]
        .as_str()
        .expect("work session id")
        .to_owned();

    let (s, s_personal) = http(
        &rig.socket,
        "POST",
        "/v1/acp",
        &[],
        Some(&json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"context": "personal"}})),
    )
    .await;
    assert_eq!(s, 200, "{s_personal}");
    assert_eq!(s_personal["result"]["context"], json!("personal"));
    let sid_personal = s_personal["result"]["sessionId"]
        .as_str()
        .expect("personal session id")
        .to_owned();

    // Using sid_work from personal context is refused 400.
    let (s, cross) = http(
        &rig.socket,
        "POST",
        "/v1/acp",
        &[(CONTEXT_HEADER, "personal")],
        Some(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "session/prompt",
            "params": {"sessionId": sid_work, "capability": "echo.ping.v1", "arguments": {"message": "bad"}}
        })),
    )
    .await;
    assert_eq!(s, 400, "{cross}");

    // Same intentKey across two ACP sessions creates two separate context-bound operations.
    let (s, p_work) = http(
        &rig.socket,
        "POST",
        "/v1/acp",
        &[],
        Some(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "session/prompt",
            "params": {"sessionId": sid_work, "capability": "echo.ping.v1", "arguments": {"message": "w"}, "intentKey": "acp-shared"}
        })),
    )
    .await;
    assert_eq!(s, 200, "{p_work}");
    assert_eq!(p_work["result"]["result"]["context"], json!("work"));

    let (s, p_pers) = http(
        &rig.socket,
        "POST",
        "/v1/acp",
        &[],
        Some(&json!({
            "jsonrpc": "2.0", "id": 5, "method": "session/prompt",
            "params": {"sessionId": sid_personal, "capability": "echo.ping.v1", "arguments": {"message": "p"}, "intentKey": "acp-shared"}
        })),
    )
    .await;
    assert_eq!(s, 200, "{p_pers}");
    assert_eq!(p_pers["result"]["result"]["context"], json!("personal"));
    assert_ne!(
        p_work["result"]["operationId"],
        p_pers["result"]["operationId"]
    );

    // 6. MCP supports session-default X-Sw-Context and per-call `_context` + view `context`.
    let mcp_headers = [
        ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", "echo.ping.v1"),
        (CONTEXT_HEADER, "work"),
    ];
    let (s, mcp_work) = http(
        &rig.socket,
        "POST",
        "/v1/mcp",
        &mcp_headers,
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "mcp-w"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{mcp_work}");
    assert_eq!(
        mcp_work["result"]["structuredContent"]["context"],
        json!("work")
    );

    // Conflicting X-Sw-Context ("work") + `_context: "personal"` is refused rather than silently overridden.
    let (s, mcp_conflict) = http(
        &rig.socket,
        "POST",
        "/v1/mcp",
        &mcp_headers,
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "mcp-p", "_context": "personal"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{mcp_conflict}");
    assert_eq!(
        mcp_conflict["error"]["code"],
        json!(-32602),
        "{mcp_conflict}"
    );
    assert_eq!(
        mcp_conflict["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{mcp_conflict}"
    );

    // Without an explicit X-Sw-Context header, per-call `_context` selects the Context cleanly.
    let mcp_no_ctx_headers = [
        ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", "echo.ping.v1"),
    ];
    let (s, mcp_personal) = http(
        &rig.socket,
        "POST",
        "/v1/mcp",
        &mcp_no_ctx_headers,
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "mcp-p", "_context": "personal"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{mcp_personal}");
    assert_eq!(
        mcp_personal["result"]["structuredContent"]["context"],
        json!("personal")
    );

    rig.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f27_byte_lag_resnapshots_slow_subscriber_and_daemon_load_tracks_live_streams() {
    let rig = start_rig(StreamConfig {
        bucket: 64,
        max_lag_bytes: 256,
        keep_alive: Duration::from_secs(30),
        ..StreamConfig::default()
    })
    .await;

    // Open one SSE subscriber and confirm GET /v1/daemon reports it in load.streams.
    let mut sse = open_sse(&rig.socket, "/v1/events", &[]).await;
    let (status, daemon_view) = http(&rig.socket, "GET", "/v1/daemon", &[], None).await;
    assert_eq!(status, 200, "{daemon_view}");
    let streams = daemon_view["rows"][0]["load"]["streams"]
        .as_array()
        .expect("load.streams");
    assert_eq!(streams.len(), 1, "{daemon_view}");
    assert!(streams[0]["acknowledged"].is_u64());
    assert!(streams[0]["lag_frames"].is_u64());

    // Push several operations without draining the slow SSE subscriber so pending encoded bytes
    // exceed max_lag_bytes (256 bytes); verify deterministic `event: resnapshot`.
    for i in 0..4 {
        let body = intent_body(
            &rig.daemon,
            &format!("lag-{i}"),
            "payload-to-exceed-256-bytes",
            None,
        );
        let (s, op) = http(&rig.socket, "POST", "/v1/intents", &[], Some(&body)).await;
        assert_eq!(s, 202, "{op}");
    }
    let received = read_sse_until(&mut sse, "event: resnapshot").await;
    assert!(
        received.contains("event: resnapshot"),
        "expected resnapshot frame on slow subscriber:\n{received}"
    );

    // Dropping the stream clears it from load.streams once the server sees EOF/drop.
    drop(sse);
    // Trigger one tiny write so the server's stream task observes peer close promptly.
    let body = intent_body(&rig.daemon, "after-drop", "ping", None);
    let _ = http(&rig.socket, "POST", "/v1/intents", &[], Some(&body)).await;
    let mut cleared = false;
    for i in 0..100 {
        let (_, view) = http(&rig.socket, "GET", "/v1/daemon", &[], None).await;
        if view["rows"][0]["load"]["streams"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            cleared = true;
            break;
        }
        // Trigger a feed write so the closed SSE writer observes peer EOF without sleeping.
        let poke = intent_body(&rig.daemon, &format!("after-drop-{i}"), "ping", None);
        let _ = http(&rig.socket, "POST", "/v1/intents", &[], Some(&poke)).await;
        tokio::task::yield_now().await;
    }
    assert!(cleared, "dropped SSE stream must leave daemon load.streams");

    rig.daemon.stop();
}

#[derive(Debug)]
struct StubTerminalHost;

impl sw_transport::TerminalHost for StubTerminalHost {
    fn attach(
        &self,
        _operation: sw_kernel::OperationId,
    ) -> Result<Box<dyn sw_transport::TerminalStream>, sw_kernel::Refusal> {
        struct EmptyStream;
        impl sw_transport::TerminalStream for EmptyStream {
            fn next(
                &mut self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Option<sw_contract::TerminalFrame>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async { None })
            }
        }
        Ok(Box::new(EmptyStream))
    }

    fn write<'a>(
        &'a self,
        _operation: sw_kernel::OperationId,
        _input: sw_contract::TerminalInput,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), sw_kernel::Refusal>> + Send + 'a>,
    > {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Debug)]
struct StubRemoteCatalogue {
    remote_id: sw_kernel::OperationId,
    remote: sw_core::Remote,
}

impl sw_core::Catalogue for StubRemoteCatalogue {
    fn part<'a>(
        &'a self,
        _daemon: &'a sw_core::Daemon,
        _view: &'a str,
        _now: jiff::Timestamp,
    ) -> sw_core::PartFuture<'a> {
        Box::pin(async { None })
    }

    fn relay(&self, _owner: &str) -> Result<Arc<dyn sw_core::OutputReader>, sw_kernel::Refusal> {
        Err(sw_kernel::Refusal::new(
            sw_kernel::Code::Failed,
            sw_kernel::Reason::new("SW_OUTPUT_UNAVAILABLE"),
            "no relay in test",
        ))
    }

    fn remote<'a>(
        &'a self,
        _daemon: &'a sw_core::Daemon,
        id: sw_kernel::OperationId,
    ) -> sw_core::RemoteFuture<'a> {
        let found = (id == self.remote_id).then(|| self.remote.clone());
        Box::pin(async move { found })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_closes_terminal_mcp_cancel_and_replicated_cross_context_gaps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let now: jiff::Timestamp = "2026-11-28T01:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(now));

    let build_composer = || {
        let mut composer = Composer::new();
        composer.adapter("echo");
        let mut decl = CapabilityDecl::new(
            CapabilityName::new("echo.ping.v1").expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["message"],"properties":{"message":{"type":"string"}}}"#,
            )
            .expect("in"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
            Effect::RepeatableRead(Arc::new(EchoExec)),
            "echo",
        );
        decl.describe.summary = "Echo one message back.".into();
        composer.capability(decl);
        composer
    };

    // Build a genuine OperationRead in context "acme" on a peer daemon to feed Remote::Replicated.
    let peer_comp = build_composer().compose(1).expect("peer compose");
    let peer = driver::open(
        &peer_comp,
        Open {
            path: &dir.path().join("remote.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(202)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("peer open");
    let peer_outcome = peer
        .daemon
        .submit(sw_kernel::Intent {
            key: sw_kernel::IntentKey::new("remote-acme-key").expect("key"),
            capability: CapabilityName::new("echo.ping.v1").expect("cap"),
            arguments: json!({"message": "remote-secret"}),
            principal: Principal::Person("example@mac".into()),
            delegation: None,
            parent: None,
            expires: None,
            preconditions: Vec::new(),
            context: "acme".parse().expect("ctx"),
        })
        .await
        .expect("peer submit");
    let remote_op_id = match peer_outcome {
        sw_kernel::Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected accepted peer op, got {other:?}"),
    };
    let remote_read = peer
        .daemon
        .operation(remote_op_id)
        .await
        .expect("peer op read")
        .expect("peer op present");
    let remote_authority = peer.daemon.info().id;
    peer.daemon.stop();

    let remote = sw_core::Remote::Replicated {
        authority: remote_authority,
        epoch: sw_kernel::Epoch::FIRST,
        read: Box::new(remote_read),
    };
    let catalogue = Arc::new(StubRemoteCatalogue {
        remote_id: remote_op_id,
        remote,
    });

    let mut composer = build_composer();
    composer.catalogue(catalogue);
    let comp = composer.compose(1).expect("compose");

    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(101)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("forge-remed.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_terminals(Arc::new(StubTerminalHost)),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // Create a local Operation in context "work".
    let work_body = intent_body(&started.daemon, "k-work-1", "hi-work", None);
    let (status, work_op) = http(
        &socket,
        "POST",
        "/v1/intents",
        &[(CONTEXT_HEADER, "work")],
        Some(&work_body),
    )
    .await;
    assert_eq!(status, 202, "{work_op}");
    let work_id = work_op["id"].as_str().expect("work id").to_owned();

    // 1. Terminal stream and input return 404 when called from a different context ("personal").
    let (s, err) = http(
        &socket,
        "GET",
        &format!("/v1/terminal/{work_id}"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(s, 404, "cross-context terminal stream must 404: {err}");
    let (s, err) = http(
        &socket,
        "POST",
        &format!("/v1/terminal/{work_id}"),
        &[(CONTEXT_HEADER, "personal")],
        Some(&json!({"kind": "eof"})),
    )
    .await;
    assert_eq!(s, 404, "cross-context terminal write must 404: {err}");
    // Same context ("work") succeeds (204).
    let (s, _) = http(
        &socket,
        "POST",
        &format!("/v1/terminal/{work_id}"),
        &[(CONTEXT_HEADER, "work")],
        Some(&json!({"kind": "eof"})),
    )
    .await;
    assert_eq!(s, 204);

    // 2. MCP tools/call `kernel.operation.cancel.v1` from "personal" refuses "work" Operation.
    let (s, mcp_cancel) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", sw_names::KERNEL_OPERATION_CANCEL_V1),
            (CONTEXT_HEADER, "personal"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": sw_names::KERNEL_OPERATION_CANCEL_V1,
                "arguments": {"operation": work_id}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{mcp_cancel}");
    assert_eq!(
        mcp_cancel["result"]["isError"],
        json!(true),
        "cross-context MCP cancel must fail: {mcp_cancel}"
    );
    assert_eq!(
        mcp_cancel["result"]["_meta"]["dev.fairlycertain.somewhere/error"]["reason"],
        json!("SW_OPERATION_UNKNOWN"),
        "{mcp_cancel}"
    );

    // 3. Replicated GET /v1/operations/{id} and /v1/operations/{id}/journal enforce context.
    let (s, ok_remote) = http(
        &socket,
        "GET",
        &format!("/v1/operations/{remote_op_id}"),
        &[(CONTEXT_HEADER, "acme")],
        None,
    )
    .await;
    assert_eq!(
        s, 200,
        "same-context remote op read must succeed: {ok_remote}"
    );

    let (s, denied_remote) = http(
        &socket,
        "GET",
        &format!("/v1/operations/{remote_op_id}"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(
        s, 404,
        "cross-context remote op read must 404: {denied_remote}"
    );

    let (s, denied_journal) = http(
        &socket,
        "GET",
        &format!("/v1/operations/{remote_op_id}/journal"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(
        s, 404,
        "cross-context remote journal SSE must 404: {denied_journal}"
    );

    // 4. `export` View enforces context ownership (no payload or SW_EXPORT_BUDGET leak).
    let (s, ok_export) = http(
        &socket,
        "GET",
        &format!("/v1/views/export?operation={work_id}&format=atif"),
        &[(CONTEXT_HEADER, "work")],
        None,
    )
    .await;
    assert_eq!(s, 200, "same-context export must succeed: {ok_export}");
    let (s, denied_export) = http(
        &socket,
        "GET",
        &format!("/v1/views/export?operation={work_id}&format=atif&bytes=1"),
        &[(CONTEXT_HEADER, "personal")],
        None,
    )
    .await;
    assert_eq!(
        s, 404,
        "cross-context export must 404 (not leak payload or SW_EXPORT_BUDGET): {denied_export}"
    );
    assert_eq!(
        denied_export["error"]["reason"],
        json!("SW_OPERATION_UNKNOWN"),
        "{denied_export}"
    );

    let _ = stop.send(());
    started.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_and_acp_enforce_allowed_contexts_and_refuse_conflicting_headers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("echo");
    let mut decl = CapabilityDecl::new(
        CapabilityName::new("echo.ping.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["message"],"properties":{"message":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(EchoExec)),
        "echo",
    );
    decl.describe.summary = "Echo one message back.".into();
    composer.capability(decl);

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(77)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let allowed = sw_transport::AllowedContexts::new(Some(std::collections::BTreeSet::from([
        "work".parse().expect("work"),
        "personal".parse().expect("personal"),
    ])));
    let socket = dir.path().join("sw-ctx-allow.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_shared_allowed_contexts(allowed.clone()),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // (a) Unconfigured `_context` rejected on MCP tools/call, view.read, resources/read, and ACP.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "echo.ping.v1"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "hi", "_context": "unconfigured"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "sw://views/generations?_context=unconfigured"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "uri": "sw://views/generations?_context=unconfigured"
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "view.read"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "view.read",
                "arguments": {"view": "generations", "_context": "unconfigured"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    let (s, acp_denied) = http(
        &socket,
        "POST",
        "/v1/acp",
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/new",
            "params": {"context": "unconfigured"}
        })),
    )
    .await;
    assert_eq!(s, 400, "{acp_denied}");
    assert_eq!(
        acp_denied["error"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{acp_denied}"
    );

    // (b) Conflicting X-Sw-Context header vs MCP `_context` rejected on tools/call & resources/read.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "echo.ping.v1"),
            (CONTEXT_HEADER, "work"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "hi", "_context": "personal"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "sw://views/generations?_context=personal"),
            (CONTEXT_HEADER, "work"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "uri": "sw://views/generations?_context=personal"
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    // (c) Configured `_context` matching X-Sw-Context succeeds on tools/call & resources/read.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "echo.ping.v1"),
            (CONTEXT_HEADER, "work"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "ok", "_context": "work"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");
    assert_eq!(
        resp["result"]["structuredContent"]["context"],
        json!("work")
    );

    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "sw://views/generations?_context=work"),
            (CONTEXT_HEADER, "work"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "uri": "sw://views/generations?_context=work"
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert!(resp.get("error").is_none(), "{resp}");

    // (d) Live allow-list update removing "personal" immediately takes effect across HTTP & MCP.
    allowed.replace(Some(std::collections::BTreeSet::from(["work"
        .parse()
        .expect("work")])));
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "echo.ping.v1"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "echo.ping.v1",
                "arguments": {"message": "stale", "_context": "personal"}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_CONTEXT"),
        "{resp}"
    );

    let _ = stop.send(());
    started.daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_view_query_validation_rejects_unknown_params_on_http_and_mcp() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("echo");
    let mut decl = CapabilityDecl::new(
        CapabilityName::new("echo.ping.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["message"],"properties":{"message":{"type":"string"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(EchoExec)),
        "echo",
    );
    decl.describe.summary = "Echo one message back.".into();
    composer.capability(decl);
    composer.fold(sw_kernel::ViewDecl::new(
        sw_kernel::FoldSpec {
            view: "machines".into(),
            key: "/name".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("echo.ping.v1").expect("cap"),
        "/machines",
    ));

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(88)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("sw-view-args.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // 1. Unknown query param on HTTP `/v1/views/machines?bogus=1` returns 400 SW_REQUEST_QUERY.
    let (s, err) = http(&socket, "GET", "/v1/views/machines?bogus=1", &[], None).await;
    assert_eq!(s, 400, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_REQUEST_QUERY"), "{err}");
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("bogus") && m.contains("machines")),
        "{err}"
    );

    // 2. Unknown query param on HTTP `/v1/views/daemon?bogus=1` also returns 400 SW_REQUEST_QUERY.
    let (s, err) = http(&socket, "GET", "/v1/views/daemon?bogus=1", &[], None).await;
    assert_eq!(s, 400, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_REQUEST_QUERY"), "{err}");

    // 3. Unknown View name still returns 404 SW_VIEW_UNKNOWN even with extra query params.
    let (s, err) = http(&socket, "GET", "/v1/views/doesnotexist?bogus=1", &[], None).await;
    assert_eq!(s, 404, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_VIEW_UNKNOWN"), "{err}");

    // 4. Legitimate documented query params continue to work.
    for path in [
        "/v1/views/operations?limit=10&states=running&after_seq=0",
        "/v1/views/operations?order=newest&before_seq=9&limit=10",
        "/v1/views/machines?machine=local/m1&refresh=true",
        "/v1/views/registry?terms=ping&domain=echo",
        "/v1/views/generations?context=work",
    ] {
        let (s, ok) = http(&socket, "GET", path, &[], None).await;
        assert_eq!(s, 200, "expected 200 for {path}, got: {ok}");
    }

    // 5. MCP `view.read` with an unknown arg returns a structured SW_REQUEST_QUERY error.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "view.read"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "view.read",
                "arguments": {"view": "machines", "arguments": {"bogus": "1"}}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["result"]["isError"], json!(true), "{resp}");
    assert_eq!(
        resp["result"]["_meta"]["dev.fairlycertain.somewhere/error"]["reason"],
        json!("SW_REQUEST_QUERY"),
        "{resp}"
    );
    assert!(
        resp["result"]["content"][0]["text"]
            .as_str()
            .is_some_and(|t| t.contains("bogus")),
        "{resp}"
    );

    // 6. MCP `resources/read` with an unknown arg is rejected with SW_REQUEST_QUERY.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "resources/read"),
            ("Mcp-Name", "sw://views/machines?bogus=1"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "resources/read",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "uri": "sw://views/machines?bogus=1"
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(
        resp["error"]["data"]["reason"],
        json!("SW_REQUEST_QUERY"),
        "{resp}"
    );

    // 7. MCP `view.read` with legitimate args (`limit`, `refresh`) succeeds.
    let (s, resp) = http(
        &socket,
        "POST",
        "/v1/mcp",
        &[
            ("MCP-Protocol-Version", sw_transport::mcp::REVISION),
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", "view.read"),
        ],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": sw_transport::mcp::REVISION},
                "name": "view.read",
                "arguments": {"view": "operations", "arguments": {"limit": "10"}}
            }
        })),
    )
    .await;
    assert_eq!(s, 200, "{resp}");
    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");

    let _ = stop.send(());
    started.daemon.stop();
}

/// A file sent inside the arguments is refused for its size, with where files go instead, and
/// not as arguments of the wrong form.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_the_limit_says_so_and_names_the_file_commands() {
    let rig = start_rig(StreamConfig::default()).await;
    let body = intent_body(&rig.daemon, "big", &"x".repeat(8 << 20), None);
    let (status, err) = http(&rig.socket, "POST", "/v1/intents", &[], Some(&body)).await;
    assert_eq!(status, 400, "{err}");
    assert_eq!(err["error"]["reason"], json!("SW_REQUEST_BODY_LIMIT"));
    assert!(
        err["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("8 MiB")),
        "{err}"
    );
    assert!(err.to_string().contains("sw machine cp"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn machines_view_filters_context_before_pagination() {
    #[derive(Debug)]
    struct PublishExec;
    impl Execute for PublishExec {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let output = call.arguments.as_object().cloned().unwrap_or_default();
            Box::pin(async move {
                Ok(Receipt {
                    provider: "pub".into(),
                    native: json!({"ok": true}),
                    output,
                    summary: "published".into(),
                    resource_generation: None,
                })
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-12-27T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("pub");
    let decl = CapabilityDecl::new(
        CapabilityName::new("pub.machine.v1").expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["rows"],"properties":{"rows":{"type":"array"}}}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(PublishExec)),
        "pub",
    );
    composer.capability(decl);
    composer.fold(sw_kernel::ViewDecl::new(
        sw_kernel::FoldSpec {
            view: "machines".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("pub.machine.v1").expect("cap"),
        "/rows",
    ));

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(123)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    // Seed 2 hidden cross-context (`work`) rows followed by 2 visible (`ops`) rows in one fold page.
    let args = json!({
        "rows": [
            {"machine": "local/a-hidden-1", "provider_instance": "local", "context": "work"},
            {"machine": "local/b-hidden-2", "provider_instance": "local", "context": "work"},
            {"machine": "local/c-visible-1", "provider_instance": "local", "context": "ops"},
            {"machine": "local/d-visible-2", "provider_instance": "local", "context": "ops"},
        ]
    });
    let submitted = started
        .daemon
        .submit(sw_kernel::Intent {
            principal: Principal::Person("example@mac".into()),
            delegation: None,
            parent: None,
            key: sw_kernel::IntentKey::new("seed-machines").expect("key"),
            capability: CapabilityName::new("pub.machine.v1").expect("cap"),
            arguments: args,
            expires: None,
            preconditions: Vec::new(),
            context: "default".parse().expect("ctx"),
        })
        .await
        .expect("submit");
    let op = match submitted {
        sw_kernel::Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected submit: {other:?}"),
    };
    let mut changes = started.daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Some(read) = started.daemon.operation(op).await.expect("op")
            && read.record.settled()
        {
            assert_eq!(read.record.state.as_str(), "succeeded");
            break;
        }
        assert!(changes.changed().await.is_ok());
    }

    let socket = dir.path().join("forge-page.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    let (status, page) = http(
        &socket,
        "GET",
        "/v1/views/machines?rows=2",
        &[(CONTEXT_HEADER, "ops")],
        None,
    )
    .await;
    assert_eq!(status, 200, "{page}");
    let names: Vec<&str> = page["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| r["current"]["machine"].as_str().expect("machine"))
        .collect();
    assert_eq!(names, vec!["local/c-visible-1", "local/d-visible-2"]);
    assert_eq!(page["omissions"]["rows"], json!(0));
    assert!(page["omissions"]["continuation"].is_null());

    let _ = stop.send(());
    started.daemon.stop();
}
