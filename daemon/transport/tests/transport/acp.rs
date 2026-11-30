//! Integration tests for the Editor Protocol Adapter (ACP at `POST /v1/acp`, Slice 8 / M8).

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
};
use sw_transport::{Owner, Transport, acp, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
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
        let mut output = Map::new();
        output.insert("echo".into(), json!(msg));
        Box::pin(async move {
            Ok(Receipt {
                provider: "echo".into(),
                native: json!({"echo": msg}),
                output,
                summary: format!("Echoed {msg}."),
                resource_generation: None,
            })
        })
    }
}

async fn post_acp(socket: &Path, body: Value) -> Value {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let payload = body.to_string();
    let req = format!(
        "POST /v1/acp HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nContent-Type: application/json\r\nX-Sw-API: 1\r\nContent-Length: {}\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer = String::from_utf8(answer).expect("utf-8");
    let (head, resp_body) = answer.split_once("\r\n\r\n").expect("head and body");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    assert_eq!(status, 200, "unexpected status {status}: {resp_body}");
    serde_json::from_str(resp_body).unwrap_or_else(|e| panic!("invalid json: {e}: {resp_body}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acp_initialize_session_new_prompt_and_view_read_work_from_registry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-21T12:00:00Z".parse().expect("ts"),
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
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("forge-acp.sock");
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

    // 1. initialize reports pinned protocol Generation acp@2026-07-28.
    let init = post_acp(
        &socket,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], json!(acp::REVISION));
    assert_eq!(
        init["result"]["protocolGeneration"],
        json!(format!("{}@{}", acp::GENERATION, acp::REVISION))
    );

    // 2. session/new generates availableCommands straight from the registry View.
    let sess = post_acp(
        &socket,
        json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "/repo"}}),
    )
    .await;
    let session_id = sess["result"]["sessionId"]
        .as_str()
        .expect("sessionId")
        .to_owned();
    let cmds = sess["result"]["availableCommands"]
        .as_array()
        .expect("commands");
    assert!(
        cmds.iter().any(|c| c["name"] == "echo.ping.v1"),
        "expected echo.ping.v1 in {cmds:?}"
    );

    // 3. session/prompt invokes capability through kernel Intent -> Operation.
    let call = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "capability": "echo.ping.v1",
                "arguments": {"message": "hello-acp"},
                "intentKey": "acp-echo-1"
            }
        }),
    )
    .await;
    assert_eq!(call["result"]["stopReason"], json!("end_turn"));
    assert_eq!(call["result"]["result"]["echo"], json!("hello-acp"));

    // 4. session/prompt also reads Views through the same endpoint.
    let view = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "view": "registry"
            }
        }),
    )
    .await;
    assert_eq!(view["result"]["stopReason"], json!("end_turn"));
    assert_eq!(view["result"]["view"], json!("registry"));

    // 5. Unknown capability returns typed JSON-RPC refusal (-32000).
    let unknown = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "capability": "does.not.exist.v1",
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(unknown["error"]["code"], json!(-32000));
    assert_eq!(
        unknown["error"]["data"]["reason"],
        json!("SW_CAPABILITY_UNKNOWN")
    );

    let _ = stop.send(());
    started.daemon.stop();
}
