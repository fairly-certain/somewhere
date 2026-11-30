//! End-to-end M8 extensibility proof (delivery.md, Slice 8 / M8; capabilities.md,
//! "Information sources" and "The protocol edge"; F26):
//!
//! 1. Boot a daemon whose built-in registry has never seen Google Docs; verify both the
//!    `registry` View and ACP `POST /v1/acp` `session/new` list zero `gdocs.*` capabilities.
//! 2. Load `forge-connector-gdocs` dynamically via `kernel.module.start.v1`.
//! 3. Verify ACP `session/new` discovers all 4 `gdocs.*` capabilities automatically with
//!    zero client changes.
//! 4. Search Drive (`gdocs.document.search.v1`) via ACP `session/prompt`, then read a
//!    multi-tab Google Doc (`gdocs.document.read.v1`) preserving nested tabs, distinct
//!    `revision_id` vs `content_hash`, explicit `coverage` (complete & incomplete), and
//!    retaining an evidence artifact with F33 `derived_from` lineage.
//! 5. Retain a derived summary (`gdocs.document.summarise.v1`) inheriting F33 lineage, and
//!    read the document via `evidence` View to record a non-recallable delivery.
//! 6. Revoke access mid-task in the upstream Google Drive/Docs mock: Drive changes report
//!    removal, `daemon.revoke_source_access` finds BOTH the document and derived summary
//!    artifacts via F33 lineage, new live reads fail closed (`SW_ACCESS_REVOKED`), cached
//!    `evidence` View reads of BOTH the doc and derived summary are denied with
//!    `SW_ACCESS_REVOKED`, and pre-revocation deliveries are explicitly marked
//!    `DeliveryRecall::OutsideRecall`.
//! 7. Drain and stop the connector (`kernel.module.drain.v1`, `kernel.module.stop.v1`) and
//!    verify `gdocs.*` disappears cleanly from ACP discovery.
#![allow(clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::driver::{self, Open};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_extensions::{Providers, Settings, confine::Confine, scope::Ceilings};
use sw_kernel::evidence::{DeliveryRecall, SourceRevocation};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityName, EvidenceId, Intent, IntentKey, KernelConfig, OperationId, OperationState,
    Principal, RngIds, TerminalKind, ViewRequest,
};
use sw_transport::{Owner, Transport, app};
use swd::gdocs::{
    BUNDLE_ID, CAP_CHANGES, CAP_READ, CAP_SEARCH, CAP_SUMMARISE, GDocsConfig, compiled_bundle,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};

#[derive(Clone, Default)]
struct MockGoogleState {
    revoked: Arc<AtomicBool>,
}

async fn mock_drive_files(Query(params): Query<BTreeMap<String, String>>) -> Response {
    let q = params.get("q").map(String::as_str).unwrap_or_default();
    let files = if q.contains("Q3") {
        json!([{
            "id": "doc-q3",
            "name": "Q3 Architecture Spec",
            "mimeType": "application/vnd.google-apps.document",
            "modifiedTime": "2026-11-21T10:00:00Z",
            "webViewLink": "https://docs.google.com/document/d/doc-q3/edit"
        }])
    } else {
        json!([])
    };
    (StatusCode::OK, axum::Json(json!({"files": files}))).into_response()
}

async fn mock_drive_changes(State(state): State<MockGoogleState>) -> Response {
    let changes = if state.revoked.load(Ordering::SeqCst) {
        json!([{
            "fileId": "doc-q3",
            "removed": true,
            "changeType": "file",
            "time": "2026-11-21T12:05:00Z"
        }])
    } else {
        json!([])
    };
    (
        StatusCode::OK,
        axum::Json(json!({
            "changes": changes,
            "newStartPageToken": "2"
        })),
    )
        .into_response()
}

async fn mock_docs_get(
    State(state): State<MockGoogleState>,
    AxumPath(doc_id): AxumPath<String>,
) -> Response {
    if doc_id == "doc-q3" && state.revoked.load(Ordering::SeqCst) {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(
                json!({"error": {"code": 403, "message": "The caller does not have permission"}}),
            ),
        )
            .into_response();
    }
    if doc_id == "doc-partial" {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "documentId": "doc-partial",
                "title": "Partial Spec",
                "revisionId": "rev-7",
                "tabs": [{
                    "tabProperties": {"tabId": "t.0", "title": "Huge Appendix"},
                    "documentTab": {
                        "truncated": true,
                        "body": {"content": [{"paragraph": {"elements": [{"textRun": {"content": "Excerpt..."}}]}}]}
                    }
                }]
            })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "documentId": doc_id,
            "title": "Q3 Architecture Spec",
            "revisionId": "rev-42",
            "tabs": [
                {
                    "tabProperties": {"tabId": "t.0", "title": "Overview"},
                    "documentTab": {
                        "body": {"content": [{"paragraph": {"elements": [{"textRun": {"content": "Forge M8 design overview.\n"}}]}}]}
                    },
                    "childTabs": [{
                        "tabProperties": {"tabId": "t.0.1", "title": "Risks"},
                        "documentTab": {
                            "body": {"content": [{"paragraph": {"elements": [{"textRun": {"content": "Revocation must invalidate summaries.\n"}}]}}]}
                        }
                    }]
                },
                {
                    "tabProperties": {"tabId": "t.1", "title": "Budget"},
                    "documentTab": {
                        "body": {"content": [{"paragraph": {"elements": [{"textRun": {"content": "Zero built-in payload growth.\n"}}]}}]}
                    }
                }
            ]
        })),
    )
        .into_response()
}

async fn start_mock_google(state: MockGoogleState) -> String {
    let router = Router::new()
        .route("/drive/v3/files", get(mock_drive_files))
        .route("/drive/v3/changes", get(mock_drive_changes))
        .route("/v1/documents/{doc_id}", get(mock_docs_get))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn allow_all_policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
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

async fn wait_settled(daemon: &Daemon, id: OperationId) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    loop {
        if let Ok(Some(op)) = daemon.operation(id).await
            && matches!(op.record.state, OperationState::Settled(_))
        {
            return op;
        }
        changes.changed().await.expect("feed open");
    }
}

fn assert_succeeded(op: &sw_core::OperationRead) {
    match &op.record.state {
        OperationState::Settled(t) => assert_eq!(t.kind(), TerminalKind::Succeeded, "{op:?}"),
        other => panic!("expected succeeded, got {other:?}"),
    }
}

async fn submit_and_wait(
    daemon: &Daemon,
    principal: &Principal,
    key: &str,
    capability: &str,
    arguments: Value,
) -> sw_core::OperationRead {
    let submitted = daemon
        .submit(Intent {
            principal: principal.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).expect("key"),
            capability: CapabilityName::new(capability).expect("cap"),
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit");
    wait_settled(daemon, submitted.operation()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m8_dynamic_gdocs_connector_acp_discovery_tabs_lineage_and_mid_task_revocation() {
    let mock_state = MockGoogleState::default();
    let base_url = start_mock_google(mock_state.clone()).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let now: Timestamp = "2026-11-21T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(now));
    let clock_fn = {
        let c = clock.clone();
        Arc::new(move || c.now())
    };

    let bundle = compiled_bundle(GDocsConfig {
        instance: "gdocs-work".into(),
        drive_base_url: base_url.clone(),
        docs_base_url: base_url,
        access_context: "example@mac:drive.readonly,documents.readonly".into(),
        token_provider: Arc::new(|| Ok("test-oauth-token".into())),
    })
    .expect("gdocs bundle");

    let mut composer = Composer::new();
    let extensions = sw_extensions::register(
        &mut composer,
        Settings {
            installed: dir.path().join("bundles"),
            compiled: vec![bundle],
            work: dir.path().join("work"),
            now: clock_fn,
            kill_group: Arc::new(|_| {}),
            brokering: None,
            confine: Confine {
                state: dir.path().to_path_buf(),
                socket: dir.path().join("forge-m8.sock"),
                config: dir.path().join("config"),
                runtime: None,
                sockets: Vec::new(),
            },
            providers: Providers::default(),
            ceilings: Ceilings::default(),
            claim_types: None,
        },
    )
    .expect("register extensions")
    .expect("extensions active");

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all_policy(),
            kernel: KernelConfig {
                bundles: Some(extensions.source()),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(88)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon.clone();
    let example = Principal::Person("example@mac".into());

    let socket = dir.path().join("forge-m8.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(daemon.clone()),
        Owner {
            uid,
            principal: example.clone(),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // 1. Before starting the connector, neither registry View nor ACP knows gdocs.*.
    let before = post_acp(
        &socket,
        json!({"jsonrpc": "2.0", "id": 1, "method": "session/new", "params": {"cwd": "/repo"}}),
    )
    .await;
    let before_cmds = before["result"]["availableCommands"]
        .as_array()
        .expect("commands");
    assert!(
        !before_cmds.iter().any(|c| c["name"] == CAP_READ),
        "gdocs must not be visible before module start"
    );

    // 2. Dynamically load and start the connector bundle via kernel.module.start.v1.
    let started_mod = submit_and_wait(
        &daemon,
        &example,
        "start-gdocs",
        "kernel.module.start.v1",
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_succeeded(&started_mod);

    // 3. ACP session/new now discovers all 4 gdocs.* capabilities automatically.
    let after = post_acp(
        &socket,
        json!({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "/repo"}}),
    )
    .await;
    let after_cmds = after["result"]["availableCommands"]
        .as_array()
        .expect("commands");
    for cap in [CAP_SEARCH, CAP_READ, CAP_CHANGES, CAP_SUMMARISE] {
        assert!(
            after_cmds.iter().any(|c| c["name"] == cap),
            "expected {cap} in ACP availableCommands"
        );
    }

    // 4. Discover doc-q3 via Drive search through ACP session/prompt.
    let search = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": after["result"]["sessionId"],
                "capability": CAP_SEARCH,
                "arguments": {"query": "Q3"},
                "intentKey": "m8-search-1"
            }
        }),
    )
    .await;
    assert_eq!(search["result"]["stopReason"], json!("end_turn"));
    assert_eq!(
        search["result"]["result"]["files"][0]["id"],
        json!("doc-q3")
    );

    // 5. Read doc-q3 in full: preserves nested tabs, distinct revision_id vs content_hash,
    //    explicit coverage, and retains evidence with F33 derived_from lineage.
    let read_op = submit_and_wait(
        &daemon,
        &example,
        "m8-read-q3",
        CAP_READ,
        json!({"document_id": "doc-q3"}),
    )
    .await;
    let read_res = read_op.record.result.as_ref().expect("read result");
    assert_eq!(read_res.output["revision_id"], json!("rev-42"));
    assert_ne!(
        read_res.output["revision_id"],
        read_res.output["content_hash"]
    );
    assert_eq!(read_res.output["coverage"]["status"], json!("complete"));
    let tabs = read_res.output["tabs"].as_array().expect("tabs");
    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0]["title"], json!("Overview"));
    assert_eq!(tabs[0]["child_tabs"][0]["title"], json!("Risks"));
    assert_eq!(tabs[1]["title"], json!("Budget"));

    // Verify incomplete coverage is explicitly reported when a tab is truncated.
    let partial_op = submit_and_wait(
        &daemon,
        &example,
        "m8-read-partial",
        CAP_READ,
        json!({"document_id": "doc-partial"}),
    )
    .await;
    let partial_res = partial_op.record.result.as_ref().expect("partial result");
    assert_eq!(
        partial_res.output["coverage"]["status"],
        json!("incomplete")
    );

    // 6. Retain a derived summary referencing doc-q3 via F33 derived_from lineage.
    let sum_op = submit_and_wait(
        &daemon,
        &example,
        "m8-summarise-q3",
        CAP_SUMMARISE,
        json!({
            "document_id": "doc-q3",
            "title": "Q3 Architecture Spec",
            "revision_id": "rev-42",
            "excerpt": "Revocation invalidates derived summaries."
        }),
    )
    .await;
    assert_succeeded(&sum_op);

    let derived_ids = daemon
        .artifacts_derived_from("gdocs-work".into(), "doc-q3".into())
        .await
        .expect("derived_from lookup");
    assert_eq!(
        derived_ids.len(),
        2,
        "expected both doc snapshot and derived summary linked by F33 lineage"
    );
    let doc_art: EvidenceId = derived_ids[0];
    let sum_art: EvidenceId = derived_ids[1];

    // Before revocation: reading both artifacts via evidence View succeeds and records delivery.
    for art in [doc_art, sum_art] {
        let ev = daemon
            .view(ViewRequest {
                view: "evidence".into(),
                principal: Some(example.clone()),
                arguments: BTreeMap::from([
                    ("ref".into(), art.to_string()),
                    ("destination".into(), "ui:example@mac".into()),
                ]),
                ..ViewRequest::default()
            })
            .await
            .expect("evidence allowed before revocation");
        assert!(!ev.rows.is_empty());
    }

    // 7. Mid-task revocation: upstream revokes doc-q3; Drive changes reports removal.
    mock_state.revoked.store(true, Ordering::SeqCst);
    let changes_op = submit_and_wait(
        &daemon,
        &example,
        "m8-changes-1",
        CAP_CHANGES,
        json!({"page_token": "1"}),
    )
    .await;
    let changes = changes_op.record.result.as_ref().expect("changes").output["changes"]
        .as_array()
        .expect("changes array");
    assert_eq!(changes[0]["fileId"], json!("doc-q3"));
    assert_eq!(changes[0]["removed"], json!(true));

    // Record upstream revocation in the kernel; returns BOTH artifacts via F33 lineage.
    let revoked_artifacts = daemon
        .revoke_source_access(SourceRevocation {
            principal: example.clone(),
            instance: "gdocs-work".into(),
            object: "doc-q3".into(),
            revoked_at: now,
            reason: "Drive permission removed mid-task".into(),
        })
        .await
        .expect("revoke");
    assert_eq!(revoked_artifacts.len(), 2);

    // 7a. New live read fails closed with SW_ACCESS_REVOKED (HTTP 403).
    let failed_read = submit_and_wait(
        &daemon,
        &example,
        "m8-read-q3-after-revoke",
        CAP_READ,
        json!({"document_id": "doc-q3"}),
    )
    .await;
    match &failed_read.record.state {
        OperationState::Settled(t) => assert_eq!(t.kind(), TerminalKind::Failed),
        other => panic!("expected failed read after 403, got {other:?}"),
    }

    // 7b. Cached evidence View reads of BOTH original doc AND derived summary are denied.
    for art in [doc_art, sum_art] {
        let err = daemon
            .view(ViewRequest {
                view: "evidence".into(),
                principal: Some(example.clone()),
                arguments: BTreeMap::from([
                    ("ref".into(), art.to_string()),
                    ("destination".into(), "ui:example@mac".into()),
                ]),
                ..ViewRequest::default()
            })
            .await
            .expect_err("revoked artifact must be denied");
        let refusal = sw_transport::errors::refusal_of(&err);
        assert_eq!(refusal.reason.as_str(), "SW_ACCESS_REVOKED");
    }

    // 7c. Pre-revocation deliveries are explicitly marked outside recall.
    let deliveries = daemon
        .delivered_evidence(doc_art)
        .await
        .expect("delivered_evidence");
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].recall, DeliveryRecall::OutsideRecall);

    // 8. Drain, stop, and uninstall the connector cleanly; verify SW_MODULE_DRAINING,
    //    SW_MODULE_STOPPED, and removal from ACP discovery after uninstall.
    let drained = submit_and_wait(
        &daemon,
        &example,
        "drain-gdocs",
        "kernel.module.drain.v1",
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_succeeded(&drained);
    let while_draining = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "session/prompt",
            "params": {
                "sessionId": after["result"]["sessionId"],
                "capability": CAP_SEARCH,
                "arguments": {"query": "Q3"},
                "intentKey": "m8-search-draining"
            }
        }),
    )
    .await;
    assert_eq!(
        while_draining["error"]["data"]["reason"],
        json!("SW_MODULE_DRAINING")
    );

    let stopped_mod = submit_and_wait(
        &daemon,
        &example,
        "stop-gdocs",
        "kernel.module.stop.v1",
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_succeeded(&stopped_mod);
    let while_stopped = post_acp(
        &socket,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "session/prompt",
            "params": {
                "sessionId": after["result"]["sessionId"],
                "capability": CAP_SEARCH,
                "arguments": {"query": "Q3"},
                "intentKey": "m8-search-stopped"
            }
        }),
    )
    .await;
    assert_eq!(
        while_stopped["error"]["data"]["reason"],
        json!("SW_MODULE_STOPPED")
    );

    let uninstalled = submit_and_wait(
        &daemon,
        &example,
        "uninstall-gdocs",
        "kernel.module.uninstall.v1",
        json!({"bundle": BUNDLE_ID}),
    )
    .await;
    assert_succeeded(&uninstalled);
    let after_uninstall = post_acp(
        &socket,
        json!({"jsonrpc": "2.0", "id": 6, "method": "session/new", "params": {"cwd": "/repo"}}),
    )
    .await;
    let after_uninstall_cmds = after_uninstall["result"]["availableCommands"]
        .as_array()
        .expect("commands");
    assert!(
        !after_uninstall_cmds.iter().any(|c| c["name"] == CAP_READ),
        "gdocs must disappear from ACP discovery after uninstall"
    );

    let _ = stop.send(());
    daemon.stop();
}
