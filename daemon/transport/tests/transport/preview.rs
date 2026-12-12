//! Non-journaled ephemeral preview URL resolution (`POST /v1/preview/url`).
//!
//! Verifies that:
//! 1. An allowed person receives both the clean `url` and ephemeral `launch_url`, with nothing
//!    written to the Operation log.
//! 2. A delegated agent under a ceiling permitting `machine.url.v1` receives the clean `url`,
//!    with `launch_url` stripped so short-lived browser cookie tokens never reach automated runs.
//! 3. A policy-denied request is rejected with 403 and never invokes the resolver.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, DaemonIdentity, Effect, EffectCall, EffectError, EffectFuture,
    Execute, KernelConfig, Principal, Receipt, RngIds, SchemaDoc,
};
use sw_transport::{Owner, PreviewUrlAnswer, PreviewUrls, Transport, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn policy(allow_url: bool) -> Policy {
    let yaml = if allow_url {
        "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n"
    } else {
        "layer: user\nversion: 1\nstatements:\n  - {id: deny-url, when: {action: ['machine.url.v1']}, effect: deny}\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n"
    };
    let urls = "layer: ceiling\nversion: 1\nstatements:\n  - {id: urls, when: {action: ['machine.url.v1']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::from([(
            "urls".to_owned(),
            Layer::parse("urls", urls).expect("ceiling"),
        )]),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

#[derive(Debug, Default)]
struct DurableUrl(AtomicUsize);

impl Execute for DurableUrl {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Receipt {
                provider: "fake".into(),
                native: json!({}),
                output: Map::new(),
                summary: "Durable URL resolution.".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug, Default)]
struct FakePreviewUrls(AtomicUsize);

impl PreviewUrls for FakePreviewUrls {
    fn resolve(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        peer: Option<sw_kernel::DaemonId>,
        _daemon: DaemonIdentity,
        _now: Timestamp,
    ) -> EffectFuture<'_, Result<PreviewUrlAnswer, EffectError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(PreviewUrlAnswer {
                machine,
                provider: "boat".into(),
                provider_instance: instance.unwrap_or_else(|| "boat-dev".into()),
                external_id: Some(peer.map_or_else(|| "sbx_123".into(), |id| id.to_string())),
                port,
                url: format!("https://sbx-{port}.boat.dev"),
                launch_url: Some(format!("https://sbx-{port}.boat.dev/?_token=ephemeral_tok")),
                token_protected: true,
                requires_forward: false,
                access: "token_url".into(),
            })
        })
    }
}

const PEER: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";
const OTHER: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8";

#[derive(Debug)]
struct Fleet;

impl sw_core::Catalogue for Fleet {
    fn part<'a>(&'a self, _: &'a Daemon, view: &'a str, _: Timestamp) -> sw_core::PartFuture<'a> {
        Box::pin(async move {
            (view == "machines").then(|| sw_core::Part {
                rows: [PEER, OTHER].map(|owner| json!({
                    "owner": owner,
                    "current": {"machine":"firecracker/sample","provider_instance":"local","context":"work"}
                })).into(),
                fold: Some(sw_kernel::FoldSpec {
                    view: view.into(),
                    key: "/machine".into(),
                    replace: true,
                    stale_seconds: None,
                    unavailable_seconds: None,
                }),
                ..Default::default()
            })
        })
    }

    fn relay(&self, _: &str) -> Result<Arc<dyn sw_core::OutputReader>, sw_kernel::Refusal> {
        unreachable!("previews do not relay machine output")
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
    durable: Arc<DurableUrl>,
    preview: Arc<FakePreviewUrls>,
}

async fn rig(allow_url: bool) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let durable = Arc::new(DurableUrl::default());
    let mut composer = Composer::new();
    composer.adapter("fake");
    composer.catalogue(Arc::new(Fleet));
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_URL_V1).expect("cap"),
        SchemaDoc::parse(
            r#"{"type":"object","properties":{"machine":{"type":"string"},"port":{"type":"integer"},"instance":{"type":"string"}},"required":["machine","port"],"additionalProperties":false}"#,
        )
        .expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(durable.clone()),
        "fake",
    );
    // machine.url.v1 uses a derived canonical machine, not a JSON pointer.
    decl.resource = Some(sw_kernel::ResourceAt::Derived(sw_kernel::DeriveLease(
        Arc::new(|args, _| args["machine"].as_str().map(str::to_owned)),
    )));
    composer.capability(decl);
    let comp = composer.compose(1).expect("compose");
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T12:00:00Z".parse().expect("ts"),
    ));
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: policy(allow_url),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let preview = Arc::new(FakePreviewUrls::default());
    let socket = dir.path().join("forge-preview.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_preview_urls(preview.clone()),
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
        durable,
        preview,
    }
}

async fn post(socket: &Path, path: &str, headers: &str, body: &Value) -> (u16, Value) {
    let body = body.to_string();
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer = String::from_utf8(answer).expect("UTF-8");
    let (head, payload) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("a status");
    (status, serde_json::from_str(payload).unwrap_or(Value::Null))
}

async fn last(daemon: &Daemon) -> Option<sw_kernel::Cursor> {
    daemon
        .log_reader()
        .await
        .expect("the log")
        .last()
        .expect("a cursor")
}

async fn grant_urls(rig: &Rig) -> String {
    let intent = sw_kernel::Intent {
        principal: Principal::Person("example@mac".into()),
        delegation: None,
        parent: None,
        key: sw_kernel::IntentKey::new("grant-urls").expect("a key"),
        capability: CapabilityName::new(sw_kernel::delegation::GRANT).expect("a name"),
        arguments: json!({
            "run": "agent:claude/preview-check",
            "ceiling": "urls",
            "expires": "2026-11-27T13:00:00Z",
        }),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let operation = match rig.daemon.submit(intent).await.expect("submitted") {
        sw_kernel::Submitted::Accepted { operation, .. } => operation,
        other => panic!("the grant was not accepted: {other:?}"),
    };
    let mut changes = rig.daemon.feed().changes();
    for _ in 0..400 {
        let read = rig
            .daemon
            .operation(operation)
            .await
            .expect("a read")
            .expect("recorded");
        if let Some(decision) = read.record.decisions.first()
            && rig
                .daemon
                .grant(*decision)
                .await
                .is_ok_and(|g| g.at.holds())
        {
            return decision.to_string();
        }
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
        tokio::time::timeout(Duration::from_secs(5), changes.changed())
            .await
            .expect("the grant settles")
            .expect("the feed");
    }
    panic!("the grant never settled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn person_receives_ephemeral_launch_url_without_logging_and_delegated_agent_loses_token() {
    let rig = rig(true).await;
    let before = last(&rig.daemon).await;

    // 1. Human caller gets both clean `url` and ephemeral `launch_url` with zero journal writes.
    let (status, body) = post(
        &rig.socket,
        "/v1/preview/url",
        "",
        &json!({"machine": "boat/sbx-1", "port": 3000, "instance": "boat-dev"}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["preview"]["url"], json!("https://sbx-3000.boat.dev"));
    assert_eq!(
        body["preview"]["launch_url"],
        json!("https://sbx-3000.boat.dev/?_token=ephemeral_tok")
    );
    assert_eq!(body["preview"]["access"], json!("token_url"));
    assert_eq!(
        last(&rig.daemon).await,
        before,
        "preview URL resolution must not write tokens or entries to the journal"
    );
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0);

    // 2. Delegated agent gets clean `url`, never `launch_url`.
    let granted_by = grant_urls(&rig).await;
    let header = format!("Sw-Delegation: {granted_by}\r\n");
    let after_grant = last(&rig.daemon).await;
    let (status, delegated) = post(
        &rig.socket,
        "/v1/preview/url",
        &header,
        &json!({"machine": "boat/sbx-1", "port": 3000, "instance": "boat-dev"}),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    assert_eq!(
        delegated["preview"]["url"],
        json!("https://sbx-3000.boat.dev")
    );
    assert!(
        delegated["preview"].get("launch_url").is_none(),
        "delegated runs must never receive ephemeral browser launch tokens: {delegated}"
    );
    assert_eq!(last(&rig.daemon).await, after_grant);
    assert_eq!(rig.preview.0.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_preview_uses_only_the_selected_owner_and_context() {
    let rig = rig(true).await;
    let before = last(&rig.daemon).await;
    let path = "/v1/preview/url";
    let work = "X-Sw-Context: work\r\n";
    let mut request = json!({"machine":"firecracker/sample","port":9809,"instance":"local"});
    let (status, local) = post(&rig.socket, path, work, &request).await;
    assert_eq!(status, 200, "{local}");
    assert_eq!(local["preview"]["external_id"], "sbx_123");
    for owner in [OTHER, PEER] {
        request["owner"] = json!(owner);
        let (status, answer) = post(&rig.socket, path, work, &request).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["preview"]["external_id"], owner);
        assert_eq!(answer["preview"]["port"], 9809);
    }
    for (header, field, value) in [
        ("", "owner", PEER),
        (work, "owner", "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R7"),
        (work, "machine", "apple/sample"),
        (work, "instance", "other"),
    ] {
        let mut invalid = request.clone();
        invalid[field] = json!(value);
        let (status, denied) = post(&rig.socket, path, header, &invalid).await;
        assert_eq!(status, 422, "{denied}");
        assert_eq!(denied["error"]["reason"], "SW_TARGET_UNKNOWN");
    }
    assert_eq!(rig.preview.0.load(Ordering::SeqCst), 3);
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0);
    assert_eq!(last(&rig.daemon).await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_policy_rejects_preview_url_without_calling_resolver() {
    let rig = rig(false).await;
    let (status, body) = post(
        &rig.socket,
        "/v1/preview/url",
        "",
        &json!({"machine": "boat/sbx-1", "port": 3000}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["reason"], json!("SW_DECISION_DENIED"));
    assert_eq!(rig.preview.0.load(Ordering::SeqCst), 0);
}
