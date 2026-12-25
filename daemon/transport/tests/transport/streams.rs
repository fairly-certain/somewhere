//! The event streams and the raw output channel over a real Unix socket (rust-r2.md, commit
//! 7): an accepted and a settled entry reach a follower within a second, an Operation's
//! stream starts with its journal and resumes after a cursor, a cursor the log cannot
//! continue from and a stalled follower are told to resnapshot while one keeping up is not,
//! a machine's log follows on its own channel, and the streams end when the daemon gives
//! way. The registry View and the reconciliation answer a client negotiates through are
//! here too, and the MCP export and the journal exports over the same rig.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jiff::SignedDuration;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sw_compute::{
    Deps, InstanceConfig, InstanceId, InstanceRegistry, Lifecycle, LifecycleAction, ManualClock,
    OperationContext, ProviderKind, TransitionRequest,
};
use sw_contract as wire;
use sw_core::{
    Composer, Daemon, DriverConfig, Open, OutputBatch, OutputCursor, OutputFuture, OutputLine,
    OutputReader, OutputRequest, driver,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Disposition, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, IntentKey, KernelConfig, LeaseDecl, Mode, OperationIntent, Principal,
    Receipt, Reconcilable, ResourceKind, RngIds, SchemaDoc, ViewDecl,
};
use sw_transport::{Owner, StreamConfig, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const MACHINE_INPUT: &str = r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"}}}"#;
const OUTPUT: &str = r#"{"type":"object","properties":{"machine":{"type":"object"}}}"#;
const API: &[(&str, &str)] = &[("X-Sw-API", "1")];
const MACHINE: &str = "apple/int-9313";

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "machine.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved approvals"),
        evaluator: sw_digest::digest(r#"{"evaluator":"streams"}"#).expect("a digest"),
    }
}

/// `machine.start.v1` over the fake's lifecycle.
struct Start {
    lifecycle: Arc<dyn Lifecycle>,
}

impl Execute for Start {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Box::pin(async move {
            let done = self
                .lifecycle
                .transition(
                    &op,
                    TransitionRequest {
                        resource: machine.clone(),
                        action: LifecycleAction::Start,
                        generation: None,
                        force: false,
                    },
                )
                .await?;
            let mut output = Map::new();
            output.insert(
                "machine".into(),
                json!({"name": machine, "state": done.resource.state, "instance": "apple"}),
            );
            Ok(Receipt {
                provider: "apple".into(),
                native: done.native,
                output,
                summary: format!("{machine} is running."),
                resource_generation: Some(done.resource.generation.0),
            })
        })
    }
}

impl Reconcilable for Start {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let request = TransitionRequest {
            resource: call.arguments["machine"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            action: LifecycleAction::Start,
            generation: None,
            force: false,
        };
        Box::pin(async move { Ok(self.lifecycle.reconcile(&at, &request).await?) })
    }
}

/// A machine's log in memory: each component's lines, and a cursor that is the count read.
#[derive(Debug, Default)]
struct Logs {
    lines: Mutex<BTreeMap<String, Vec<String>>>,
}

impl Logs {
    fn append(&self, component: &str, lines: &[&str]) {
        self.lines
            .lock()
            .expect("the logs")
            .entry(component.to_owned())
            .or_default()
            .extend(lines.iter().map(|l| (*l).to_owned()));
    }
}

impl OutputReader for Logs {
    fn read<'a>(&'a self, machine: &'a str, request: &'a OutputRequest) -> OutputFuture<'a> {
        Box::pin(async move {
            let logs = self.lines.lock().expect("the logs");
            let mut batch = OutputBatch::default();
            for component in &request.components {
                let all = logs.get(component).cloned().unwrap_or_default();
                let from = request
                    .cursors
                    .get(component)
                    .map_or(0, |c| usize::try_from(c.offset).unwrap_or(0));
                for message in all.iter().skip(from) {
                    batch.lines.push(OutputLine {
                        component: component.clone(),
                        message: message.clone(),
                    });
                }
                batch.cursors.insert(
                    component.clone(),
                    OutputCursor {
                        id: format!("memory:{machine}:{component}"),
                        offset: all.len() as u64,
                    },
                );
            }
            Ok(batch)
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    logs: Arc<Logs>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn serve_rig(config: StreamConfig) -> Rig {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let uid = std::fs::metadata(dir.path()).expect("the directory").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let mut instances = InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("the fake kind"))
        .expect("register");
    let apple = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("apple").expect("an ID"),
                kind: ProviderKind::new("fake").expect("a kind"),
                configuration: json!({"resources": [{"name": MACHINE}, {"name": "apple/int-9299"}]}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure")
        .clone();
    let mut start = CapabilityDecl::new(
        CapabilityName::new("machine.start.v1").expect("a name"),
        SchemaDoc::parse(MACHINE_INPUT).expect("schema"),
        SchemaDoc::parse(OUTPUT).expect("schema"),
        Effect::ReconcilableWrite(Arc::new(Start {
            lifecycle: apple.lifecycle.clone().expect("a lifecycle"),
        })),
        "apple",
    );
    start.leases = vec![LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    )];
    start.resource = Some("/machine".into());
    start.publishes = vec!["machines".into(), "operation".into()];
    // The fake keeps its work by attempt: an interrupted start it never received is absent,
    // and one whose effect ran is completed.
    start.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            0,
            json!({"machine": "apple/int-9299"}),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic: 0 },
            json!({"machine": "apple/int-9299"}),
        ),
    ]);
    let logs = Arc::new(Logs::default());
    let mut composer = Composer::new();
    composer
        .capability(start)
        .fold(ViewDecl {
            fold: FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: CapabilityName::new("machine.start.v1").expect("a name"),
            rows: "/machine".into(),
            completeness: None,
            source: None,
            updates: Vec::new(),
            resources: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        })
        .instance(apple)
        .output(InstanceId::new("apple").expect("an ID"), logs.clone());
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                build: "forge test".into(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(7)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let socket = dir.path().join("sw-api.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let owner = Owner {
        uid,
        principal: "example@mac".parse().expect("a principal"),
    };
    let app = sw_transport::app(
        Transport::with_streams(started.daemon.clone(), config),
        owner,
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, app, async move {
        let _ = stopped.await;
    }));
    Rig {
        _dir: dir,
        socket,
        daemon: started.daemon,
        clock,
        logs,
        _stop: stop,
    }
}

/// A response read as it arrives: its status, its head and its decoded body so far.
struct Streamed {
    socket: UnixStream,
    status: u16,
    head: String,
    raw: Vec<u8>,
    body: Vec<u8>,
    chunked: bool,
    ended: bool,
}

impl Streamed {
    async fn open(socket: &Path, path: &str, headers: &[(&str, &str)]) -> Streamed {
        let mut socket = UnixStream::connect(socket).await.expect("connect");
        let mut text = format!("GET {path} HTTP/1.1\r\nHost: forge\r\nConnection: close\r\n");
        for (name, value) in API.iter().chain(headers) {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text.push_str("\r\n");
        socket.write_all(text.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        let head_end = loop {
            if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break at;
            }
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.expect("read the head");
            assert!(n > 0, "the connection closed before the head");
            raw.extend_from_slice(&buf[..n]);
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        let raw = raw[head_end + 4..].to_vec();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("a status");
        let chunked = head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let mut s = Streamed {
            socket,
            status,
            head,
            raw,
            body: Vec::new(),
            chunked,
            ended: false,
        };
        s.decode();
        s
    }

    /// Moves every complete chunk from the raw bytes to the body.
    fn decode(&mut self) {
        if !self.chunked {
            self.body.append(&mut self.raw);
            return;
        }
        loop {
            let Some(line) = self.raw.windows(2).position(|w| w == b"\r\n") else {
                return;
            };
            let size = usize::from_str_radix(String::from_utf8_lossy(&self.raw[..line]).trim(), 16)
                .expect("a chunk size");
            if size == 0 {
                self.ended = true;
                return;
            }
            if self.raw.len() < line + 2 + size + 2 {
                return;
            }
            self.body
                .extend_from_slice(&self.raw[line + 2..line + 2 + size]);
            self.raw.drain(..line + 2 + size + 2);
        }
    }

    /// Reads more; false once the body has ended.
    async fn fill(&mut self, within: Duration) -> bool {
        if self.ended {
            return false;
        }
        let mut buf = [0u8; 65536];
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the body's next bytes; a miss panics
        match tokio::time::timeout(within, self.socket.read(&mut buf)).await {
            Ok(Ok(0)) => {
                self.ended = true;
                false
            }
            Ok(Ok(n)) => {
                self.raw.extend_from_slice(&buf[..n]);
                self.decode();
                true
            }
            Ok(Err(e)) => panic!("read: {e}"),
            Err(_) => panic!("nothing arrived within {within:?}"),
        }
    }

    /// The next piece of the body up to `separator`, or none once the body ended.
    async fn next(&mut self, separator: &[u8], within: Duration) -> Option<String> {
        loop {
            if let Some(at) = self
                .body
                .windows(separator.len())
                .position(|w| w == separator)
            {
                let piece = String::from_utf8_lossy(&self.body[..at]).into_owned();
                self.body.drain(..at + separator.len());
                return Some(piece);
            }
            if !self.fill(within).await {
                return None;
            }
        }
    }

    /// The next event, keep-alive comments skipped.
    async fn event(&mut self, within: Duration) -> Option<Event> {
        loop {
            let frame = self.next(b"\n\n", within).await?;
            if frame.starts_with(':') {
                continue;
            }
            let mut event = Event::default();
            for line in frame.lines() {
                let (name, value) = line.split_once(": ").expect("a field");
                match name {
                    "id" => event.id = value.to_owned(),
                    "event" => event.event = value.to_owned(),
                    "data" => event.data = serde_json::from_str(value).expect("JSON data"),
                    other => panic!("an unknown field {other}"),
                }
            }
            return Some(event);
        }
    }

    /// The next output frame, keep-alive lines skipped.
    async fn frame(&mut self, within: Duration) -> Option<Value> {
        loop {
            let line = self.next(b"\n", within).await?;
            if line.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(&line).expect("an output frame");
            let _: wire::OutputFrame = strict("an output frame", &value);
            return Some(value);
        }
    }

    /// The whole body as JSON, for a refusal.
    async fn json(mut self) -> Value {
        while self.fill(Duration::from_secs(5)).await {}
        serde_json::from_slice(&self.body).expect("a JSON body")
    }
}

#[derive(Debug, Default, Clone)]
struct Event {
    id: String,
    event: String,
    data: Value,
}

/// One HTTP/1.1 exchange over the socket: the status, the head and the body as JSON.
async fn request(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, String, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let body = body.map(Value::to_string).unwrap_or_default();
    let text = format!(
        "{method} {path} HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(text.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer = String::from_utf8(answer).expect("UTF-8");
    let (head, payload) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("a status");
    let value = if payload.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(payload).unwrap_or_else(|e| panic!("{method} {path}: {e}: {payload}"))
    };
    (status, head.to_owned(), value)
}

/// Decodes `value` as `T`, failing on any member the type ignored.
fn strict<T: DeserializeOwned>(what: &str, value: &Value) -> T {
    let mut ignored = Vec::new();
    let text = value.to_string();
    let mut deserializer = serde_json::Deserializer::from_str(&text);
    let decoded: T =
        serde_ignored::deserialize(&mut deserializer, |path| ignored.push(path.to_string()))
            .unwrap_or_else(|e| panic!("{what} does not decode: {e}\n{value:#}"));
    assert!(ignored.is_empty(), "{what}: ignored members {ignored:?}");
    decoded
}

fn start_intent(rig: &Rig, key: &str, machine: &str, expires: Option<&str>) -> Value {
    let arguments = json!({"machine": machine});
    let payload =
        sw_digest::digest::<sw_digest::Payload>(&arguments.to_string()).expect("a digest");
    let mut intent = json!({
        "contract_version": wire::CONTRACT_VERSION,
        "key": key,
        "capability": "machine.start.v1",
        "schema": rig
            .daemon
            .schema_digest(&CapabilityName::new("machine.start.v1").expect("a name"))
            .expect("a schema"),
        "authority": rig.daemon.info().id.to_string(),
        "arguments": arguments,
        "payload_digest": payload.to_string(),
    });
    if let Some(expires) = expires {
        intent["expires"] = json!(expires);
    }
    intent
}

/// Submits a start under `key` and answers its Operation ID.
async fn start(rig: &Rig, key: &str, machine: &str) -> String {
    let (status, _, body) = request(
        &rig.socket,
        "POST",
        "/v1/intents",
        Some(&start_intent(rig, key, machine, None)),
    )
    .await;
    assert_eq!(status, 202, "{key}: {body}");
    body["id"].as_str().expect("an Operation ID").to_owned()
}

/// Waits until the Operation settles, reading it again at each commit the driver publishes.
/// [`PATIENCE`] bounds a hang; no read waits it out.
async fn settled(rig: &Rig, id: &str) {
    let id = id.parse().expect("an Operation ID");
    let mut changes = rig.daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            let read = rig.daemon.operation(id).await.expect("read");
            if read.is_some_and(|r| r.record.settled()) {
                return;
            }
            changes.changed().await.expect("the feed");
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the Operation's settlement
    tokio::time::timeout(PATIENCE, settle)
        .await
        .unwrap_or_else(|_| panic!("{id} never settled"));
}

fn seq(cursor: &str) -> u64 {
    cursor
        .rsplit(':')
        .next()
        .and_then(|s| s.parse().ok())
        .expect("a cursor")
}

const SECOND: Duration = Duration::from_secs(1);
const PATIENCE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_and_a_settled_entry_reach_a_follower_within_a_second() {
    let rig = serve_rig(StreamConfig::default()).await;
    let mut follower = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    assert_eq!(follower.status, 200, "{}", follower.head);
    assert!(
        follower.head.contains("text/event-stream"),
        "{}",
        follower.head
    );
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): an entry must reach the follower within a second
    let sent = Instant::now();
    let id = start(&rig, "wake-1", MACHINE).await;
    let (mut accepted, mut settled_at, mut last) = (None, None, 0);
    while settled_at.is_none() {
        let event = follower.event(PATIENCE).await.expect("a frame");
        let entry: wire::Entry = strict("an entry frame", &event.data);
        assert_eq!(event.event, entry.kind.to_string());
        assert_eq!(
            seq(&event.id),
            u64::from(entry.seq),
            "the id is the entry's cursor"
        );
        assert!(seq(&event.id) > last, "frames come in log order");
        last = seq(&event.id);
        if event.data["operation"] != id {
            continue;
        }
        match event.event.as_str() {
            "accepted" => accepted = Some(sent.elapsed()),
            "settled" => settled_at = Some(sent.elapsed()),
            _ => {}
        }
    }
    let (accepted, settled_at) = (
        accepted.expect("an accepted frame"),
        settled_at.expect("a settled frame"),
    );
    eprintln!("follower latency: accepted {accepted:?}, settled {settled_at:?}");
    assert!(
        accepted < SECOND && settled_at < SECOND,
        "accepted {accepted:?}, settled {settled_at:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operations_stream_starts_with_its_journal_and_resumes_after_a_cursor() {
    let rig = serve_rig(StreamConfig::default()).await;
    let id = start(&rig, "wake-1", MACHINE).await;
    settled(&rig, &id).await;
    let mut whole = Streamed::open(&rig.socket, &format!("/v1/operations/{id}/events"), &[]).await;
    let mut journal = Vec::new();
    loop {
        let event = whole.event(PATIENCE).await.expect("a frame");
        assert_eq!(event.data["operation"], id.as_str());
        journal.push(event.clone());
        if event.event == "settled" {
            break;
        }
    }
    assert_eq!(
        journal[0].event, "accepted",
        "the stream starts with the whole journal"
    );
    let third = journal[2].id.clone();
    // after and Last-Event-ID name the same cursor.
    for (path, headers) in [
        (format!("/v1/operations/{id}/events?after={third}"), vec![]),
        (
            format!("/v1/operations/{id}/events"),
            vec![("Last-Event-ID", third.as_str())],
        ),
    ] {
        let mut resumed = Streamed::open(&rig.socket, &path, &headers).await;
        let first = resumed.event(PATIENCE).await.expect("a frame");
        assert_eq!(first.id, journal[3].id, "{path}: resumed after the cursor");
    }
    let unknown = Streamed::open(
        &rig.socket,
        "/v1/operations/op_01JBQ8K3N2Z5X7Y9W1V385T7R9/events",
        &[],
    )
    .await;
    assert_eq!(unknown.status, 404);
    let refused: wire::ErrorResponse = strict("an unknown Operation", &unknown.json().await);
    assert_eq!(
        refused.error.reason.as_deref(),
        Some("SW_OPERATION_UNKNOWN")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cursor_the_log_cannot_continue_is_told_to_resnapshot() {
    let rig = serve_rig(StreamConfig::default()).await;
    let id = start(&rig, "wake-1", MACHINE).await;
    settled(&rig, &id).await;
    let info = rig.daemon.info();
    let newest = rig.daemon.feed().newest().expect("a published entry");
    let other = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";
    for (why, after) in [
        ("another authority", format!("{other}:{}:1", info.epoch)),
        (
            "an earlier epoch",
            format!("{}:{}:1", info.id, info.epoch.get() + 1),
        ),
        (
            "past the log's end",
            format!("{}:{}:{}", info.id, info.epoch, newest.seq.get() + 50),
        ),
    ] {
        let mut s = Streamed::open(
            &rig.socket,
            &format!("/v1/events?view=machines&after={after}"),
            &[],
        )
        .await;
        assert_eq!(s.status, 200, "{why}");
        let first = s.event(PATIENCE).await.expect("a frame");
        assert_eq!(first.event, "resnapshot", "{why}: {first:?}");
        assert_eq!(first.data["view"], "machines", "{why}");
        assert_eq!(first.data["cursor"], first.id.as_str(), "{why}");
        assert_eq!(first.data["budget"]["bytes"], 16384, "{why}");
        // The View reads at the cursor the frame names, and the stream continues after it.
        let (status, _, view) = request(
            &rig.socket,
            "GET",
            &format!("/v1/views/machines?cursor={}", first.id),
            None,
        )
        .await;
        assert_eq!(status, 200, "{why}: {view}");
        let next_id = start(&rig, &format!("wake-{why}"), MACHINE).await;
        settled(&rig, &next_id).await;
        let next = s
            .event(PATIENCE)
            .await
            .expect("a frame after the resnapshot");
        assert_ne!(next.event, "resnapshot", "{why}");
        assert!(
            seq(&next.id) > seq(&first.id),
            "{why}: after the resnapshot's cursor"
        );
    }
    let refused = Streamed::open(&rig.socket, "/v1/events?after=nonsense", &[]).await;
    assert_eq!(refused.status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_follower_is_told_to_resnapshot_and_one_keeping_up_is_not() {
    let rig = serve_rig(StreamConfig::default()).await;
    let mut stalled = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let mut keeping = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let reader = tokio::spawn(async move {
        let (mut frames, mut resnapshots, mut settled) = (0, 0, 0);
        while let Some(event) = keeping.event(PATIENCE).await {
            frames += 1;
            match event.event.as_str() {
                "resnapshot" => resnapshots += 1,
                "settled" => settled += 1,
                _ => {}
            }
            if settled == 300 {
                break;
            }
        }
        (frames, resnapshots)
    });
    // Enough entries to fill the stalled connection's socket and then its bucket.
    for i in 0..300 {
        let id = start(&rig, &format!("load-{i}"), MACHINE).await;
        settled(&rig, &id).await;
    }
    let (frames, resnapshots) = reader.await.expect("the follower keeping up");
    assert_eq!(
        resnapshots, 0,
        "a follower keeping up is never told to resnapshot"
    );
    let newest = rig.daemon.feed().newest().expect("published");
    let mut read = 0;
    let told = loop {
        let event = stalled.event(PATIENCE).await.expect("a frame");
        read += 1;
        if event.event == "resnapshot" {
            break event;
        }
    };
    eprintln!(
        "stalled follower: told to resnapshot after {read} frames it had been sent; the follower keeping up read {frames}; newest seq {}",
        newest.seq
    );
    assert!(read < frames, "the stalled follower skipped what it missed");
    assert_eq!(told.data["cursor"], told.id.as_str());
    assert!(seq(&told.id) >= newest.seq.get() - 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f27_byte_lag_cap_cuts_stalled_subscriber_well_below_frame_bucket_and_socket_buffer() {
    let rig = serve_rig(StreamConfig {
        bucket: 512,
        max_lag_bytes: 32 << 10,
        ..StreamConfig::default()
    })
    .await;
    let mut stalled = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let mut keeping = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let intents = 50usize;
    let reader = tokio::spawn(async move {
        let (mut frames, mut resnapshots, mut settled_count) = (0usize, 0usize, 0usize);
        while let Some(event) = keeping.event(PATIENCE).await {
            frames += 1;
            match event.event.as_str() {
                "resnapshot" => resnapshots += 1,
                "settled" => settled_count += 1,
                _ => {}
            }
            if settled_count == intents {
                break;
            }
        }
        (frames, resnapshots)
    });
    // 50 Intents (~350 frames < 512 bucket, ~130+ KiB > 32 KiB max_lag_bytes).
    for i in 0..intents {
        let id = start(&rig, &format!("f27-byte-cap-{i}"), MACHINE).await;
        settled(&rig, &id).await;
    }
    let (frames, resnapshots) = reader.await.expect("fast follower");
    assert_eq!(resnapshots, 0, "fast subscriber must never resnapshot");
    assert!(
        frames < 512,
        "test must stay below the 512-frame bucket so the byte cap is what triggers ({frames} frames)"
    );

    let newest = rig.daemon.feed().newest().expect("published");
    let mut read_before_resnapshot = 0usize;
    let mut bytes_before_resnapshot = 0usize;
    let told = loop {
        let event = stalled.event(PATIENCE).await.expect("a frame");
        if event.event == "resnapshot" {
            break event;
        }
        read_before_resnapshot += 1;
        bytes_before_resnapshot += event.data.to_string().len() + event.id.len() + 32;
    };
    eprintln!(
        "F27 byte-cap (32 KiB): stalled follower buffered {read_before_resnapshot} frames (~{bytes_before_resnapshot} B) before resnapshot out of {frames} total frames"
    );
    assert!(
        read_before_resnapshot < 100 && bytes_before_resnapshot < (48 << 10),
        "stalled follower buffered too much before resnapshot: {read_before_resnapshot} frames (~{bytes_before_resnapshot} B)"
    );
    assert_eq!(told.data["cursor"], told.id.as_str());
    assert!(seq(&told.id) >= newest.seq.get() - 1);

    // Confirm clean resumption after resnapshot.
    let next_id = start(&rig, "f27-after-resnapshot", MACHINE).await;
    settled(&rig, &next_id).await;
    let resumed = stalled.event(PATIENCE).await.expect("resumed frame");
    assert_ne!(resumed.event, "resnapshot");
    assert!(seq(&resumed.id) > seq(&told.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f27_slow_subscriber_resnapshots_under_default_cap_while_fast_keeps_up() {
    let rig = serve_rig(StreamConfig::default()).await;
    let mut slow = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let mut fast = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let intents = 70usize;
    let (pace_tx, mut pace_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    let fast_task = tokio::spawn(async move {
        let (mut frames, mut resnapshots, mut settled_count) = (0usize, 0usize, 0usize);
        while let Some(event) = fast.event(PATIENCE).await {
            frames += 1;
            match event.event.as_str() {
                "resnapshot" => resnapshots += 1,
                "settled" => settled_count += 1,
                _ => {}
            }
            if settled_count == intents {
                break;
            }
        }
        (frames, resnapshots)
    });

    // Slow subscriber drains only 1 frame per 10 settled Intents during the burst, then drains
    // until it sees `event: resnapshot`.
    let slow_task = tokio::spawn(async move {
        let mut read_before = 0usize;
        let mut bytes_before = 0usize;
        let mut saw_resnapshot = None;
        while pace_rx.recv().await.is_some() {
            let event = slow.event(PATIENCE).await.expect("slow paced frame");
            if event.event == "resnapshot" {
                saw_resnapshot = Some(event);
                break;
            }
            read_before += 1;
            bytes_before += event.data.to_string().len() + event.id.len() + 32;
        }
        while saw_resnapshot.is_none() {
            let event = slow.event(PATIENCE).await.expect("slow drain frame");
            if event.event == "resnapshot" {
                saw_resnapshot = Some(event);
                break;
            }
            read_before += 1;
            bytes_before += event.data.to_string().len() + event.id.len() + 32;
        }
        (
            read_before,
            bytes_before,
            saw_resnapshot.expect("resnapshot"),
        )
    });

    // 70 Intents (~490 frames < 512 bucket, ~165+ KiB > 96 KiB default MAX_LAG_BYTES).
    for i in 0..intents {
        let id = start(&rig, &format!("f27-slow-{i}"), MACHINE).await;
        settled(&rig, &id).await;
        if i % 10 == 9 {
            let _ = pace_tx.send(());
        }
    }
    drop(pace_tx);

    let (fast_frames, fast_resnapshots) = fast_task.await.expect("fast task");
    assert_eq!(fast_resnapshots, 0, "fast subscriber must never resnapshot");
    assert!(
        fast_frames < 512,
        "burst must stay below the 512-frame bucket ({fast_frames} frames)"
    );

    let (slow_frames, slow_bytes, told) = slow_task.await.expect("slow task");
    eprintln!(
        "F27 default 96 KiB cap: slow subscriber buffered {slow_frames} frames (~{slow_bytes} B) before resnapshot out of {fast_frames} total frames"
    );
    assert!(
        slow_frames < 200 && slow_bytes < (64 << 10),
        "slow subscriber exceeded bounded buffer before resnapshot: {slow_frames} frames (~{slow_bytes} B)"
    );
    assert_eq!(told.data["cursor"], told.id.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f27_operation_journal_replay_is_never_cut_by_byte_lag_cap() {
    let rig = serve_rig(StreamConfig {
        bucket: 64,
        max_lag_bytes: 256,
        ..StreamConfig::default()
    })
    .await;
    let op = start(&rig, "f27-replay-op", MACHINE).await;
    settled(&rig, &op).await;

    // Open operation journal stream (replays all ~7 historical entries > 256 B cap) while
    // concurrently publishing another Intent so Feed::changes fires during replay.
    let mut stream = Streamed::open(&rig.socket, &format!("/v1/operations/{op}/events"), &[]).await;
    let other = start(&rig, "f27-replay-concurrent", MACHINE).await;
    settled(&rig, &other).await;

    let mut kinds = Vec::new();
    loop {
        let ev = stream.event(PATIENCE).await.expect("replayed frame");
        assert_ne!(
            ev.event, "resnapshot",
            "historical operation replay must never be cut short by max_lag_bytes"
        );
        let done = ev.event == "settled";
        kinds.push(ev.event);
        if done {
            break;
        }
    }
    assert!(kinds.contains(&"accepted".to_owned()));
    assert!(kinds.contains(&"settled".to_owned()));
    assert!(
        kinds.len() >= 5,
        "expected full journal replay, got {kinds:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machines_log_follows_on_its_own_channel() {
    let rig = serve_rig(StreamConfig {
        output_poll: Duration::from_millis(20),
        output_streams: 1,
        ..StreamConfig::default()
    })
    .await;
    rig.logs.append(
        "mis",
        &[
            "2026-11-07T08:59:00Z INFO starting",
            "  continued",
            "2026-11-07T09:00:01Z ERROR failed",
        ],
    );
    rig.logs.append("fe", &["fe ready"]);
    // The machine is unknown until the machines View has its row.
    let unknown = Streamed::open(&rig.socket, "/v1/output/apple%2Fint-9313", &[]).await;
    assert_eq!(unknown.status, 404);
    let id = start(&rig, "wake-1", MACHINE).await;
    settled(&rig, &id).await;

    // Without follow: one batch, its cursor frame, the end. By bare name, too.
    let mut once = Streamed::open(&rig.socket, "/v1/output/int-9313?components=mis,fe", &[]).await;
    assert_eq!(once.status, 200, "{}", once.head);
    assert!(once.head.contains("application/x-ndjson"), "{}", once.head);
    let mut frames = Vec::new();
    while let Some(frame) = once.frame(PATIENCE).await {
        frames.push(frame);
    }
    let kinds: Vec<&str> = frames.iter().filter_map(|f| f["kind"].as_str()).collect();
    assert_eq!(kinds, ["line", "line", "line", "line", "cursor"]);
    assert_eq!(frames[0]["timestamp"], "2026-11-07T08:59:00Z");
    assert!(
        frames[1].get("timestamp").is_none(),
        "a line without a date and time"
    );
    assert_eq!(frames[4]["cursors"]["mis"]["offset"], 3);
    assert_eq!(frames[4]["owner"], rig.daemon.info().id.to_string());

    // since and filter.
    let mut filtered = Streamed::open(
        &rig.socket,
        "/v1/output/apple%2Fint-9313?components=mis&since=2026-11-07T09:00:00Z&filter=error",
        &[],
    )
    .await;
    let first = filtered.frame(PATIENCE).await.expect("a frame");
    assert_eq!(first["message"], "2026-11-07T09:00:01Z ERROR failed");

    // A follow sends what is appended later, from the cursor it was given.
    let cursor = serde_json::to_string(&frames[4]["cursors"]).expect("cursors");
    let mut follow = Streamed::open(
        &rig.socket,
        &format!(
            "/v1/output/apple%2Fint-9313?components=mis&follow=true&cursor={}",
            percent(&cursor)
        ),
        &[],
    )
    .await;
    assert_eq!(follow.status, 200);
    assert_eq!(
        follow.frame(PATIENCE).await.expect("a frame")["kind"],
        "cursor"
    );
    // One stream at a time here: a second is refused as an empty bucket, never queued.
    let refused = Streamed::open(&rig.socket, "/v1/output/apple%2Fint-9313?follow=true", &[]).await;
    assert_eq!(refused.status, 429);
    let refused: wire::ErrorResponse = strict("a second stream", &refused.json().await);
    assert_eq!(refused.error.reason.as_deref(), Some("SW_BUDGET_EMPTY"));
    rig.logs.append("mis", &["2026-11-07T09:00:02Z INFO later"]);
    let later = loop {
        let frame = follow.frame(PATIENCE).await.expect("a frame");
        if frame["kind"] == "line" {
            break frame;
        }
    };
    assert_eq!(later["message"], "2026-11-07T09:00:02Z INFO later");
    for (query, why) in [
        ("components=a/b", "a component that is no log name"),
        ("cursor=%5B%5D", "a cursor that is not an object"),
    ] {
        drop(follow);
        let bad = Streamed::open(
            &rig.socket,
            &format!("/v1/output/apple%2Fint-9313?{query}"),
            &[],
        )
        .await;
        assert_eq!(bad.status, 400, "{why}");
        follow = Streamed::open(&rig.socket, "/v1/output/apple%2Fint-9313", &[]).await;
    }
}

fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                char::from(b).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registry_view_names_every_schema_a_client_negotiates() {
    let rig = serve_rig(StreamConfig::default()).await;
    // The registry View pages within the agent budget, as every client reads it.
    let mut rows = Vec::new();
    let mut path = "/v1/views/registry".to_owned();
    loop {
        let (status, _, body) = request(&rig.socket, "GET", &path, None).await;
        assert_eq!(status, 200, "{body}");
        let view: wire::View = strict("the registry View", &body);
        rows.extend(view.rows);
        match body["omissions"]["continuation"].as_str() {
            Some(next) => path = format!("/v1/views/registry?cursor={}", percent(next)),
            None => break,
        }
    }
    let mut capabilities = Vec::new();
    for row in &rows {
        let row: wire::CapabilityDescriptor = strict("a registry row", &Value::Object(row.clone()));
        let (status, _, schema) = request(
            &rig.socket,
            "GET",
            &format!("/v1/schemas/{}", *row.schema_in),
            None,
        )
        .await;
        assert_eq!(status, 200, "{}: {schema}", *row.capability);
        let _: wire::SchemaDocument = strict("a schema document", &schema);
        capabilities.push(row.capability.to_string());
    }
    for name in [
        "machine.start.v1",
        "kernel.operation.cancel.v1",
        "kernel.operation.give-way.v1",
    ] {
        assert!(
            capabilities.iter().any(|c| c == name),
            "{name} in {capabilities:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_past_its_receipt_is_answered_reconciliation_required() {
    let rig = serve_rig(StreamConfig::default()).await;
    let intent = start_intent(&rig, "wake-1", MACHINE, Some("2026-11-07T10:00:00Z"));
    let (status, _, body) = request(&rig.socket, "POST", "/v1/intents", Some(&intent)).await;
    assert_eq!(status, 202, "{body}");
    let (status, head, _) = request(&rig.socket, "POST", "/v1/intents", Some(&intent)).await;
    assert_eq!(status, 200);
    assert!(!head.contains("reconciliation_required"), "{head}");
    rig.clock.advance(SignedDuration::from_hours(2));
    rig.daemon.tick();
    let (status, head, again) = request(&rig.socket, "POST", "/v1/intents", Some(&intent)).await;
    assert_eq!(status, 200, "{again}");
    assert!(
        head.contains("sw-intent-outcome: reconciliation_required"),
        "{head}"
    );
    let op: wire::Operation = strict("the Operation the key names", &again);
    assert_eq!(op.id.to_string(), body["id"].as_str().expect("an ID"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_streams_end_when_the_daemon_gives_way() {
    let rig = serve_rig(StreamConfig::default()).await;
    let mut events = Streamed::open(&rig.socket, "/v1/events", &[]).await;
    let info = rig.daemon.info().clone();
    rig.daemon
        .deliver(
            info.lifetime,
            OperationIntent::GiveWay {
                key: IntentKey::new("give-way-1").expect("a key"),
            },
            Principal::Daemon(info.id),
        )
        .await
        .expect("give way");
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the stream's end once the driver stops
    let ended = tokio::time::timeout(PATIENCE, async {
        while events.event(PATIENCE).await.is_some() {}
    })
    .await;
    assert!(ended.is_ok(), "the stream ended once the driver stopped");
}

/// One JSON-RPC request to the MCP export with the Streamable HTTP headers mirrored from it.
async fn mcp(rig: &Rig, method: &str, mut params: Value, key: Option<&str>) -> (u16, Value) {
    let mut meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    if let Some(key) = key {
        meta["dev.fairlycertain.somewhere/key"] = json!(key);
    }
    params["_meta"] = meta;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let name = match method {
        "tools/call" => params["name"].as_str().map(str::to_owned),
        "resources/read" => params["uri"].as_str().map(str::to_owned),
        _ => None,
    };
    let mut stream = UnixStream::connect(&rig.socket).await.expect("connect");
    let mut text = format!(
        "POST /v1/mcp HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nX-Sw-API: 1\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {method}\r\n"
    );
    if let Some(name) = name {
        text.push_str(&format!("Mcp-Name: {name}\r\n"));
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    stream.write_all(text.as_bytes()).await.expect("write");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mcp_export_lists_a_small_first_page_and_a_call_names_its_operation() {
    let rig = serve_rig(StreamConfig::default()).await;
    let (status, discovered) = mcp(&rig, "server/discover", json!({}), None).await;
    assert_eq!(status, 200, "{discovered}");
    let result = &discovered["result"];
    assert_eq!(result["supportedVersions"], json!(["2026-07-28"]));
    let instructions = result["instructions"].as_str().expect("instructions");
    assert!(instructions.contains("Work in two steps"), "{instructions}");

    // The first page is small and every page but the last names the next.
    let (_, first) = mcp(&rig, "tools/list", json!({}), None).await;
    let page = &first["result"];
    assert!(
        page.to_string().len() < 6 << 10,
        "{}",
        page.to_string().len()
    );
    let total = page["_meta"]["dev.fairlycertain.somewhere/page"]["total"]
        .as_u64()
        .expect("a total");
    let mut tools: Vec<Value> = page["tools"].as_array().expect("tools").clone();
    // The View tool leads the first page.
    assert_eq!(tools[0]["name"], "view.read", "{}", tools[0]);
    let mut cursor = page["nextCursor"].as_str().map(str::to_owned);
    assert!(cursor.is_some(), "more tools than the first page holds");
    while let Some(next) = cursor {
        let (_, more) = mcp(&rig, "tools/list", json!({"cursor": next}), None).await;
        tools.extend(more["result"]["tools"].as_array().expect("tools").clone());
        cursor = more["result"]["nextCursor"].as_str().map(str::to_owned);
    }
    assert_eq!(tools.len() as u64, total);
    // A capability the daemon runs itself is registered but is not a tool (F166).
    assert!(
        tools.iter().all(|t| !t["description"]
            .as_str()
            .is_some_and(|d| d.contains("Use when: Never directly"))),
        "{tools:?}"
    );
    let tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name} in {tools:?}"))
            .clone()
    };
    let start = tool("machine.start.v1");
    assert_eq!(start["annotations"], json!({"destructiveHint": false}));
    assert_eq!(start["inputSchema"]["required"], json!(["machine"]));
    assert!(start.get("outputSchema").is_none(), "{start}");
    let note = tool("kernel.operation.note.v1");
    assert!(note["inputSchema"]["properties"]["operation"]["description"].is_string());
    assert!(note["inputSchema"]["properties"]["text"]["description"].is_string());
    assert_eq!(
        note["outputSchema"]["required"],
        json!(["intent", "operation", "outcome", "operation_state"])
    );
    assert!(
        note["description"]
            .as_str()
            .is_some_and(|d| d.contains("Example:"))
    );

    // A call is an Intent; its result names the Operation three ways.
    let (_, called) = mcp(
        &rig,
        "tools/call",
        json!({"name": "machine.start.v1", "arguments": {"machine": MACHINE}}),
        Some("mcp-start-1"),
    )
    .await;
    let result = &called["result"];
    assert_eq!(result["isError"], false, "{called}");
    let op = result["_meta"]["dev.fairlycertain.somewhere/operation"]
        .as_str()
        .expect("the Operation")
        .to_owned();
    let text = result["content"][0]["text"].as_str().expect("text");
    assert!(text.starts_with(&op), "{text}");
    assert_eq!(
        result["content"][1]["uri"],
        format!("sw://views/operation?operation={op}")
    );
    assert_eq!(
        result["_meta"]["dev.fairlycertain.somewhere/key"],
        "mcp-start-1"
    );

    // The same key reads the same Operation.
    let (_, again) = mcp(
        &rig,
        "tools/call",
        json!({"name": "machine.start.v1", "arguments": {"machine": MACHINE}}),
        Some("mcp-start-1"),
    )
    .await;
    assert_eq!(
        again["result"]["_meta"]["dev.fairlycertain.somewhere/operation"],
        op
    );

    // A note on the Operation the result named.
    let (_, noted) = mcp(
        &rig,
        "tools/call",
        json!({"name": "kernel.operation.note.v1", "arguments": {"operation": op, "text": "It started.", "revision": 0}}),
        Some("mcp-note-1"),
    )
    .await;
    assert_eq!(noted["result"]["isError"], false, "{noted}");
    // A note answers with what it recorded, not with the Operation's result.
    assert_eq!(noted["result"]["structuredContent"]["outcome"], "recorded");
    assert_eq!(noted["result"]["structuredContent"]["revision"], 1);
    let recorded = noted["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        recorded.starts_with(&format!("{op}: note 1 recorded.")),
        "{recorded}"
    );

    // A call retried with no key, its answer lost, reaches the same Operation.
    let (_, first) = mcp(
        &rig,
        "tools/call",
        json!({"name": "machine.start.v1", "arguments": {"machine": "apple/int-9299"}}),
        None,
    )
    .await;
    let (_, retried) = mcp(
        &rig,
        "tools/call",
        json!({"name": "machine.start.v1", "arguments": {"machine": "apple/int-9299"}}),
        None,
    )
    .await;
    assert_eq!(
        first["result"]["_meta"]["dev.fairlycertain.somewhere/operation"],
        retried["result"]["_meta"]["dev.fairlycertain.somewhere/operation"],
        "{first} {retried}"
    );
    let (_, stale) = mcp(
        &rig,
        "tools/call",
        json!({"name": "kernel.operation.note.v1", "arguments": {"operation": op, "text": "Again.", "revision": 0}}),
        Some("mcp-note-2"),
    )
    .await;
    assert_eq!(stale["result"]["isError"], true, "{stale}");
    let refused = stale["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert_eq!(
        refused.matches("SW_NOTE_REVISION").count(),
        1,
        "one reason: {refused}"
    );

    // The journal exports, both formats, through the export View.
    let (_, atif) = mcp(
        &rig,
        "resources/read",
        json!({"uri": format!("sw://views/export?operation={op}&format=atif")}),
        None,
    )
    .await;
    let view: Value = serde_json::from_str(
        atif["result"]["contents"][0]["text"]
            .as_str()
            .expect("a View"),
    )
    .expect("JSON");
    let document = &view["rows"][0]["document"];
    assert_eq!(document["schema_version"], "ATIF-v1.7");
    assert_eq!(document["session_id"], op);
    assert!(
        document["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .any(|s| s["extra"]["sw"]["kind"] == "note"),
        "the note is a step"
    );
    let (status, _, otlp) = request(
        &rig.socket,
        "GET",
        &format!("/v1/views/export?operation={op}&format=otlp-json"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{otlp}");
    let spans = &otlp["rows"][0]["document"]["resourceSpans"][0]["scopeSpans"][0]["spans"];
    assert_eq!(spans[0]["name"], "machine.start.v1");
    assert_eq!(spans[0]["status"]["code"], 1);

    // The resume View of the same Operation, as forge operation resume reads it.
    let (status, _, resume) = request(
        &rig.socket,
        "GET",
        &format!("/v1/views/resume?operation={op}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{resume}");
    assert_eq!(resume["rows"][0]["notes"][0]["text"], "It started.");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mcp_export_names_what_exists_when_a_request_names_what_does_not() {
    let rig = serve_rig(StreamConfig::default()).await;
    let (status, legacy) = mcp(
        &rig,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
        None,
    )
    .await;
    assert_eq!(status, 400, "{legacy}");
    assert_eq!(legacy["error"]["code"], -32022);
    assert_eq!(legacy["error"]["data"]["supported"], json!(["2026-07-28"]));

    let (_, unknown) = mcp(
        &rig,
        "tools/call",
        json!({"name": "machine.unknown.v1", "arguments": {}}),
        None,
    )
    .await;
    assert_eq!(unknown["error"]["code"], -32602);
    let message = unknown["error"]["message"].as_str().expect("a message");
    assert!(message.contains("tools/list"), "{message}");

    for uri in ["sw://views/ops", "sw://views/", "sw://nothing"] {
        let (_, missing) = mcp(&rig, "resources/read", json!({"uri": uri}), None).await;
        assert_eq!(missing["error"]["code"], -32602, "{uri}: {missing}");
        let message = missing["error"]["message"].as_str().expect("a message");
        assert!(message.contains("machines"), "{uri}: {message}");
        assert!(
            message.contains("operation takes operation=<op_ID>"),
            "{uri}: {message}"
        );
    }

    let (_, read) = mcp(
        &rig,
        "resources/read",
        json!({"uri": "sw://views/machines"}),
        None,
    )
    .await;
    assert!(read["result"]["contents"][0]["text"].is_string(), "{read}");

    let (_, cursor) = mcp(&rig, "tools/list", json!({"cursor": "op_nothing"}), None).await;
    let message = cursor["error"]["message"].as_str().expect("a message");
    assert!(message.contains("nextCursor"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_view_tool_reads_a_view_describes_it_and_names_the_views_when_one_is_unknown() {
    let rig = serve_rig(StreamConfig::default()).await;
    let call = |arguments: Value| json!({"name": "view.read", "arguments": arguments});

    // A read is the View page resources/read answers, as structured content and text.
    let (status, read) = mcp(&rig, "tools/call", call(json!({"view": "registry"})), None).await;
    assert_eq!(status, 200, "{read}");
    let result = &read["result"];
    assert_eq!(result["isError"], false, "{result}");
    assert_eq!(result["structuredContent"]["view"], "registry", "{result}");
    assert!(result["structuredContent"]["rows"].is_array(), "{result}");
    assert_eq!(result["_meta"]["dev.fairlycertain.somewhere/view"], "read");
    let text = result["content"][0]["text"].as_str().expect("text");
    assert!(text.starts_with("The registry View, "), "{text}");

    // Arguments under arguments, beside view, or in the URI a hint names all read alike.
    for arguments in [
        json!({"view": "registry", "arguments": {"terms": "note"}}),
        json!({"view": "registry", "terms": "note"}),
        json!({"view": "sw://views/registry?terms=note"}),
    ] {
        let (_, read) = mcp(&rig, "tools/call", call(arguments.clone()), None).await;
        let page = &read["result"]["structuredContent"];
        assert_eq!(page["arguments"]["terms"], "note", "{arguments}: {read}");
    }

    // The second step: the View's arguments and its rows' shape.
    let (_, described) = mcp(
        &rig,
        "tools/call",
        call(json!({"view": "registry", "describe": true})),
        None,
    )
    .await;
    let result = &described["result"];
    assert_eq!(
        result["_meta"]["dev.fairlycertain.somewhere/view"], "described",
        "{result}"
    );
    let structured = &result["structuredContent"];
    assert!(structured["arguments"]["terms"].is_string(), "{structured}");
    assert!(
        structured["arguments"]["cursor"].is_string(),
        "{structured}"
    );
    assert_eq!(
        structured["row"]["properties"]["capability"],
        json!({"type": "string"}),
        "{structured}"
    );
    let (_, described) = mcp(
        &rig,
        "tools/call",
        call(json!({"view": "operation", "describe": true})),
        None,
    )
    .await;
    assert_eq!(
        described["result"]["structuredContent"]["arguments"]["operation"], "required: <op_ID>",
        "{described}"
    );
    // Read without its argument, it has no row to show, and the answer still meets the
    // output schema a client checks: no row member rather than a null one.
    assert_eq!(described["result"]["isError"], false, "{described}");
    assert!(
        described["result"]["structuredContent"]
            .get("row")
            .is_none(),
        "{described}"
    );
    let text = described["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.contains("Its rows were not read"), "{text}");

    // An unknown View, or none, is a tool error naming the Views and what each takes.
    for arguments in [
        json!({"view": "ops"}),
        json!({}),
        json!({"view": "nope", "describe": true}),
    ] {
        let (_, missing) = mcp(&rig, "tools/call", call(arguments.clone()), None).await;
        let result = &missing["result"];
        assert_eq!(result["isError"], true, "{arguments}: {missing}");
        let text = result["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("registry"), "{arguments}: {text}");
        assert!(
            text.contains("operation takes operation=<op_ID>"),
            "{arguments}: {text}"
        );
    }

    // A View that needs an argument names it when read without.
    let (_, bare) = mcp(&rig, "tools/call", call(json!({"view": "operation"})), None).await;
    assert_eq!(bare["result"]["isError"], true, "{bare}");
    let text = bare["result"]["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("operation="), "{text}");
}
