//! Reads served outside any Operation (fast-agent-workspace-plan.md, section 4.4): a read the
//! composition hands the transport is answered on `tools/call` and on
//! `POST /v1/workspace/{verb}` straight from its provider, with nothing written to the log,
//! in single-digit milliseconds; one the policy does not allow goes through an Intent, which
//! admission decides, and the fast path never runs it. A delegated run's fast read is held to
//! its grant's ceiling and expiry and recorded on the grant, as its View reads are.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, Daemon, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    KernelConfig, Principal, Reason, Receipt, RngIds, SchemaDoc,
};
use sw_transport::{FastAnswer, FastCall, FastReads, Owner, Transport, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const READS: [&str; 3] = [
    "workspace.read.v1",
    "workspace.search.v1",
    "workspace.list.v1",
];

/// Allows everything but `workspace.list.v1`, which it denies; a run under the `reads`
/// ceiling may read and search but not list.
fn policy() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n  - {id: deny-unbound, when: {action: ['workspace.read.v1'], resources: ['unbound-box']}, effect: deny}\n  - {id: no-list, when: {action: ['workspace.list.v1']}, effect: deny}\n";
    let reads = "layer: ceiling\nversion: 1\nstatements:\n  - {id: reads, when: {action: ['workspace.read.v1', 'workspace.search.v1']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::from([(
            "reads".to_owned(),
            Layer::parse("reads", reads).expect("ceiling"),
        )]),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"test"}"#).expect("digest"),
    }
}

/// The capabilities' effect, which the fast path never reaches: it counts each run.
#[derive(Debug, Default)]
struct Durable(AtomicUsize);

impl Execute for Durable {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Receipt {
                provider: "fake".into(),
                native: json!({}),
                output: Map::new(),
                summary: "Ran as an Operation.".into(),
                resource_generation: None,
            })
        })
    }
}

/// Answers each read with its arguments, and refuses a machine named `stopped`.
#[derive(Debug, Default)]
struct Fast(AtomicUsize);

impl FastReads for Fast {
    fn serves(&self, capability: &str) -> bool {
        READS.contains(&capability)
    }

    fn call(&self, call: FastCall) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if call.arguments["machine"] == json!("stopped") {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: Reason::new("SW_WORKSPACE_AT_REST"),
                    message: "stopped is stopped; a workspace step starts nothing.".into(),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let mut output = Map::new();
            output.insert("capability".into(), json!(call.capability.as_str()));
            output.insert("arguments".into(), call.arguments);
            Ok(FastAnswer {
                output,
                summary: "Read 1 of 1 files.".into(),
            })
        })
    }
}

/// Refuses a machine qualified by an instance other than the `instance` argument, as the
/// workspace family's check does.
fn selectors() -> sw_kernel::ArgumentsCheck {
    sw_kernel::ArgumentsCheck(Arc::new(|arguments: &Value| {
        let qualifier = arguments["machine"]
            .as_str()
            .and_then(|m| m.split_once('/'))
            .map(|(q, _)| q);
        match (qualifier, arguments["instance"].as_str()) {
            (Some(q), Some(i)) if q != i => Err(sw_kernel::SourceRefused::new(
                Reason::new("SW_WORKSPACE_ARGUMENTS"),
                format!("the machine is qualified by {q}, but the instance argument names {i}"),
            )),
            _ => Ok(()),
        }
    }))
}

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    durable: Arc<Durable>,
    fast: Arc<Fast>,
}

async fn rig() -> Rig {
    rig_with(None).await
}

/// The rig, with `catalogue` replicating other daemons' machines when given.
async fn rig_with(catalogue: Option<Arc<dyn sw_core::Catalogue>>) -> Rig {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let durable = Arc::new(Durable::default());
    let mut composer = Composer::new();
    composer.adapter("fake");
    for name in READS {
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(name).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","properties":{"machine":{"type":"string"}},"required":["machine"]}"#,
            )
            .expect("in"),
            SchemaDoc::parse(
                r#"{"type":"object","properties":{"capability":{"type":"string"},"arguments":{"type":"object"}}}"#,
            )
            .expect("out"),
            Effect::RepeatableRead(durable.clone()),
            "fake",
        );
        decl.admits = Some(selectors());
        decl.bind_machine = Some(sw_kernel::MachineBinding(Arc::new(|args, _| {
            Ok((args["machine"] == "unbound-box").then(|| "sibling/unbound-box".into()))
        })));
        decl.resource = Some("/machine".into());
        composer.capability(decl);
    }
    if let Some(catalogue) = catalogue {
        composer.catalogue(catalogue);
    }
    let comp = composer.compose(1).expect("compose");
    let clock = Arc::new(ManualClock::new(
        "2026-11-27T12:00:00Z".parse().expect("ts"),
    ));
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(7)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let fast = Arc::new(Fast::default());
    let socket = dir.path().join("forge-fast.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_fast_reads(fast.clone()),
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
        clock,
        durable,
        fast,
    }
}

/// One request on its own connection: its status and JSON body.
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

async fn call_tool(rig: &Rig, name: &str, arguments: Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": name, "arguments": arguments,
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}});
    let headers = format!(
        "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: {name}\r\n"
    );
    let (status, answer) = post(&rig.socket, "/v1/mcp", &headers, &body).await;
    assert_eq!(status, 200, "{answer}");
    answer["result"].clone()
}

async fn last(daemon: &Daemon) -> Option<sw_kernel::Cursor> {
    daemon
        .log_reader()
        .await
        .expect("the log")
        .last()
        .expect("a cursor")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_read_passes_bound_machine_arguments_to_its_handler() {
    let rig = rig().await;
    let before = last(&rig.daemon).await;
    let (status, routed) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine": "unbound-box", "repository": "app"}),
    )
    .await;
    assert_eq!(status, 200, "policy refuses an unbound name: {routed}");
    assert_eq!(
        routed["output"]["arguments"],
        json!({"machine":"sibling/unbound-box","repository":"app"}),
        "the handler receives the machine the policy checked"
    );
    assert_eq!(rig.fast.0.load(Ordering::SeqCst), 1);
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0);
    assert_eq!(last(&rig.daemon).await, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowed_reads_answer_in_milliseconds_with_nothing_logged() {
    let rig = rig().await;
    let before = last(&rig.daemon).await;
    let arguments = json!({"machine": "local/int-1", "repository": "app",
        "items": [{"path": "src/a.ts"}]});
    let result = call_tool(&rig, "workspace.read.v1", arguments.clone()).await;
    assert_eq!(result["isError"], json!(false), "{result}");
    assert_eq!(result["structuredContent"]["arguments"], arguments);
    assert_eq!(
        result["_meta"]["dev.fairlycertain.somewhere/fast"],
        json!(true)
    );
    assert!(
        result["_meta"]
            .get("dev.fairlycertain.somewhere/operation")
            .is_none()
    );
    let text = result["content"][0]["text"].as_str().expect("text");
    assert_eq!(
        text, "Read 1 of 1 files.",
        "fast MCP replies must not duplicate structuredContent JSON in content text"
    );

    let search = call_tool(
        &rig,
        "workspace.search.v1",
        json!({"machine": "m", "pattern": "x"}),
    )
    .await;
    assert_eq!(
        search["structuredContent"]["capability"],
        json!("workspace.search.v1")
    );

    let (status, routed) = post(&rig.socket, "/v1/workspace/read", "", &arguments).await;
    assert_eq!(status, 200, "{routed}");
    assert_eq!(routed["capability"], json!("workspace.read.v1"));
    assert_eq!(routed["output"]["arguments"], arguments);

    let mut samples: Vec<Duration> = Vec::new();
    for _ in 0..50 {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the latency the fast path exists for is wall time
        let started = Instant::now();
        let result = call_tool(&rig, "workspace.read.v1", arguments.clone()).await;
        samples.push(started.elapsed());
        assert_eq!(result["isError"], json!(false));
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    let p95 = samples[samples.len() * 95 / 100];
    eprintln!("fast workspace.read.v1 over POST /v1/mcp: median {median:?}, p95 {p95:?}");
    assert!(
        median < Duration::from_millis(10),
        "a fast read answers in single-digit milliseconds: median {median:?}, p95 {p95:?}"
    );

    assert_eq!(last(&rig.daemon).await, before, "no read wrote to the log");
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0, "no Operation ran");
    assert_eq!(rig.fast.0.load(Ordering::SeqCst), 53);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_read_is_a_tool_error_and_a_denied_one_goes_through_an_intent() {
    let rig = rig().await;
    let before = last(&rig.daemon).await;
    let refused = call_tool(
        &rig,
        "workspace.read.v1",
        json!({"machine": "stopped", "items": []}),
    )
    .await;
    assert_eq!(refused["isError"], json!(true), "{refused}");
    assert_eq!(
        refused["_meta"]["dev.fairlycertain.somewhere/error"]["reason"],
        json!("SW_WORKSPACE_AT_REST")
    );
    let (status, routed) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine": "stopped", "items": []}),
    )
    .await;
    assert_eq!(status, 422, "{routed}");
    assert_eq!(routed["error"]["reason"], json!("SW_WORKSPACE_AT_REST"));
    assert_eq!(
        last(&rig.daemon).await,
        before,
        "a refused read wrote nothing"
    );

    // The policy denies the list: the fast path declines it, and the Intent is refused as
    // admission refuses it.
    let denied = call_tool(&rig, "workspace.list.v1", json!({"machine": "m"})).await;
    assert_eq!(denied["isError"], json!(true), "{denied}");
    assert!(
        denied["_meta"]
            .get("dev.fairlycertain.somewhere/fast")
            .is_none(),
        "{denied}"
    );
    assert_eq!(
        denied["_meta"]["dev.fairlycertain.somewhere/error"]["code"],
        json!("decision-denied"),
        "{denied}"
    );
    let (status, routed) = post(
        &rig.socket,
        "/v1/workspace/list",
        "",
        &json!({"machine": "m"}),
    )
    .await;
    assert_eq!(status, 409, "{routed}");
    assert_eq!(routed["error"]["reason"], json!("SW_FAST_READ_DECLINED"));
    assert_eq!(
        rig.fast.0.load(Ordering::SeqCst),
        2,
        "the denied list never reached it"
    );
    assert_eq!(
        rig.durable.0.load(Ordering::SeqCst),
        0,
        "nor did its effect run"
    );
}

/// Grants `agent:claude/run-1` the `reads` ceiling for the owner until 13:00, and answers
/// the grant's Operation and the Decision its delegation names, once the grant holds.
async fn grant(rig: &Rig) -> (sw_kernel::OperationId, String) {
    let intent = sw_kernel::Intent {
        principal: Principal::Person("example@mac".into()),
        delegation: None,
        parent: None,
        key: sw_kernel::IntentKey::new("grant-reads").expect("a key"),
        capability: CapabilityName::new(sw_kernel::delegation::GRANT).expect("a name"),
        arguments: json!({"run": "agent:claude/run-1", "ceiling": "reads",
            "expires": "2026-11-27T13:00:00Z"}),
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
        // The grant stays open while it holds; its first Decision is the delegation's.
        if let Some(decision) = read.record.decisions.first()
            && rig
                .daemon
                .grant(*decision)
                .await
                .is_ok_and(|g| g.at.holds())
        {
            return (operation, decision.to_string());
        }
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
        tokio::time::timeout(Duration::from_secs(5), changes.changed())
            .await
            .expect("the grant settles")
            .expect("the feed");
    }
    panic!("the grant never settled");
}

/// The reads recorded on the grant `operation`: each capability and the bytes answered.
async fn recorded(daemon: &Daemon, operation: sw_kernel::OperationId) -> Vec<(String, u64)> {
    daemon
        .export(operation)
        .await
        .expect("the export")
        .entries
        .iter()
        .filter_map(|e| match &e.body {
            sw_kernel::Body::Admitted(sw_kernel::Admitted::Read { view, bytes, .. }) => {
                Some((view.clone(), *bytes))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_read_is_held_to_its_ceiling_and_expiry_and_recorded_on_its_grant() {
    let rig = rig().await;
    let (operation, granted_by) = grant(&rig).await;
    let header = format!("Sw-Delegation: {granted_by}\r\n");
    let arguments = json!({"machine": "local/int-1", "items": [{"path": "src/a.ts"}]});

    let (status, routed) = post(&rig.socket, "/v1/workspace/read", &header, &arguments).await;
    assert_eq!(status, 200, "{routed}");
    assert_eq!(routed["output"]["arguments"], arguments);
    let reads = recorded(&rig.daemon, operation).await;
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert_eq!(reads[0].0, "workspace.read.v1");
    assert_eq!(
        reads[0].1,
        serde_json::to_vec(&routed["output"]).expect("bytes").len() as u64,
        "the bytes answered are metered"
    );

    // The ceiling holds no list: the fast path declines it and never runs it.
    let served = rig.fast.0.load(Ordering::SeqCst);
    let (status, declined) = post(
        &rig.socket,
        "/v1/workspace/list",
        &header,
        &json!({"machine": "m"}),
    )
    .await;
    assert_eq!(status, 409, "{declined}");
    assert_eq!(declined["error"]["reason"], json!("SW_FAST_READ_DECLINED"));
    assert_eq!(rig.fast.0.load(Ordering::SeqCst), served);

    // A person's own read beside it is recorded nowhere.
    let (status, _) = post(
        &rig.socket,
        "/v1/workspace/search",
        "",
        &json!({"machine": "m", "pattern": "x"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(recorded(&rig.daemon, operation).await.len(), 1);

    // Past its expiry the delegation reads nothing, on either route.
    rig.clock.advance(jiff::SignedDuration::from_hours(2));
    let (status, expired) = post(&rig.socket, "/v1/workspace/read", &header, &arguments).await;
    assert_ne!(status, 200, "{expired}");
    assert_eq!(
        expired["error"]["reason"],
        json!("SW_DELEGATION_EXPIRED"),
        "{expired}"
    );
    assert_eq!(
        rig.fast.0.load(Ordering::SeqCst),
        served + 1,
        "the expired read never ran"
    );
    assert_eq!(recorded(&rig.daemon, operation).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fast_read_admission_would_refuse_is_refused_before_it_runs() {
    let rig = rig().await;
    let before = last(&rig.daemon).await;
    // Arguments outside the capability's schema.
    let (status, invalid) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"items": [{"path": "a"}]}),
    )
    .await;
    assert_eq!(status, 422, "{invalid}");
    assert_eq!(invalid["error"]["reason"], json!("SW_ARGUMENTS_INVALID"));
    let tool = call_tool(&rig, "workspace.read.v1", json!({"machine": 7})).await;
    assert_eq!(tool["isError"], json!(true), "{tool}");
    assert_eq!(
        tool["_meta"]["dev.fairlycertain.somewhere/error"]["reason"],
        json!("SW_ARGUMENTS_INVALID"),
        "{tool}"
    );

    // A machine qualified by another instance than the one named.
    let (status, contradictory) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine": "a/int-1", "instance": "b"}),
    )
    .await;
    assert_eq!(status, 422, "{contradictory}");
    assert_eq!(
        contradictory["error"]["reason"],
        json!("SW_WORKSPACE_ARGUMENTS")
    );
    // Its Intent is refused at admission alike, before any policy or effect.
    let refused = rig
        .daemon
        .submit(sw_kernel::Intent {
            principal: Principal::Person("example@mac".into()),
            delegation: None,
            parent: None,
            key: sw_kernel::IntentKey::new("contradictory").expect("a key"),
            capability: CapabilityName::new("workspace.read.v1").expect("a name"),
            arguments: json!({"machine": "a/int-1", "instance": "b"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect_err("refused at admission");
    assert!(refused.to_string().contains("qualified by a"), "{refused}");

    assert_eq!(
        rig.fast.0.load(Ordering::SeqCst),
        0,
        "nothing reached the provider"
    );
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0, "no effect ran");
    assert_eq!(last(&rig.daemon).await, before, "nothing was written");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegated_fast_read_is_charged_and_refused_once_its_bucket_is_empty() {
    let rig = rig().await;
    let (operation, granted_by) = grant(&rig).await;
    let header = format!("Sw-Delegation: {granted_by}\r\n");
    let arguments = json!({"machine": "local/int-1", "items": [{"path": "src/a.ts"}]});
    // A run's bucket holds 30 Intents, and each fast read takes one as its Intent would.
    for n in 0..30 {
        let (status, read) = post(&rig.socket, "/v1/workspace/read", &header, &arguments).await;
        assert_eq!(status, 200, "read {n}: {read}");
    }
    let served = rig.fast.0.load(Ordering::SeqCst);
    let (status, exhausted) = post(&rig.socket, "/v1/workspace/read", &header, &arguments).await;
    assert_eq!(status, 422, "{exhausted}");
    assert_eq!(
        exhausted["error"]["reason"],
        json!("SW_DELEGATION_EXHAUSTED"),
        "{exhausted}"
    );
    assert_eq!(
        rig.fast.0.load(Ordering::SeqCst),
        served,
        "the refused read never reached the provider"
    );
    assert_eq!(recorded(&rig.daemon, operation).await.len(), 30);
}

/// Replicates one unambiguous machine plus two siblings with the same
/// bare name. One sibling still publishes its legacy kind prefix.
#[derive(Debug)]
struct Fleet;

impl sw_core::Catalogue for Fleet {
    fn part<'a>(
        &'a self,
        _: &'a Daemon,
        view: &'a str,
        _: jiff::Timestamp,
    ) -> sw_core::PartFuture<'a> {
        let part = (view == "machines").then(|| sw_core::Part {
            rows: vec![
                json!({"key": "far/int-2", "owner": "d_far",
                "current": {"machine": "far/int-2"}}),
                json!({"key":"r1","owner":"d_boat","current":{"machine":"boat/dup",
                    "provider_instance":"boat","fleet":{"provider":"boat"}}}),
                json!({"key":"r2","owner":"d_emu","current":{"machine":"boat/dup",
                    "provider_instance":"emu","fleet":{"provider":"boat"}}}),
            ],
            fold: Some(sw_kernel::FoldSpec {
                view: "machines".into(),
                key: "/resource".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            }),
            ..sw_core::Part::default()
        });
        Box::pin(async move { part })
    }

    fn relay(&self, owner: &str) -> Result<Arc<dyn sw_core::OutputReader>, sw_kernel::Refusal> {
        Err(sw_kernel::Refusal::new(
            Code::Failed,
            Reason::new("SW_TARGET_REMOTE"),
            format!("{owner} relays nothing here"),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_of_a_machine_another_daemon_owns_is_declined_to_its_intent() {
    let rig = rig_with(Some(Arc::new(Fleet))).await;
    let (status, declined) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine": "far/int-2", "items": []}),
    )
    .await;
    assert_eq!(status, 409, "{declined}");
    assert_eq!(declined["error"]["reason"], json!("SW_FAST_READ_DECLINED"));
    assert_eq!(
        rig.fast.0.load(Ordering::SeqCst),
        0,
        "the local provider never ran it"
    );

    // A machine of this daemon's own is still served here.
    let (status, served) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine": "local/int-1", "items": []}),
    )
    .await;
    assert_eq!(status, 200, "{served}");
    assert_eq!(rig.fast.0.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarded_reads_pick_the_explicit_instance_and_ambiguous_reads_run_nowhere() {
    let rig = rig_with(Some(Arc::new(Fleet))).await;
    let read = CapabilityName::new("workspace.read.v1").unwrap();
    for (selector, owner) in [
        (json!({"machine":"boat/dup","instance":"emu"}), "d_emu"),
        (json!({"machine":"boat/dup"}), "d_boat"),
        (json!({"machine":"emu/dup"}), "d_emu"),
    ] {
        assert_eq!(
            rig.daemon
                .owner_of_call(&read, &selector)
                .await
                .unwrap()
                .as_deref(),
            Some(owner),
            "{selector}"
        );
    }
    let (status, error) = post(
        &rig.socket,
        "/v1/workspace/read",
        "",
        &json!({"machine":"dup","items":[]}),
    )
    .await;
    assert_eq!(status, 422, "{error}");
    assert_eq!(error["error"]["reason"], json!("SW_MACHINE_AMBIGUOUS"));
    assert_eq!(rig.fast.0.load(Ordering::SeqCst), 0);
    assert_eq!(rig.durable.0.load(Ordering::SeqCst), 0);
}

/// One MCP request with the Streamable HTTP headers and `X-Sw-MCP-Profile: <profile>`.
async fn mcp_as(rig: &Rig, profile: &str, method: &str, mut params: Value) -> (u16, Value) {
    params["_meta"] = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}});
    let mut headers = format!(
        "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: {method}\r\nX-Sw-MCP-Profile: {profile}\r\n"
    );
    if let Some(name) = params["name"].as_str() {
        headers.push_str(&format!("Mcp-Name: {name}\r\n"));
    }
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    post(&rig.socket, "/v1/mcp", &headers, &body).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_coding_profile_lists_the_workspace_verbs_on_one_page_with_coding_instructions() {
    let rig = rig().await;
    let names = |page: &Value| -> Vec<String> {
        page["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|t| t["name"].as_str().expect("a name").to_owned())
            .collect()
    };
    let (status, coding) = mcp_as(&rig, "coding", "tools/list", json!({})).await;
    assert_eq!(status, 200, "{coding}");
    let listed = names(&coding);
    assert_eq!(listed[0], "view.read", "{listed:?}");
    for read in READS {
        assert!(listed.iter().any(|n| n == read), "{read} in {listed:?}");
    }
    assert!(
        listed
            .iter()
            .all(|n| n == "view.read" || n.starts_with("workspace.")),
        "{listed:?}"
    );
    assert!(coding["result"].get("nextCursor").is_none(), "{coding}");
    assert_eq!(
        coding["result"]["_meta"]["dev.fairlycertain.somewhere/page"]["profile"],
        "coding"
    );

    // Under coding, workspace.* tools and view.read omit outputSchema: their results carry
    // no structuredContent.
    for tool in coding["result"]["tools"].as_array().expect("tools") {
        let name = tool["name"].as_str().expect("name");
        assert!(
            tool.get("outputSchema").is_none(),
            "{name} must omit outputSchema under coding: {tool}"
        );
    }

    // The whole registry lists more, the kernel's tools among them.
    let (_, all) = mcp_as(&rig, "all", "tools/list", json!({})).await;
    let total = all["result"]["_meta"]["dev.fairlycertain.somewhere/page"]["total"]
        .as_u64()
        .expect("a total");
    assert!(total > listed.len() as u64, "{total} vs {listed:?}");

    // Ops leaves no read out, only the workspace's authoring verbs, and keeps outputSchema.
    let (_, ops) = mcp_as(&rig, "ops", "tools/list", json!({})).await;
    let ops_tools = ops["result"]["tools"].as_array().expect("ops tools");
    let ops_read = ops_tools
        .iter()
        .find(|t| t["name"] == "workspace.read.v1")
        .expect("workspace.read.v1 in ops");
    assert!(
        ops_read.get("outputSchema").is_some(),
        "workspace.read.v1 must keep outputSchema under ops: {ops_read}"
    );
    let ops = names(&ops);
    assert!(ops.iter().any(|n| n == "workspace.read.v1"), "{ops:?}");
    assert!(ops.iter().any(|n| n.starts_with("kernel.")), "{ops:?}");

    let (_, discovered) = mcp_as(&rig, "coding", "server/discover", json!({})).await;
    let instructions = discovered["result"]["instructions"]
        .as_str()
        .expect("instructions");
    assert!(
        instructions.contains("workspace.capsule.v1"),
        "{instructions}"
    );
    assert!(instructions.len() < 4096);

    // A fast read under the coding profile omits structuredContent so harnesses present the
    // compact plain text directly, while Profile::All keeps structuredContent intact.
    let arguments = json!({"machine": "local/int-1", "repository": "app",
        "items": [{"path": "src/a.ts"}]});
    let (_, read) = mcp_as(
        &rig,
        "coding",
        "tools/call",
        json!({"name": "workspace.read.v1", "arguments": arguments}),
    )
    .await;
    assert_eq!(read["result"]["isError"], false, "{read}");
    assert!(
        read["result"].get("structuredContent").is_none(),
        "fast workspace.read.v1 under coding must omit structuredContent: {read}"
    );
    assert_eq!(read["result"]["content"][0]["text"], "Read 1 of 1 files.");

    let (_, read_all) = mcp_as(
        &rig,
        "all",
        "tools/call",
        json!({"name": "workspace.read.v1", "arguments": arguments}),
    )
    .await;
    assert_eq!(read_all["result"]["isError"], false, "{read_all}");
    assert_eq!(
        read_all["result"]["structuredContent"]["arguments"],
        arguments
    );

    let (status, refused) = mcp_as(&rig, "everything", "tools/list", json!({})).await;
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["error"]["code"], -32602, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("all, coding, ops")),
        "{refused}"
    );
}
