//! The contract's kernel routes over a real Unix socket in a temporary directory (rust-r2.md,
//! commit 3, and risk 1): the guard reads the peer's user from `peer_cred` and refuses an
//! injected foreign user before any handler runs; every answer decodes strictly as its
//! contract type; and each answer with a sample in `contract/samples/` matches it once the
//! IDs, times, cursors and digests are normalised, except for the differences listed with
//! their reasons.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sw_compute::{
    Deps, InstanceConfig, InstanceId, InstanceRegistry, Lifecycle, LifecycleAction, ManualClock,
    OperationContext, ProviderKind, TransitionRequest,
};
use sw_contract as wire;
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Disposition, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, KernelConfig, LeaseDecl, Mode, Receipt, Reconcilable, ResourceKind, RngIds,
    SchemaDoc, ViewDecl,
};
use sw_transport::{Owner, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const MACHINE_INPUT: &str = r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"},"resource_generation":{"type":"integer"}}}"#;
const OUTPUT: &str = r#"{"type":"object","properties":{"machine":{"type":"object"}}}"#;

fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/samples")
}

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("default"),
            Layer::parse("user", RULES).expect("user"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "example@mac".into(),
                action: "machine.start.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

/// `machine.start.v1` over the fake's lifecycle, with the machine row the samples show.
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
            let short = machine.rsplit('/').next().unwrap_or(&machine).to_owned();
            let mut output = Map::new();
            output.insert(
                "machine".into(),
                json!({"name": machine, "changed": done.changed, "state": done.resource.state}),
            );
            Ok(Receipt {
                provider: "apple".into(),
                native: done.native,
                output,
                summary: format!("{short} is running."),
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

struct Rig {
    _dir: tempfile::TempDir,
    socket: PathBuf,
    daemon: Daemon,
    uid: u32,
    _stop: tokio::sync::oneshot::Sender<()>,
}

/// A daemon over the fake kind served on a real socket. The guard's owner is this process's
/// user moved by `foreign`, so a nonzero `foreign` makes the test's own peer another user.
async fn serve_rig(foreign: u32) -> Rig {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let uid = std::fs::metadata(dir.path()).expect("the directory").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-03T15:04:05Z".parse().expect("an instant"),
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
                configuration: json!({"resources": [
                    {"name": "apple/int-9313", "generation": 1},
                    {"name": "apple/int-9299", "generation": 7},
                ]}),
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
    start.leases = vec![
        LeaseDecl::member(
            ResourceKind::Resource,
            Mode::ExclusiveWrite,
            "/machine",
            SignedDuration::from_mins(10),
        )
        // The start acts under the machine's owner, as the machines family's does (O5).
        .owned(),
    ];
    start.resource = Some("/machine".into());
    start.publishes = vec!["machines".into(), "operation".into()];
    // The fake keeps its work by attempt: an interrupted start it never received is absent,
    // and one whose effect ran is completed.
    start.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            0,
            json!({"machine": "apple/int-9313"}),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic: 0 },
            json!({"machine": "apple/int-9313"}),
        ),
    ]);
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
        .instance(apple);
    let composition = composer.compose(36).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                build: "forge test".into(),
                protocol: BTreeMap::from([
                    ("atif".to_owned(), "2026-11-04.2".to_owned()),
                    ("otlp".to_owned(), "2026-11-04.2".to_owned()),
                ]),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(3)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let socket = dir.path().join("sw-api.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let owner = Owner {
        uid: uid.wrapping_add(foreign),
        principal: "example@mac".parse().expect("a principal"),
    };
    let app = sw_transport::app(Transport::new(started.daemon.clone()), owner);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sw_transport::serve(listener, app, async move {
        let _ = stopped.await;
    }));
    Rig {
        _dir: dir,
        socket,
        daemon: started.daemon,
        uid,
        _stop: stop,
    }
}

/// One HTTP/1.1 exchange over the socket: the status and the body as JSON.
async fn request(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut text = format!(
        "{method} {path} HTTP/1.1\r\nHost: forge\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(&body);
    stream.write_all(text.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer = String::from_utf8(answer).expect("UTF-8");
    let (head, payload) = answer.split_once("\r\n\r\n").expect("a head and a body");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("a status");
    let value = if payload.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(payload).unwrap_or_else(|e| panic!("{method} {path}: {e}: {payload}"))
    };
    (status, value)
}

const API: &[(&str, &str)] = &[("X-Sw-API", "1")];

/// Decodes `value` as `T`, failing on any member the type ignored.
fn strict<T: DeserializeOwned>(what: &str, value: &Value) -> T {
    let mut ignored = Vec::new();
    let text = value.to_string();
    let mut deserializer = serde_json::Deserializer::from_str(&text);
    let decoded: T =
        serde_ignored::deserialize(&mut deserializer, |path| ignored.push(path.to_string()))
            .unwrap_or_else(|e| panic!("{what} does not decode: {e}\n{value:#}"));
    assert!(
        ignored.is_empty(),
        "{what}: members the contract type ignores: {ignored:?}"
    );
    decoded
}

fn is_crockford(text: &str) -> bool {
    text.len() == 26
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)))
}

/// A string with its IDs, cursors, times and digests replaced by their kind.
fn normal_text(text: &str) -> String {
    for prefix in ["op_", "dmn_", "dec_", "ls_", "ev_"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            if is_crockford(rest) {
                return format!("<{prefix}>");
            }
            if let Some((id, _)) = rest.split_once(':')
                && is_crockford(id)
                && prefix == "dmn_"
            {
                return "<cursor>".into();
            }
        }
    }
    if text.starts_with("sha256:") && text.len() == 71 {
        return "<digest>".into();
    }
    if text.parse::<jiff::Timestamp>().is_ok() {
        return "<time>".into();
    }
    text.to_owned()
}

/// Every difference between an answer and its sample, by path, after normalising: members
/// one has and the other lacks, values of another type, and scalars that differ. Arrays are
/// compared element by element as far as both reach. `free` paths are prose or counters
/// whose value the test cannot fix, compared by type only.
fn differences(answer: &Value, sample: &Value, path: &str, free: &[&str], out: &mut Vec<String>) {
    match (answer, sample) {
        (Value::Object(a), Value::Object(s)) => {
            for (key, value) in s {
                let at = format!("{path}/{key}");
                match a.get(key) {
                    Some(mine) => differences(mine, value, &at, free, out),
                    None => out.push(format!("missing {at}")),
                }
            }
            for key in a.keys().filter(|k| !s.contains_key(*k)) {
                out.push(format!("extra {path}/{key}"));
            }
        }
        (Value::Array(a), Value::Array(s)) => {
            for (i, (mine, theirs)) in a.iter().zip(s).enumerate() {
                differences(mine, theirs, &format!("{path}/{i}"), free, out);
            }
            if a.is_empty() != s.is_empty() {
                out.push(format!("length {path}: {} against {}", a.len(), s.len()));
            }
        }
        (Value::String(a), Value::String(s)) => {
            if !free.contains(&path) && normal_text(a) != normal_text(s) {
                out.push(format!("value {path}: {a:?} against {s:?}"));
            }
        }
        (Value::Number(a), Value::Number(s)) => {
            if !free.contains(&path) && a != s {
                out.push(format!("value {path}: {a} against {s}"));
            }
        }
        (a, s) if std::mem::discriminant(a) == std::mem::discriminant(s) => {
            if a != s && !free.contains(&path) {
                out.push(format!("value {path}: {a} against {s}"));
            }
        }
        (a, s) => out.push(format!("type {path}: {} against {}", show(a), show(s))),
    }
}

/// A value as a difference names it, a string normalised.
fn show(value: &Value) -> String {
    match value {
        Value::String(text) => format!("{:?}", normal_text(text)),
        other => other.to_string(),
    }
}

/// Compares an answer with its sample: the differences must be exactly `known`.
fn matches_sample(answer: &Value, sample: &str, free: &[&str], known: &[&str]) {
    let text = std::fs::read_to_string(samples().join(sample)).expect("the sample");
    let sample: Value = serde_json::from_str(&text).expect("the sample's JSON");
    let mut found = Vec::new();
    differences(answer, &sample, "", free, &mut found);
    found.sort();
    let mut known: Vec<String> = known.iter().map(|k| (*k).to_owned()).collect();
    known.sort();
    assert_eq!(
        found, known,
        "{sample}: the answer differs from its sample\n{answer:#}"
    );
}

fn intent(rig: &Rig, key: &str, arguments: Value) -> Value {
    let capability = CapabilityName::new("machine.start.v1").expect("a name");
    let payload =
        sw_digest::digest::<sw_digest::Payload>(&arguments.to_string()).expect("a digest");
    json!({
        "contract_version": wire::CONTRACT_VERSION,
        "key": key,
        "capability": "machine.start.v1",
        "schema": rig.daemon.schema_digest(&capability).expect("a schema"),
        "authority": rig.daemon.info().id.to_string(),
        "principal": "example@mac",
        "arguments": arguments,
        "payload_digest": payload.to_string(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_guard_reads_the_peer_and_refuses_a_foreign_user_before_any_handler() {
    let rig = serve_rig(0).await;
    let (status, body) = request(&rig.socket, "GET", "/v1/daemon", API, None).await;
    assert_eq!(status, 200, "{body}");
    let view: wire::View = strict("the daemon View", &body);
    assert_eq!(view.view, "daemon");

    let (status, body) = request(&rig.socket, "GET", "/v1/daemon", &[], None).await;
    assert_eq!(status, 403);
    let refused: wire::ErrorResponse = strict("a refusal", &body);
    assert_eq!(refused.error.reason.as_deref(), Some("SW_REQUEST_HEADER"));
    let (status, _) = request(
        &rig.socket,
        "GET",
        "/v1/daemon",
        &[("X-Sw-API", "1"), ("Origin", "http://localhost")],
        None,
    )
    .await;
    assert_eq!(status, 403, "an Origin is refused");

    let (status, body) = request(&rig.socket, "GET", "/v1/machines", API, None).await;
    assert_eq!(status, 404, "only the contract's kernel routes exist");
    let _: wire::ErrorResponse = strict("an unknown route", &body);

    let foreign = serve_rig(1).await;
    let before = foreign.daemon.load().steps.count;
    for (method, path, body) in [
        ("GET", "/v1/daemon", None),
        (
            "POST",
            "/v1/intents",
            Some(intent(
                &foreign,
                "wake-foreign",
                json!({"machine": "apple/int-9313"}),
            )),
        ),
    ] {
        let (status, answer) = request(&foreign.socket, method, path, API, body.as_ref()).await;
        assert_eq!(status, 403, "{method} {path}: {answer}");
        let refused: wire::ErrorResponse = strict("a foreign user's refusal", &answer);
        assert_eq!(refused.error.code, wire::ErrorCode::DecisionDenied);
        assert_eq!(
            refused.error.reason.as_deref(),
            Some("SW_REQUEST_PRINCIPAL")
        );
        assert!(
            refused
                .error
                .message
                .contains(&format!("a peer of user {}", foreign.uid)),
            "the refusal names the uid peer_cred read: {}",
            refused.error.message
        );
    }
    // The refusal was answered before anything was submitted, and the read below is a round
    // trip the driver answers after every input sent before it.
    assert_eq!(
        foreign
            .daemon
            .by_key(
                sw_kernel::Scope::root("example@mac".parse().unwrap()),
                sw_kernel::IntentKey::new("wake-foreign").unwrap()
            )
            .await
            .unwrap(),
        None,
        "nothing reached the kernel"
    );
    let _ = before;
}

/// The members the Rust daemon's answers do not share with the Go mapping's samples yet,
/// each with its reason. Anything else that differs fails the test.
const PINNED_LATER: &[&str] = &[
    // The bundle Generation enters the pinned tuple in commit 22, and the configuration and
    // contract Generations in commit 4.
    "missing /pinned/bundle",
    "missing /pinned/configuration",
    "missing /pinned/contract",
    // The resource Generation fold that pins a machine's Generation from the daemon's own
    // folds arrives in commit 5.
    "missing /pinned/resource",
    // The generated Operation type leaves an empty list of children out when it writes one;
    // the Go mapping writes it. Both decode the same.
    "missing /children",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_answer_decodes_as_its_contract_type_and_matches_its_sample() {
    let rig = serve_rig(0).await;

    let (status, body) = request(&rig.socket, "GET", "/v1/daemon", API, None).await;
    assert_eq!(status, 200);
    let _: wire::View = strict("the daemon View", &body);
    matches_sample(
        &body,
        "kernel-view-daemon.json",
        &[
            "/rows/0/load/steps/count",
            "/rows/0/load/steps/last_ms",
            "/rows/0/load/steps/p95_ms",
            "/rows/0/current/build",
        ],
        // The generated View type leaves an empty list of contradictions out when it writes
        // one; the Go mapping writes it. Both decode the same.
        &["missing /contradictions"],
    );

    let sent = intent(&rig, "wake-int-9313", json!({"machine": "apple/int-9313"}));
    let (status, accepted) = request(&rig.socket, "POST", "/v1/intents", API, Some(&sent)).await;
    assert_eq!(status, 202, "{accepted}");
    let operation: wire::Operation = strict("the accepted Operation", &accepted);
    matches_sample(
        &accepted,
        "kernel-operation-start-accepted.json",
        &["/pinned/registry", "/pinned/resource"],
        &with_build(PINNED_LATER),
    );

    let (status, again) = request(&rig.socket, "POST", "/v1/intents", API, Some(&sent)).await;
    assert_eq!(
        status, 200,
        "the same key and payload answer the same Operation"
    );
    assert_eq!(again["id"], accepted["id"]);

    let id = operation.id.to_string();
    let mut settled = Value::Null;
    // Each sample is read again at the driver's next commit; the timeout bounds a hang.
    let mut changes = rig.daemon.feed().changes();
    for _ in 0..500 {
        changes.borrow_and_update();
        let (status, body) = request(
            &rig.socket,
            "GET",
            &format!("/v1/operations/{id}"),
            API,
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let _: wire::Operation = strict("an Operation", &body);
        if body["state"] == "succeeded" {
            settled = body;
            break;
        }
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
        tokio::time::timeout(Duration::from_secs(10), changes.changed())
            .await
            .expect("a commit within the wait")
            .expect("the feed");
    }
    assert_eq!(settled["state"], "succeeded", "the start settled");
    let mut known = with_build(PINNED_LATER);
    known.extend([
        // The fake provider's start answers its own machine row; the machines family's
        // fuller row, with its fleet and resource members, arrives in commit 5.
        "missing /result/machine/row",
        "extra /result/machine/name",
    ]);
    matches_sample(
        &settled,
        "kernel-operation-start-settled.json",
        &["/pinned/registry", "/pinned/resource"],
        &known,
    );

    let (status, by_key) =
        request(&rig.socket, "GET", "/v1/intents/wake-int-9313", API, None).await;
    assert_eq!(status, 200);
    let _: wire::Operation = strict("the Operation by key", &by_key);
    let (status, _) = request(&rig.socket, "GET", "/v1/intents/no-such-key", API, None).await;
    assert_eq!(status, 404);

    let conflict = intent(&rig, "wake-int-9313", json!({"machine": "apple/int-9299"}));
    let (status, refused) = request(&rig.socket, "POST", "/v1/intents", API, Some(&conflict)).await;
    assert_eq!(status, 409, "{refused}");
    let _: wire::ErrorResponse = strict("an intent conflict", &refused);
    matches_sample(
        &refused,
        "kernel-error-intent-conflict.json",
        &["/error/message", "/error/hint"],
        // The Rust kernel's conflict also says what to do: a new key for a new request.
        &["extra /error/hint"],
    );

    let mut stale = intent(&rig, "wake-int-9299", json!({"machine": "apple/int-9299"}));
    stale["schema"] =
        json!("sha256:0000000000000000000000000000000000000000000000000000000000000007");
    let (status, refused) = request(&rig.socket, "POST", "/v1/intents", API, Some(&stale)).await;
    assert_eq!(status, 409, "{refused}");
    let _: wire::ErrorResponse = strict("a stale schema", &refused);
    matches_sample(
        &refused,
        "kernel-error-stale-generation.json",
        &[
            "/error/message",
            "/error/generation/id",
            "/error/generation/subject",
        ],
        &[
            // A wire Intent names its schema Generation and no resource precondition, so the
            // stale Generation the socket can provoke is the input schema's, a digest where the
            // sample's resource Generation is a counter.
            "type /error/generation/current: \"<digest>\" against 1",
            "type /error/generation/expected: \"<digest>\" against 7",
            // Every refusal names its next action (notes/2026-11-08-next-action-audit.md);
            // the sample, which Go's daemon also answers, has none.
            "extra /error/hint",
        ],
    );
    assert!(
        refused["error"]["hint"]
            .as_str()
            .is_some_and(|h| h.contains("sw://views/registry?capability=")),
        "{refused}"
    );

    for view in ["operation", "decisions", "generations", "machines"] {
        let path = if view == "operation" {
            format!("/v1/views/operation?operation={id}")
        } else {
            format!("/v1/views/{view}")
        };
        let (status, body) = request(&rig.socket, "GET", &path, API, None).await;
        assert_eq!(status, 200, "{view}: {body}");
        let _: wire::View = strict(view, &body);
    }
    let (status, body) = request(&rig.socket, "GET", "/v1/views/no-such-view", API, None).await;
    assert_eq!(status, 404, "{body}");
    let _: wire::ErrorResponse = strict("an unknown View", &body);

    let schema = rig
        .daemon
        .schema_digest(&CapabilityName::new("machine.start.v1").unwrap())
        .unwrap();
    let (status, body) = request(
        &rig.socket,
        "GET",
        &format!("/v1/schemas/{schema}"),
        API,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let document: wire::SchemaDocument = strict("a schema document", &body);
    assert_eq!(document.digest.to_string(), schema);

    let (status, body) = request(
        &rig.socket,
        "POST",
        "/v1/placements/plan",
        API,
        Some(&json!({"memory_mib": 4096})),
    )
    .await;
    assert_eq!(
        status, 404,
        "placement is refused until commit 20 registers it: {body}"
    );
    let refused: wire::ErrorResponse = strict("a placement plan", &body);
    assert_eq!(refused.error.code, wire::ErrorCode::UnknownCapability);
    let (status, body) = request(
        &rig.socket,
        "POST",
        "/v1/placements/plan",
        API,
        Some(&json!({"requirements": {}})),
    )
    .await;
    assert_eq!(status, 400, "a body that is not the contract's: {body}");
    let _: wire::ErrorResponse = strict("a refused body", &body);

    // The streams are tests/streams.rs's; a machine whose instance reads no raw output is
    // refused before any frame.
    let (status, body) =
        request(&rig.socket, "GET", "/v1/output/apple%2Fint-9313", API, None).await;
    assert_eq!(status, 422, "{body}");
    let refused: wire::ErrorResponse = strict("an unread machine's output", &body);
    assert_eq!(refused.error.reason.as_deref(), Some("SW_OUTPUT_UNREAD"));

    let cancel = operation_intent(&rig, "cancel-1", "kernel.operation.cancel.v1", json!({}));
    let (status, body) = request(
        &rig.socket,
        "POST",
        &format!("/v1/operations/{id}/intents"),
        API,
        Some(&cancel),
    )
    .await;
    assert_eq!(
        status, 409,
        "a settled Operation cannot be cancelled: {body}"
    );
    let _: wire::ErrorResponse = strict("a refused cancel", &body);

    let lifetime = rig.daemon.info().lifetime.to_string();
    let give_way = operation_intent(
        &rig,
        "give-way-1",
        "kernel.operation.give-way.v1",
        json!({}),
    );
    let (status, body) = request(
        &rig.socket,
        "POST",
        &format!("/v1/operations/{lifetime}/intents"),
        API,
        Some(&give_way),
    )
    .await;
    assert_eq!(status, 202, "{body}");
    let _: wire::Operation = strict("the lifetime given way", &body);
    assert_eq!(
        body["decisions"].as_array().map(Vec::len),
        Some(2),
        "the lifetime's own Decision and the give-way's: {body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn views_accept_max_age_and_wait_query_parameters() {
    let rig = serve_rig(0).await;
    let (status, body) = request(
        &rig.socket,
        "GET",
        "/v1/views/machines?max_age=0&wait=1",
        API,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let _: wire::View = strict("machines view with max_age", &body);
}

fn with_build(known: &[&'static str]) -> Vec<&'static str> {
    known.to_vec()
}

fn operation_intent(rig: &Rig, key: &str, capability: &str, arguments: Value) -> Value {
    let payload =
        sw_digest::digest::<sw_digest::Payload>(&arguments.to_string()).expect("a digest");
    json!({
        "contract_version": wire::CONTRACT_VERSION,
        "key": key,
        "capability": capability,
        "schema": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "authority": rig.daemon.info().id.to_string(),
        "arguments": arguments,
        "payload_digest": payload.to_string(),
    })
}
